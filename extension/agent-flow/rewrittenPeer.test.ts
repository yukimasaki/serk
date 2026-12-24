/**
 * ホストになりすました中継が、要求の相手（サーバの origin とアカウント ID）を書き換えても、拡張が鍵を開けないこと
 * （ADR 0014 の 9-1・9-2、#368）。常駐サービスは、書き換えられた相手のまま承認を求め、その相手の鍵だけを包む。
 * どの承認も自動で通る。
 */
import type { ServerVault } from "@web/api/client";
import { AGENT_KEY_STALE, NO_VAULT } from "../src/core/controller";
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

const OTHER_ORIGIN = "https://other.example.com";
const OTHER_ACCOUNT = "AgICAgICAgICAgICAgICAg";
const login = (title: string) => ({ title, username: "alice", password: "site-password-1" });

type Result = { origin: string; account_id: string; vaults: { vault_id: string; wrapped: string | null; transfer_format: number }[] };
const resultOf = (m: Record<string, unknown>) => {
  const result = m.result as Partial<Result> | undefined;
  return result?.vaults ? (result as Result) : undefined;
};

/** 書き換えた相手にも許可が出ている状態にする（許可で止まらず、鍵を選ぶ所と AAD まで進むように）。 */
const permitRewritten = (w: World, vault: ServerVault) =>
  w.permitForAll([vault], [w.account, { ...w.account, origin: OTHER_ORIGIN }, { ...w.account, account_id: OTHER_ACCOUNT }]);

/** 対称ラップの Vault を 1 つ、`kind` の経路で預けて拡張に出し、拡張でログインした状態。 */
async function ready(kind: "v" | "w"): Promise<{ w: World; vault: ServerVault }> {
  const w = (world = await World.start([{ name: "仕事", items: [login("Example")] }]));
  const vault = await w.api.vault(w.seeded.vaults[0]!.id);
  if (kind === "v") {
    await w.storeVaultKey(vault);
  } else {
    await w.pair();
    await w.depositSymmetric(vault);
  }
  await permitRewritten(w, vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  return { w, vault };
}

describe.each(["v", "w"] as const)("`:%s:` の鍵", (kind) => {
  it("要求と応答の両方で相手を書き換えられても開けず、書き換えが無ければ開ける", async () => {
    const { w, vault } = await ready(kind);
    const own = { origin: w.server.url, account_id: w.account.account_id };
    // 書き換えた相手のものとして預けた鍵が無ければ渡らない。あれば（値が本物と同じでも）AAD で止まる
    for (const [forged, planted] of [
      [{ origin: OTHER_ORIGIN }, false],
      [{ account_id: OTHER_ACCOUNT }, false],
      [{ origin: OTHER_ORIGIN }, true],
      [{ account_id: OTHER_ACCOUNT }, true],
    ] as const) {
      if (planted) await w.storeVaultKey(vault, { ...w.account, ...forged });
      const served: Result[] = [];
      w.agent.relayRequest = (m) => (m.type === "unlock" ? { ...m, ...forged } : m);
      w.agent.relay = (m) => {
        const result = resultOf(m);
        if (!result) return m;
        served.push(result);
        return { ...m, result: { ...result, ...own } };
      };
      const res = await w.call({ type: "unlockAgent" });
      expect(served).toMatchObject([{ ...own, ...forged, vaults: [{ vault_id: vault.id, transfer_format: 3 }] }]);
      expect(served[0]!.vaults[0]!.wrapped).toEqual(planted ? expect.any(String) : null);
      expect(w.agent.approvals.at(-1)!.body).toContain(Object.values(forged)[0]);
      expect(res).toMatchObject({ ok: false, error: planted ? NO_VAULT : AGENT_KEY_STALE });
      expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
      expect(res.view.items).toEqual([]);
    }

    w.agent.relayRequest = (m) => m;
    w.agent.relay = (m) => m;
    expect((await w.call({ type: "unlockAgent" })).ok).toBe(true);
    expect((await w.call({ type: "sync" })).view.items.map((i) => i.title)).toEqual(["Example"]);
    const { body } = w.agent.approvals.at(-1)!;
    expect(body).toContain(`サーバ（未確認）: ${own.origin}`);
    expect(body).toContain(`アカウント ID（未確認）: ${own.account_id}`);
  });

  it("応答の相手が違うか無ければ、包みが正しくても捨てる", async () => {
    const { w, vault } = await ready(kind);
    for (const forged of [{ origin: OTHER_ORIGIN }, { origin: undefined }, { account_id: OTHER_ACCOUNT }, { account_id: undefined }]) {
      let wrapped: string | null = null;
      w.agent.relay = (m) => {
        const result = resultOf(m);
        if (!result) return m;
        wrapped = result.vaults[0]!.wrapped;
        return { ...m, result: { ...result, ...forged } };
      };
      const res = await w.call({ type: "unlockAgent" });
      expect(wrapped).toEqual(expect.any(String));
      expect(res.ok).toBe(false);
      expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
    }
  });
});

it("`:c:` の鍵は、中継が要求の相手を書き換え、応答では元に戻しても渡らない", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("Windows Hello");
  await w.importLogin(vault, "Example");
  await permitRewritten(w, vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  const own = { origin: w.server.url, account_id: w.account.account_id };
  for (const forged of [{ origin: OTHER_ORIGIN }, { account_id: OTHER_ACCOUNT }]) {
    const served: Result[] = [];
    w.agent.relayRequest = (m) => (m.type === "unlock" ? { ...m, ...forged } : m);
    w.agent.relay = (m) => {
      const result = resultOf(m);
      if (!result) return m;
      served.push(result);
      return { ...m, result: { ...result, ...own } };
    };
    const res = await w.call({ type: "unlockAgent" });
    // 承認の画面に出した相手のもの以外は渡さない
    expect(w.agent.approvals.at(-1)!.body).toContain(Object.values(forged)[0]);
    expect(served).toMatchObject([{ ...own, ...forged, vaults: [{ vault_id: vault.id, transfer_format: 2, wrapped: null }] }]);
    expect(res).toMatchObject({ ok: false, error: AGENT_KEY_STALE });
    expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
  }
  w.agent.relayRequest = (m) => m;
  w.agent.relay = (m) => m;
  expect((await w.call({ type: "unlockAgent" })).ok).toBe(true);
  expect(w.controller.holdsVaultKey(vault.id)).toBe(true);
});

it("書き換えた相手に許可が無ければ、鍵があっても、承認を求めずに断る", async () => {
  const w = (world = await World.start([{ name: "仕事", items: [login("Example")] }]));
  const vault = await w.api.vault(w.seeded.vaults[0]!.id);
  await w.storeVaultKey(vault);
  await w.exposeToExtension(vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  for (const forged of [{ origin: OTHER_ORIGIN }, { account_id: OTHER_ACCOUNT }]) {
    await w.storeVaultKey(vault, { ...w.account, ...forged });
    w.agent.relayRequest = (m) => (m.type === "unlock" ? { ...m, ...forged } : m);
    const approvals = w.agent.approvals.length;
    expect((await w.call({ type: "unlockAgent" })).ok).toBe(false);
    expect(w.agent.approvals).toHaveLength(approvals);
    expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
  }
  w.agent.relayRequest = (m) => m;
  expect((await w.call({ type: "unlockAgent" })).ok).toBe(true);
});

it("`:v:`・`:w:`・`:c:` を 1 つの要求で求めても、それぞれ渡る", async () => {
  const w = (world = await World.start([
    { name: "CLI", items: [login("CLI のログイン")] },
    { name: "WebUI", items: [login("WebUI のログイン")] },
  ]));
  await w.pair();
  await w.registerCreator();
  const [cli, web] = await Promise.all(w.seeded.vaults.map((v) => w.api.vault(v.id)));
  await w.storeVaultKey(cli!);
  await w.depositSymmetric(web!);
  const created = await w.createVault("Windows Hello");
  await w.importLogin(created, "Windows Hello のログイン");
  for (const vault of [cli!, web!, created]) await w.exposeToExtension(vault);
  expect((await w.extensionLogin()).ok).toBe(true);

  const formats = new Map<string, number>();
  w.agent.relay = (m) => {
    for (const v of resultOf(m)?.vaults ?? []) formats.set(v.vault_id, v.transfer_format);
    return m;
  };
  const res = await w.call({ type: "unlockAgent" });
  expect(res.ok, JSON.stringify(res.view.notices)).toBe(true);
  expect(res.view.notices).not.toContain(AGENT_KEY_STALE);
  expect(w.agent.received.filter((m) => m.type === "unlock")).toHaveLength(1);
  expect(Object.fromEntries(formats)).toEqual({ [cli!.id]: 3, [web!.id]: 3, [created.id]: 2 });
  const synced = await w.call({ type: "sync" });
  expect(synced.view.items.map((i) => i.title).sort()).toEqual(["CLI のログイン", "WebUI のログイン", "Windows Hello のログイン"].sort());
});
