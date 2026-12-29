/**
 * 別の PC で作った Vault を、この端末の証跡として拡張の候補に出すまで（#271 PR2、ADR 0020）。
 *
 * 2 台目の常駐サービス・WebUI・サーバ・拡張は、製品と同じコードを通る。記録と署名鍵の状態は手で作らない。
 */
import type { ServerVault } from "@web/api/client";
import { CREATOR_PIN_REREGISTER } from "../src/core/controller";
import type { SeedVault } from "../src/test/seed";
import { World } from "./world";

const OTHER_ORIGIN = "https://other.example.com";
const login = (title: string) => ({ title, username: "alice", password: "site-password-1" });

let world: World | undefined;
let other: World | undefined;

afterEach(async () => {
  other?.agent.stop();
  await world?.stop();
  world = undefined;
  other = undefined;
  vi.unstubAllGlobals();
});

type Result = { origin: string; account_id: string; vaults: { vault_id: string; wrapped: string | null }[] };
const resultOf = (m: Record<string, unknown>) => {
  const result = m.result as Partial<Result> | undefined;
  return result?.vaults ? (result as Result) : undefined;
};

/** 別 PC で Vault を作り、1 台目で署名鍵の状態を取り込んで預託・ポリシー追加まで済ませる。 */
async function twoDevices(
  vaults: SeedVault[] = [],
  prepare?: (w: World) => Promise<void>,
): Promise<{ w: World; remote: World; vault: ServerVault; signerId: string }> {
  const w = (world = await World.start(vaults));
  await w.pair();
  await w.registerCreator();
  if (prepare) await prepare(w);
  const remote = (other = await w.otherDevice());
  const vault = await remote.createVault("別 PC の Vault");
  await remote.importLogin(vault, "FromOtherPc");
  const signerId = vault.wrapped_key.split(":")[3]!;

  // この端末の控えがまだ古いので、最初の預託は断られる
  const first = await w.beginDeposit(vault);
  const shown = await w.web.localVaultOffer(first.request.request_id);
  expect(shown).toMatchObject({ extension: false });
  await w.web.submitLocalVault(shown.offer);
  await expect(w.finishDeposit(first.request.request_id)).rejects.toThrow(
    "チェックポイントを登録し直してください",
  );

  // 署名鍵のチェックポイントを登録し直すと、別 PC の署名鍵が有効になる
  await w.registerCheckpoint();
  const second = await w.beginDeposit(vault);
  const shown2 = await w.web.localVaultOffer(second.request.request_id);
  expect(shown2).toMatchObject({ extension: true });
  await w.web.submitLocalVault(shown2.offer);
  expect(await w.finishDeposit(second.request.request_id)).toEqual({
    stored: true,
    recorded: true,
    reason: null,
  });
  const approval = w.agent.approvals.at(-1)!;
  expect(approval.body).toContain("別のデバイスの署名鍵で作成した Vault");
  expect(approval.body).toContain("署名鍵の状態: 有効");
  expect(approval.body).toContain(signerId);
  expect(approval.body).toContain(`サーバ（未確認）: ${w.account.origin}`);
  await w.exposeToExtension(vault);
  return { w, remote, vault, signerId };
}

it("別 PC で作った Vault が、預託と extension-vaults --add のあと拡張の候補に出る", async () => {
  const { w, vault } = await twoDevices();
  expect((await w.extensionLogin()).ok).toBe(true);
  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.ok).toBe(true);
  expect(w.agent.received.filter((m) => m.type === "unlock").at(-1)!.v2_vault_ids).toEqual([vault.id]);
  expect(unlocked.view.vaults).toMatchObject([{ id: vault.id, name: "別 PC の Vault", state: "ok" }]);
  const synced = await w.call({ type: "sync" });
  expect(synced.view.items.map((i) => i.title)).toEqual(["FromOtherPc"]);
});

it("別 PC の署名鍵を追加しても、拡張のチェックポイント再登録と再解錠で預け直さずに :c: Vault が戻る", async () => {
  const { w, vault } = await twoDevices();
  expect((await w.extensionLogin()).ok).toBe(true);
  expect((await w.call({ type: "unlockAgent" })).view.vaults).toMatchObject([{ id: vault.id, state: "ok" }]);

  // 3 台目の署名鍵を追加して一覧の版を進める
  const third = await w.otherDevice();
  other?.agent.stop();
  other = third;
  const stopped = await w.call({ type: "sync" });
  expect(stopped.view.notices).toContain(CREATOR_PIN_REREGISTER);
  expect(stopped.view.creatorIssue).toMatchObject({ kind: "checkpointReregister", vaultIds: [vault.id] });
  expect(w.controller.holdsVaultKey(vault.id)).toBe(false);

  const approvalsBefore = w.agent.approvals.length;
  const deposit = vi.spyOn(w, "beginDeposit");
  const completed = await w.checkpointFromExtension();
  expect(completed.ok, JSON.stringify(completed.view.notices)).toBe(true);
  expect(completed.view.status).toBe("locked");
  expect(completed.view.notices).toEqual([]);
  expect(completed.view.creatorIssue).toBeNull();

  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.ok, JSON.stringify(unlocked.view.notices)).toBe(true);
  expect(unlocked.view.vaults).toMatchObject([{ id: vault.id, name: "別 PC の Vault", state: "ok" }]);
  expect((await w.call({ type: "sync" })).view.items.map((i) => i.title)).toEqual(["FromOtherPc"]);
  expect(deposit).not.toHaveBeenCalled();
  // チェックポイントの登録 1 回＋再解錠 1 回
  expect(w.agent.approvals.length - approvalsBefore).toBe(2);
});

it("別 PC の署名鍵を失効させると、拡張の再登録で失効 :c: 鍵だけが消え、有効な Vault は残る", async () => {
  let cli: ServerVault | undefined;
  let web: ServerVault | undefined;
  let own: ServerVault | undefined;
  const { w, remote, vault, signerId } = await twoDevices(
    [
      { name: "CLI", items: [login("CLI のログイン")] },
      { name: "WebUI", items: [login("WebUI のログイン")] },
    ],
    async (w) => {
      [cli, web] = await Promise.all(w.seeded.vaults.map((v) => w.api.vault(v.id)));
      await w.storeVaultKey(cli!);
      await w.depositSymmetric(web!);
      own = await w.createVault("この PC の Vault");
      await w.importLogin(own, "この PC のログイン");
      for (const v of [cli!, web!, own]) await w.exposeToExtension(v);
    },
  );

  expect((await w.extensionLogin()).ok).toBe(true);
  expect((await w.call({ type: "unlockAgent" })).ok).toBe(true);
  const revokedWrap: (string | null)[] = [];
  w.agent.relay = (m) => {
    const result = resultOf(m);
    if (result) {
      for (const v of result.vaults) if (v.vault_id === vault.id) revokedWrap.push(v.wrapped);
    }
    return m;
  };

  await remote.revokeCreator(signerId);
  const stopped = await w.call({ type: "sync" });
  expect(stopped.view.creatorIssue).toMatchObject({ kind: "checkpointReregister" });
  expect(stopped.view.creatorIssue?.vaultIds).toEqual(expect.arrayContaining([vault.id, own!.id]));

  const completed = await w.checkpointFromExtension();
  expect(completed.ok, JSON.stringify(completed.view.notices)).toBe(true);
  expect(completed.view.notices).toEqual([]);
  expect(completed.view.creatorIssue).toBeNull();

  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.ok, JSON.stringify(unlocked.view.notices)).toBe(true);
  expect(unlocked.view.vaults.map((v) => [v.id, v.state])).toEqual(
    expect.arrayContaining([
      [cli!.id, "ok"],
      [web!.id, "ok"],
      [own!.id, "ok"],
      [vault.id, "needsUnlock"],
    ]),
  );
  expect((await w.call({ type: "sync" })).view.items.map((i) => i.title).sort()).toEqual(
    ["CLI のログイン", "WebUI のログイン", "この PC のログイン"].sort(),
  );
  // 失効した署名鍵の :c: 鍵だけが常駐サービスから消え、有効な鍵は残る
  expect((await w.agent.cli<{ key_ids: string[] }>("vault_key_ids", { vault_id: vault.id })).key_ids).toEqual([]);
  for (const v of [cli!, web!, own!]) {
    expect((await w.agent.cli<{ key_ids: string[] }>("vault_key_ids", { vault_id: v.id })).key_ids.length).toBeGreaterThan(0);
  }
  expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
  expect(revokedWrap.at(-1)).toBeNull();
});

it("中継が相手を書き換えたら、別 PC の Vault も開けない", async () => {
  const { w, vault } = await twoDevices();
  const own = { origin: w.server.url, account_id: w.account.account_id };
  await w.permitForAll([vault], [own, { ...own, origin: OTHER_ORIGIN }]);
  expect((await w.extensionLogin()).ok).toBe(true);

  w.agent.relayRequest = (m) => (m.type === "unlock" ? { ...m, origin: OTHER_ORIGIN } : m);
  w.agent.relay = (m) => {
    const result = resultOf(m);
    if (!result) return m;
    return { ...m, result: { ...result, ...own } };
  };
  const res = await w.call({ type: "unlockAgent" });
  expect(res.ok).toBe(false);
  expect(res.view.items).toEqual([]);
  expect(w.agent.approvals.at(-1)!.body).toContain(OTHER_ORIGIN);
  expect(w.controller.holdsVaultKey(vault.id)).toBe(false);
});
