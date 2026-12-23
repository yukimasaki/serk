/**
 * 別のサーバの名前（origin）でできた `:c:` の記録が、本物のサーバの Vault として拡張に渡らないこと
 * （ADR 0020 の「偽のペアリングでできること」）。
 *
 * 攻撃者は、同じアカウント ID のまま別の origin でペアリングと登録を済ませ、`:c:` の鍵を預ける。Vault の ID は
 * 常駐サービスが作るので、本物の Vault の ID では預けられない。サーバも加わると、本物の Vault の行を、ID ごと
 * 攻撃者のものに替えられる。どの承認も自動で通る。
 */
import type { ServerVault } from "@web/api/client";
import { fromBase64Url } from "@web/lib/encoding";
import { Keyring } from "@web/wasm";
import { TransferKeypair } from "@web/wasm/pkg/serk_wasm.js";
import { ACCOUNT_MISMATCH, AGENT_KEY_STALE, CREATOR_PIN_REREGISTER, VAULT_KEY_REWRAP } from "../src/core/controller";
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

type Reply = { vault_id: string; origin: string; wrapped: string | null } & Record<string, string | number | null>;
type Attack = { w: World; vault: ServerVault; genuine: ServerVault; replies: Reply[] };

/** 同じサーバの、名前だけが違う origin。 */
const otherOrigin = (w: World) => w.server.url.replace("127.0.0.1", "localhost");

/**
 * 攻撃者が `origin` で `:c:` の鍵を預け、サーバが本物の Vault の行を攻撃者のラップに替えた状態。
 * 中には、攻撃者の鍵で暗号化したログイン情報がある。
 */
async function attack(origin: (w: World) => string): Promise<Attack> {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const genuine = await w.createVault("本物");
  await w.exposeToExtension(genuine);
  await w.forgetVault(genuine);

  const evil = origin(w);
  if (evil !== w.server.url) {
    w.openPage(evil);
    await w.pair(false, true);
    await w.registerCreator();
  }
  const draft = await w.beginVault("偽物");
  expect(draft.id).not.toBe(genuine.id);
  w.replaceVaultRow(genuine.id, draft);
  const forged = await w.api.vault(draft.id);
  const id = (await w.beginDeposit(forged)).request.request_id;
  await w.web.submitLocalVault((await w.web.localVaultOffer(id)).offer);
  expect((await w.finishDeposit(id)).recorded).toBe(true);
  await w.importLogin(forged, "偽のログイン情報");
  w.openPage(w.server.url);
  // 本物の相手への許可は、前からあったものとする。攻撃者の相手への許可は、攻撃者が取れる
  await w.permitForAll([genuine, forged], [w.account, { ...w.account, origin: evil }]);

  const replies: Reply[] = [];
  w.agent.relay = (m) => {
    replies.push(...repliesOf(m));
    return m;
  };
  return { w, vault: forged, genuine, replies };
}

function repliesOf(m: Record<string, unknown>): Reply[] {
  return (m.result as { vaults?: Reply[] } | undefined)?.vaults ?? [];
}

/** 拡張がログインして解錠を求めたあと、候補に出るもの。 */
async function candidates(w: World) {
  expect((await w.extensionLogin()).ok).toBe(true);
  const unlocked = await w.call({ type: "unlockAgent" });
  const synced = await w.call({ type: "sync" });
  return { unlocked, items: [...unlocked.view.items, ...synced.view.items].map((i) => i.title) };
}

it("同じ origin で預けた鍵なら候補に出る（下のテストが、origin のほかの理由で止まっていないこと）", async () => {
  const { w, replies } = await attack((x) => x.server.url);
  const { unlocked, items } = await candidates(w);
  expect(unlocked.ok).toBe(true);
  expect(replies[0]!.wrapped).not.toBeNull();
  expect(items).toContain("偽のログイン情報");
});

it("別の origin で預けた鍵は、サーバが行を攻撃者のものに替えていても候補に出ない", async () => {
  const { w, vault, replies } = await attack(otherOrigin);
  const { unlocked, items } = await candidates(w);
  // 常駐サービスは、拡張の origin のものとして預けた鍵が無いので渡さない
  expect(replies).toMatchObject([{ vault_id: vault.id, transfer_format: 2, wrapped: null }]);
  expect(unlocked.ok).toBe(false);
  expect(unlocked.view.notices).toContain(AGENT_KEY_STALE);
  expect(unlocked.view.vaults).toEqual([]);
  expect(items).toEqual([]);
});

it("別の origin で預けた鍵は、サーバの行が本物なら、包まれもしない", async () => {
  const { w, vault, genuine, replies } = await attack(otherOrigin);
  w.replaceVaultRow(vault.id, genuine);
  const { unlocked, items } = await candidates(w);
  expect(replies).toMatchObject([{ vault_id: genuine.id, wrapped: null }]);
  expect(unlocked.ok).toBe(false);
  expect(items).toEqual([]);
});

it("別の origin で包まれた鍵は、照合を飛ばしても AAD で開けない", async () => {
  const { w, vault } = await attack(otherOrigin);
  const checkpoint = await w.api.creatorCheckpoint();
  const pair = new TransferKeypair();
  const nonce = "00112233445566778899aabbccddeeff";
  const reply = (await w.agent.forward({
    id: 1,
    type: "unlock",
    recipient: Buffer.from(pair.public_key()).toString("base64"),
    request_nonce: nonce,
    // 中継が、要求の origin を攻撃者のものに書き換えた
    origin: otherOrigin(w),
    account_id: w.account.account_id,
    vaults: [{ vault_id: vault.id, generation: vault.generation, key_epoch: vault.key_epoch }],
    v2_vault_ids: [vault.id],
  })) as Record<string, unknown>;
  const [sealed] = repliesOf(reply);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(vault.wrapped_key)));
  const open = (origin: string) => {
    const keyring = Keyring.vault_only();
    try {
      keyring.import_transferred_v2(
        pair, vault.id, BigInt(vault.generation), BigInt(vault.key_epoch), nonce, origin, w.account.account_id,
        vault.account_key_id!, vault.recipient_key_id!, BigInt(vault.recipient_key_generation!),
        vault.wrapped_key.split(":")[3]!, digest, BigInt(checkpoint!.version), fromBase64Url(checkpoint!.digest), sealed!.wrapped!,
      );
      return keyring.has_vault(vault.id);
    } finally {
      keyring.free();
    }
  };
  // ほかの値はすべて合っていて、origin だけで分かれる
  expect(open(otherOrigin(w))).toBe(true);
  expect(() => open(w.server.url)).toThrow();
  pair.free();
});

it("中継が要求の origin を攻撃者のものに、応答の origin を本物に書き換えても、鍵は開けず候補に出ない", async () => {
  const { w, vault, replies } = await attack(otherOrigin);
  const seen = w.agent.relay;
  w.agent.relayRequest = (m) => (m.type === "unlock" ? { ...m, origin: otherOrigin(w) } : m);
  w.agent.relay = (m) => {
    const copy = structuredClone(m);
    if (repliesOf(copy).length > 0) (copy.result as { origin: string }).origin = w.server.url;
    for (const r of repliesOf(copy)) r.origin = w.server.url;
    return seen(copy);
  };
  const { unlocked, items } = await candidates(w);
  expect(replies[0]).toMatchObject({ vault_id: vault.id, origin: w.server.url });
  expect(replies[0]!.wrapped).not.toBeNull();
  expect(unlocked.ok).toBe(false);
  // 照合は通っていて（違う項目の案内が無い）、AAD で止まっている
  for (const mismatch of [ACCOUNT_MISMATCH, VAULT_KEY_REWRAP, CREATOR_PIN_REREGISTER]) {
    expect(unlocked.view.notices).not.toContain(mismatch);
  }
  expect(unlocked.view.vaults).toEqual([]);
  expect(items).toEqual([]);
});
