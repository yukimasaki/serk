/**
 * サーバを古いバックアップから復元したあとの、復元の確認（ADR 0019 の 7-1、#339）。拡張だけで解錠する形（つなぐ形は
 * `agentRestore.test.ts`）。
 *
 * 暗号は本物（serk-wasm）、サーバと `chrome.storage` はモック。service worker の起き直しは、新しい `Controller` でまねる。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type CreatorRegistry } from "@web/api/client";
import { fromBase64Url, toBase64Url, utf8 } from "@web/lib/encoding";
import { FakeServer } from "@web/test/fakeServer";
import { upgradeAccountToV2 } from "@web/test/keyHierarchy";
import { addPublicVaultWrap, checkpointOf } from "@web/test/publicVault";
import { backupServer } from "@web/test/serverBackup";
import { COST_LOWERED, KEY_SETTINGS_ROLLED_BACK } from "@web/vault/kdfState";
import {
  ACCOUNT_KEY_SCOPE,
  RESTORE_CONFLICT,
  RESTORE_SCOPE_WIDER,
  RESTORE_VAULTS_MISSING,
  RESTORE_WRONG_PASSWORD,
  type RestoreScope,
} from "@web/vault/serverRestore";
import { KdfFirstStage, Keyring, format_secret_key, generate_master_kdf_salt, generate_secret_key, parse_secret_key } from "@web/wasm";
import { LOST_REVOCATIONS, creatorPinPrefix, creatorRegistryKey } from "@web/wasm/creatorPin";
import { FakeAgent } from "../test/fakeAgent";
import { fakePlatform, type FakePlatform } from "../test/fakeChrome";
import { loginPayload, seedAccount, type Seeded } from "../test/seed";
import { AGENT_HELLO_ONLY, Controller, RESTORE_DISCARDED, RESTORE_NOT_SAVED, ROLLBACK, SESSION_EXPIRED } from "./controller";
import { ChromeKnownStorage, WriteQueue } from "./knownStore";
import { parseRequest, type Request, type Response } from "./messages";
import { heldAccounts, parseAccount, type StoredAccount } from "./storage";

const BASE = "http://127.0.0.1:8080";
const EMAIL = "user@example.com";
/** 常駐エージェントのポリシーで、拡張に出す Vault を許可した相手。 */
const agentPeer = () => ({ origin: BASE, accountId: server.user(EMAIL).accountId });
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "another horse battery staple";
const ITEMS: RestoreScope = { accountKey: false, vaults: 0, creators: false, items: 1 };

let server: FakeServer;
let seeded: Seeded;
let platform: FakePlatform;

beforeEach(async () => {
  server = new FakeServer();
  server.accountApi = true;
  server.keyHierarchyV2 = true;
  server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
  server.install();
  platform = fakePlatform();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function seed(keyHierarchy: 1 | 2 = 2): Promise<void> {
  seeded = await seedAccount(BASE, EMAIL, PASSWORD, [
    { name: "ログイン情報", items: [{ title: "古い", username: "alice", password: "site-password-1" }] },
    { name: "本番の API キー", items: [{ title: "Prod key", username: "ops", password: "prod-secret-1" }] },
  ], { keyHierarchy });
}

const user = () => server.user(EMAIL);
const chosen = () => seeded.vaults[0]!;
const other = () => seeded.vaults[1]!;
const itemName = () => `${chosen().id}/${chosen().items[0]!.id}`;
const call = (c: Controller, req: Request): Promise<Response> => c.handle(req);
const loginRequest = (extra = {}): Request => ({
  type: "login", serverUrl: BASE, email: EMAIL, password: PASSWORD, secretKey: seeded.secretKey, storeSecretKey: true, reselect: true, ...extra,
});
const unlock = (c: Controller, password = PASSWORD) => call(c, { type: "unlock", password, secretKey: null });
/** ポップアップと同じく、画面に出した範囲を付けて確認する。 */
function confirm(c: Controller, extra: Partial<Extract<Request, { type: "confirmRestore" }>> = {}): Promise<Response> {
  const restore = c.view().restore!;
  return call(c, {
    type: "confirmRestore", serverUrl: restore.serverUrl, email: restore.email, password: PASSWORD,
    secretKey: restore.secretKeyStored ? null : seeded.secretKey, storeSecretKey: restore.storeSecretKey, shown: restore.scope, ...extra,
  });
}
async function signIn(c: Controller, password = PASSWORD): Promise<void> {
  expect((await call(c, loginRequest({ password }))).ok).toBe(true);
  const res = await call(c, { type: "select", vaultIds: [chosen().id] });
  expect(res.view.status).toBe("unlocked");
}
/** これから届く `path` の要求を待つ。 */
function requested(path: string): Promise<void> {
  const from = server.requests.length;
  return vi.waitFor(() => expect(server.requests.slice(from).some((r) => r.path.includes(path))).toBe(true));
}
const titles = (c: Controller) => c.view().items.map((i) => i.title);
const update = (title: string) =>
  seeded.other.updateItem(chosen().id, chosen().items[0]!.id, loginPayload(title, "alice", "site-password-2"));
async function rotateAccountKey(): Promise<void> {
  await seeded.other.beginAccountKeyRotation();
  for (const v of seeded.vaults) await seeded.other.rotate(v.id);
  await seeded.other.finalizeAccountKeyRotation();
}

type Ids = { accountKeyId: string | null; retiredAccountKeyIds: string[]; resets?: number };
const keysName = () => `accountKeys:${BASE}|${user().accountId}`;
const knownName = () => `known:${BASE}|${user().accountId}`;
const pinName = () => creatorPinPrefix(user().accountId, user().accountKeyId!);
const keys = () => platform.local.read(keysName()) as Ids;
type Known = { items: Record<string, [number, number]>; vaults: Record<string, [number, number]>; removed: { items: Record<string, number> }; resets?: number };
const known = () => JSON.parse(platform.local.read(knownName()) as string) as Known;
const record = () => parseAccount(platform.local.read("account"))!;
const idsOf = ({ accountKeyId, pendingAccountKeyId, retiredAccountKeyIds, resets, v1Confirmed, reverted }: StoredAccount) =>
  JSON.parse(JSON.stringify({ accountKeyId, pendingAccountKeyId, retiredAccountKeyIds, resets, v1Confirmed, reverted })) as object;
/** この拡張の控えの全部（セッションのトークンと、失効の一覧は除く）。 */
function controls(): Record<string, unknown> {
  const out = Object.fromEntries([...platform.local.values.keys()].sort().map((k) => [k, platform.local.read(k)]));
  delete out.revocations;
  if (out.account) out.account = { ...(out.account as object), refreshToken: null };
  return out;
}

/** 解錠したまま、別の端末がアカウントの鍵を作り直してアイテムを直し、拡張がログインし直して、ロックする。 */
async function rotated() {
  await seed();
  const oldId = user().accountKeyId!;
  const c = new Controller(platform);
  await signIn(c);
  const restoreOld = backupServer(server);
  await rotateAccountKey();
  await update("新しい");
  await signIn(c);
  expect(titles(c)).toEqual(["新しい"]);
  const newId = user().accountKeyId!;
  const restoreNew = backupServer(server);
  await call(c, { type: "lock" });
  return { c, oldId, newId, restoreOld, restoreNew };
}

/** ロックの解除で止まった拡張。 */
async function stopped() {
  const r = await rotated();
  r.restoreOld();
  expect(await unlock(r.c)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
  return r;
}

/** アイテムだけが古くなって止まった、解錠中の拡張。 */
async function olderItem(rekey: (() => Promise<unknown>) | null = null, password = PASSWORD) {
  await seed();
  const c = new Controller(platform);
  await signIn(c);
  const older = backupServer(server);
  if (rekey) {
    // 鍵を替えたあと、拡張もログインし直して、替わった鍵を控える。
    await rekey();
    await signIn(c, password);
  }
  const restore = backupServer(server);
  await update("新しい");
  await call(c, { type: "sync" });
  restore();
  await call(c, { type: "sync" });
  expect(c.view().restore?.scope).toEqual(ITEMS);
  return { c, restore, older };
}

describe("鍵の設定で止まったとき", () => {
  it("ロックの解除：復元を確認すると使い始められ、別の状態に戻されたらまた止まる", async () => {
    const { c, oldId, newId, restoreOld, restoreNew } = await stopped();
    expect(c.view().restore).toMatchObject({ email: EMAIL, scope: ACCOUNT_KEY_SCOPE, secretKeyStored: true });
    const before = record();

    const res = await confirm(c);
    expect(res).toMatchObject({ ok: true, view: { status: "unlocked", restored: { confirmed: true, accountKey: true } } });
    expect(res.view.restore).toBeUndefined();
    expect(titles(c)).toEqual(["古い"]);
    expect(keys()).toMatchObject({ accountKeyId: oldId, retiredAccountKeyIds: [newId], resets: 1 });
    expect(known()).toMatchObject({ resets: 1 });
    expect(known().vaults[chosen().id]![0]).toBe(1);
    expect(known().items[itemName()]![0]).toBe(1);
    // 選んだ Vault と保存した Secret Key は変えず、選ばなかった Vault の鍵も Master Key も残さない。
    expect(record()).toMatchObject({ vaultIds: before.vaultIds, secretKey: before.secretKey });
    expect(c.holdsVaultKey(other().id)).toBe(false);
    expect(c.holdsAccountOrMasterKey()).toBe(false);
    await call(c, { type: "lock" });
    expect((await unlock(c)).ok).toBe(true);

    // 前の新しい状態に戻し直しても止まり、同じ確認で使える（続けて 2 回、違うバックアップに戻る）。
    await call(c, { type: "lock" });
    restoreNew();
    expect(await unlock(c)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c)).toEqual(["新しい"]);
    expect(keys()).toMatchObject({ accountKeyId: newId, retiredAccountKeyIds: [oldId], resets: 2 });
    await call(c, { type: "lock" });
    restoreOld();
    expect((await unlock(c)).ok).toBe(false);
  });

  it("復元でセッションが無くなっていたら、ログインし直しになり、そこから確認に進める", async () => {
    const { c, oldId, restoreOld } = await rotated();
    restoreOld();
    for (const s of server.sessions.values()) s.revoked = true;
    const out = await unlock(c);
    expect(out.view).toMatchObject({ status: "needsLogin", notices: [SESSION_EXPIRED] });
    expect(out.view.restore).toBeUndefined();
    const relogin = await call(c, loginRequest({ secretKey: null, reselect: false }));
    expect(relogin).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK, view: { status: "needsLogin" } });
    expect((await confirm(c)).view.status).toBe("unlocked");
    expect(titles(c)).toEqual(["古い"]);
    expect(keys()).toMatchObject({ accountKeyId: oldId });
  });

  it("ログアウトしたあとのログイン：確認すると Vault を選ぶ画面になる", async () => {
    const { c, restoreOld } = await rotated();
    await call(c, { type: "logout" });
    restoreOld();
    expect((await call(c, loginRequest())).view).toMatchObject({ status: "signedOut", restore: { secretKeyStored: false, storeSecretKey: true } });
    const res = await confirm(c);
    expect(res.view.status).toBe("selecting");
    expect(res.view.candidates).toHaveLength(2);
    await call(c, { type: "select", vaultIds: [chosen().id] });
    expect(titles(c)).toEqual(["古い"]);
    expect(record().secretKey).not.toBeNull();
  });

  it.each<[string, string | null, (c: Controller) => Promise<Response>]>([
    ["パスワードが違う", RESTORE_WRONG_PASSWORD, (c) => confirm(c, { password: "wrong password" })],
    ["Secret Key が違う", RESTORE_WRONG_PASSWORD, (c) => confirm(c, { secretKey: format_secret_key(generate_secret_key()) })],
    ["ラップを開けない", RESTORE_WRONG_PASSWORD, (c) => {
      user().accountKeyId = "0".repeat(32);
      return confirm(c);
    }],
    ["鍵の設定を取れない", null, (c) => {
      server.failNext((_m, path) => path.endsWith("/account/master-kdf"), "network");
      return confirm(c);
    }],
    ["Vault とアイテムを取れない", null, (c) => {
      server.failNext((_m, path) => path.endsWith("/sync"), "network");
      return confirm(c);
    }],
    ["保存できない", RESTORE_NOT_SAVED, (c) => {
      platform.local.beforeSet = async (key) => {
        if (key === keysName()) throw new Error("quota");
      };
      return confirm(c);
    }],
  ])("%s なら、控えを 1 つも変えず、やり直せる", async (_name, error, attempt) => {
    const { c, oldId } = await stopped();
    const before = controls();
    const res = await attempt(c);
    expect(res.ok).toBe(false);
    if (error !== null) expect(res).toMatchObject({ error });
    expect(controls()).toEqual(before);
    expect(res.view.restore?.scope).toEqual(ACCOUNT_KEY_SCOPE);
    platform.local.beforeSet = null;
    user().accountKeyId = oldId;
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c)).toEqual(["古い"]);
  });

  it("確かめているあいだにサーバの状態が変わったら、控えを変えない", async () => {
    const { c, restoreNew } = await stopped();
    const before = controls();
    const release = server.hold((_m, path) => path.endsWith("/account/master-kdf"), true);
    const reached = requested("/account/master-kdf");
    const confirming = confirm(c);
    await reached;
    restoreNew();
    release();
    expect(await confirming).toMatchObject({ ok: false, error: RESTORE_CONFLICT });
    expect(controls()).toEqual(before);
  });

  it("確かめたあとに別の状態に変わったら、確かめた状態を控え、変わった状態では止まる", async () => {
    const { c, oldId, newId, restoreNew } = await stopped();
    // 控えを書いているあいだに変わる。
    platform.local.beforeSet = async (key) => {
      if (key === keysName()) restoreNew();
    };
    expect(await confirm(c)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK, view: { restore: { scope: ACCOUNT_KEY_SCOPE } } });
    platform.local.beforeSet = null;
    expect(keys()).toMatchObject({ accountKeyId: oldId, retiredAccountKeyIds: [newId], resets: 1 });
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });

  it("第 2 段のコストが下がって止まったときも、確認すると使える", async () => {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const restore = backupServer(server);
    await replaceMaster(PASSWORD, { memory_kib: 256, iterations: 1, parallelism: 1 });
    await call(c, { type: "lock" });
    expect((await unlock(c)).ok).toBe(true);
    await call(c, { type: "lock" });
    restore();
    expect(await unlock(c)).toMatchObject({ ok: false, error: COST_LOWERED, view: { restore: { scope: ACCOUNT_KEY_SCOPE } } });
    expect(await call(c, loginRequest())).toMatchObject({ ok: false, error: COST_LOWERED, view: { restore: { scope: ACCOUNT_KEY_SCOPE } } });
    // 控えを書いたあとの続きが止まっても、下がったコストの記録で、普通にロックを解除できる。
    let kdfReads = 0;
    server.failNext((_m, path) => path.endsWith("/account/master-kdf") && ++kdfReads > 1, "network");
    expect((await confirm(c)).ok).toBe(false);
    expect(record().masterKdf).toEqual(user().masterKdf);
    expect((await unlock(c)).view.status).toBe("unlocked");
  });

  it("作り直しの途中のバックアップに戻ったら、保留の鍵も確かめて控え、その一覧の確認値を外す", async () => {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const pending = await seeded.other.beginAccountKeyRotation();
    const accountKeyId = user().accountKeyId!;
    const restore = backupServer(server);
    for (const v of seeded.vaults) await seeded.other.rotate(v.id);
    await seeded.other.finalizeAccountKeyRotation();
    await signIn(c);
    const pinKey = creatorPinPrefix(user().accountId, pending);
    await platform.local.set({ [pinKey]: "確定のあとの確認値" });
    await call(c, { type: "lock" });
    restore();
    await unlock(c);
    expect((await confirm(c)).view.status).toBe("unlocked");
    expect(keys()).toMatchObject({ accountKeyId, pendingAccountKeyId: pending, retiredAccountKeyIds: [] });
    expect(platform.local.read(pinKey)).toBeNull();
  });

  it.each([["確認値と写し", true], ["写しだけ", false]])(
    "前の確定のあとに失効まで確かめた%sがあっても、復元を確認すれば、続きから確定した一覧を受け入れる", async (_, withPin) => {
      await seed();
      const c = new Controller(platform);
      await signIn(c);
      await seeded.other.beginAccountKeyRotation();
      const restore = backupServer(server);
      for (const v of seeded.vaults) await seeded.other.rotate(v.id);
      await seeded.other.finalizeAccountKeyRotation();
      const finalized = backupServer(server);
      const next: CreatorRegistry[] = [];
      const publish = (into?: CreatorRegistry[]) => addPublicVaultWrap(server, BASE, EMAIL, PASSWORD, seeded.secretKey, chosen().id, into);
      const trust = () => platform.local.set({ [pinName()]: JSON.stringify(server.creatorCheckpoints.get(EMAIL)) });
      await publish(next);
      await trust();
      server.creatorRegistries.set(EMAIL, next[0]!);
      server.creatorCheckpoints.set(EMAIL, checkpointOf(next[0]!));
      await call(c, loginRequest());
      await call(c, { type: "select", vaultIds: [other().id] });
      const [pinKey, copyKey] = [pinName(), creatorRegistryKey(user().accountId, user().accountKeyId!)];
      expect(JSON.parse(platform.local.read(copyKey) as string)).toEqual(next[0]);
      if (!withPin) await platform.local.remove([pinKey]);
      await call(c, { type: "lock" });
      restore();
      await unlock(c);
      expect((await confirm(c)).ok).toBe(true);
      expect([platform.local.read(pinKey) ?? null, platform.local.read(copyKey) ?? null]).toEqual([null, null]);

      // 別の端末が続きから確定し、新しい署名鍵で Vault を作った。
      finalized();
      await publish();
      await trust();
      const { view } = await call(c, loginRequest());
      expect(view.restore).toBeUndefined();
      expect(view.notices).not.toContain(LOST_REVOCATIONS);
      await call(c, { type: "select", vaultIds: [chosen().id] });
      expect(titles(c)).toEqual(["古い"]);
    },
  );
});

/** 別の端末がマスターパスワードか第 2 段を替えたことにする（Account Key は同じ。第 2 段のソルトは新しくなる）。 */
async function replaceMaster(password: string, cost: { memory_kib: number; iterations: number; parallelism: number } = user().masterKdf!): Promise<void> {
  const pw = utf8(password);
  const { kdf } = user();
  const stage = KdfFirstStage.derive(pw, parse_secret_key(seeded.secretKey)!, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  const salt = generate_master_kdf_salt();
  const authKey = toBase64Url(stage.take_auth_key());
  const ring = stage.keyring_v2(cost.memory_kib, cost.iterations, cost.parallelism, salt);
  Object.assign(user(), {
    authKey,
    masterKdf: { memory_kib: cost.memory_kib, iterations: cost.iterations, parallelism: cost.parallelism, salt: toBase64Url(salt) },
    masterGeneration: user().masterGeneration + 1,
    wrappedAccountKey: seeded.other.keyring.wrap_account_key_for(ring),
  });
  ring.free();
  stage.free();
}

describe("Vault とアイテムだけが止まったとき", () => {
  it("アイテム：解錠したまま確認すると開ける。そのあと古い版に戻されたら、また止まる", async () => {
    const { c, restore } = await olderItem();
    expect(titles(c)).toEqual([]);
    expect(c.view()).toMatchObject({ notices: [ROLLBACK], restore: { scope: ITEMS, secretKeyStored: true } });

    expect((await confirm(c)).view).toMatchObject({
      status: "unlocked", notices: [], restored: { confirmed: true, accountKey: false, vaults: 0 },
    });
    expect(titles(c)).toEqual(["古い"]);
    expect(c.view().restore).toBeUndefined();
    // 案内は、service worker が止まっても閉じるまで残る。
    const again = new Controller(platform);
    expect((await call(again, { type: "getState" })).view.restored).toMatchObject({ confirmed: true });
    expect((await call(again, { type: "dismissRestoreNotice" })).view.restored).toBeUndefined();
    const later = new Controller(platform);
    expect((await call(later, { type: "getState" })).view.restored).toBeUndefined();

    await update("もう一度");
    await call(later, { type: "sync" });
    expect(known().items[itemName()]![0]).toBe(2);
    restore();
    await call(later, { type: "sync" });
    expect(later.view().restore?.scope).toEqual(ITEMS);
  });

  it("食い違いが無くなったら、入口も消える", async () => {
    const { c } = await olderItem();
    await update("新しい");
    await call(c, { type: "sync" });
    expect(titles(c)).toEqual(["新しい"]);
    expect(c.view().restore).toBeUndefined();
  });

  it("Vault の鍵の世代：ロックの解除でも同期でもログインでも入口が出て、案内はローテーションするまで残る", async () => {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const restore = backupServer(server);
    await seeded.other.rotate(chosen().id);
    await unlock(c);
    expect(known().vaults[chosen().id]![0]).toBe(2);
    restore();
    const scope = { ...ITEMS, vaults: 1, items: 0 };
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toEqual(scope);
    await call(c, { type: "lock" });
    expect(c.view().restore).toBeUndefined();
    expect((await unlock(c)).view).toMatchObject({ status: "locked", restore: { scope } });
    expect((await call(c, loginRequest())).view).toMatchObject({ status: "selecting", restore: { scope, secretKeyStored: true } });

    expect((await confirm(c)).view).toMatchObject({ status: "unlocked", restored: { vaults: 1 } });
    expect(titles(c)).toEqual(["古い"]);
    await call(c, { type: "dismissRestoreNotice" });
    const again = new Controller(platform);
    expect((await call(again, { type: "getState" })).view.restored).toEqual({ confirmed: false, accountKey: false, vaults: 1 });
    await vi.waitFor(() => expect(again.view().syncing).toBe(false));
    Object.assign(seeded, { other: await otherDevice() });
    await seeded.other.rotate(chosen().id);
    expect((await unlock(again)).view.restored).toBeUndefined();
  });

  it("開けなかった Vault とアイテムの控えは残り、古い版のまま届いたら断る", async () => {
    const { c } = await stopped();
    const good = { ...server.vaults.get(chosen().id)! };
    server.vaults.get(chosen().id)!.wrapped_key = server.vaults.get(other().id)!.wrapped_key;
    expect((await confirm(c)).view.status).toBe("selecting");
    expect(known().vaults[other().id]![0]).toBe(1);
    expect(known().vaults[chosen().id]![0]).toBe(2);
    expect(known().items[itemName()]![0]).toBe(2);
    server.vaults.set(good.id, good);
    expect((await call(c, loginRequest())).view.restore?.scope).toMatchObject({ vaults: 1 });
  });

  it("確認のためにほかの Vault を開いても、そのアイテムは平文にしない", async () => {
    const { c } = await stopped();
    const decrypt = vi.spyOn(Keyring.prototype, "decrypt_item");
    await confirm(c);
    expect(new Set(decrypt.mock.calls.map(([vaultId]) => vaultId))).toEqual(new Set([chosen().id]));
    expect(c.holdsVaultKey(other().id)).toBe(false);
  });

  it("バックアップのあとに消したアイテムも、控えた版が前の削除の記録で消えず、次の巻き戻しに気づける", async () => {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const older = backupServer(server);
    const item = await update("2 つ目");
    await call(c, { type: "sync" });
    const restore = backupServer(server);
    await seeded.other.api.deleteItem(chosen().id, item.id, item.version, true);
    await seeded.other.rotate(chosen().id);
    await call(c, { type: "sync" });
    expect(known().removed.items[itemName()]).toBeGreaterThan(0);
    await unlock(c);
    restore();
    // 復元のあとの別の変更で、サーバの変更番号が前の削除の番号を追い越す（アイテムの変更番号は古いまま）。
    server.seq += 100;
    server.vaults.get(chosen().id)!.sync_cursor = ++server.seq;
    await call(c, { type: "sync" });
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c)).toEqual(["2 つ目"]);
    await call(c, { type: "lock" });
    older();
    await unlock(c);
    expect(known().items[itemName()]![0]).toBe(2);
    expect(c.view().restore?.scope).toEqual(ITEMS);
  });
});

/** バックアップに戻したあとの、別の端末（鍵束を開き直す）。 */
async function otherDevice() {
  const { OtherDevice } = await import("../test/seed");
  const api = new ApiClient({ baseUrl: BASE, credentials: "omit" });
  const { kdf, masterKdf, authKey, accountKeyId, wrappedAccountKey } = user();
  const stage = KdfFirstStage.derive(utf8(PASSWORD), parse_secret_key(seeded.secretKey)!, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  await api.login(EMAIL, toBase64Url(stage.take_auth_key()), "other");
  const ring = stage.keyring_v2(masterKdf!.memory_kib, masterKdf!.iterations, masterKdf!.parallelism, fromBase64Url(masterKdf!.salt));
  ring.unlock_account_key_with_master(accountKeyId!, wrappedAccountKey!);
  for (const v of server.vaults.values()) ring.unlock_vault_with_account_key(v.id, BigInt(v.key_epoch), v.wrapped_key);
  return new OtherDevice(api, ring, { key_hierarchy: 2, account_key_id: accountKeyId! }, authKey);
}

describe("署名鍵の一覧が戻ったとき", () => {
  /** 公開鍵ラップの Vault を、確かめた一覧で開いた拡張。`newer` は署名鍵を失効させたあとの一覧。 */
  async function publicVault() {
    await seed();
    const revocations: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, BASE, EMAIL, PASSWORD, seeded.secretKey, chosen().id, revocations);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    await platform.local.set({ [pinName()]: JSON.stringify(pin) });
    const c = new Controller(platform);
    await signIn(c);
    return { c, pin, next: revocations, newer: revocations[0]!, older: server.creatorRegistries.get(EMAIL)! };
  }
  const pinVersion = () => (JSON.parse(platform.local.read(pinName()) as string) as { version: number }).version;
  /** 新しい一覧を確かめてから、前の一覧に戻す。 */
  async function rolledBack() {
    const p = await publicVault();
    server.creatorRegistries.set(EMAIL, p.newer);
    expect((await call(p.c, loginRequest())).view.restore).toBeUndefined();
    await call(p.c, { type: "cancelSelect" });
    expect(pinVersion()).toBe(2);
    server.creatorRegistries.set(EMAIL, p.older);
    return p;
  }
  const scope = { accountKey: false, vaults: 1, creators: true, items: 0 };

  it("同期・ロックの解除・ログインのどれでも入口が出て、確認すると開け、確認値を MAC を確かめた一覧に合わせる", async () => {
    const { c } = await rolledBack();
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toMatchObject({ creators: true });
    await call(c, { type: "lock" });
    expect((await unlock(c)).view.restore?.scope).toMatchObject({ creators: true });
    expect((await call(c, loginRequest())).view).toMatchObject({ status: "selecting", restore: { scope } });
    expect((await confirm(c)).view.status).toBe("unlocked");
    expect(titles(c)).toEqual(["古い"]);
    expect(pinVersion()).toBe(1);
    await call(c, { type: "lock" });
    expect((await unlock(c)).ok).toBe(true);
  });

  describe("版は新しいのに、前に確かめた失効が消えているとき（#401）", () => {
    const copyName = () => creatorRegistryKey(user().accountId, user().accountKeyId!);
    const copy = () => JSON.parse(platform.local.read(copyName()) as string) as CreatorRegistry;
    const serve = (registry: CreatorRegistry) => {
      server.creatorRegistries.set(EMAIL, registry);
      server.creatorCheckpoints.set(EMAIL, checkpointOf(registry));
    };
    /** 失効させた一覧（版 2）まで確かめてから、失効が消えた版 3 に替える。 */
    async function lost(registry = 1) {
      const p = await publicVault();
      serve(p.newer);
      await call(p.c, loginRequest());
      await call(p.c, { type: "cancelSelect" });
      expect(copy()).toEqual(p.newer);
      serve(p.next[registry]!);
      return p;
    }

    it.each([["有効に戻った", 1], ["一覧から消えた", 4]])("%s一覧を受け入れず、何度ログインしても止まる", async (_, registry) => {
      const { c, newer } = await lost(registry);
      for (let i = 0; i < 2; i += 1) {
        const { view } = await call(c, loginRequest());
        expect(view).toMatchObject({ status: "selecting", restore: { scope } });
        expect(view.notices).toContain(LOST_REVOCATIONS);
        // 公開鍵ラップの Vault を選ばずにログインを終えても、写しは残る。
        await call(c, { type: "select", vaultIds: [other().id] });
        expect(c.holdsVaultKey(chosen().id)).toBe(false);
        expect(pinVersion()).toBe(2);
        expect(copy()).toEqual(newer);
      }
    });

    it("写しの版が大きく書き換えられていても、検査から外さず、確かめた一覧で書き直す", async () => {
      const { c, newer, next } = await lost();
      await platform.local.set({ [copyName()]: JSON.stringify({ ...newer, version: 99 }) });
      expect((await call(c, loginRequest())).view.restore?.scope).toMatchObject({ creators: true });
      await call(c, { type: "cancelSelect" });
      serve(next[2]!);
      expect((await call(c, loginRequest())).view.restore).toBeUndefined();
      expect(copy()).toEqual(next[2]);
    });

    it("CLI で一覧を戻せば、確認しなくても通る", async () => {
      const { c, next } = await lost();
      await call(c, loginRequest());
      await call(c, { type: "cancelSelect" });
      serve(next[3]!);
      const { view } = await call(c, loginRequest());
      expect(view.restore).toBeUndefined();
      expect(view.notices).not.toContain(LOST_REVOCATIONS);
      expect(pinVersion()).toBe(4);
      expect(copy()).toEqual(next[3]);
    });

    it("復元を確認すると開け、有効に戻った署名鍵の数を知らせる", async () => {
      const { c, next } = await lost();
      await call(c, loginRequest());
      const { view } = await confirm(c);
      expect(view).toMatchObject({ status: "unlocked", restored: { confirmed: true, signers: 1 } });
      expect(titles(c)).toEqual(["古い"]);
      expect(copy()).toEqual(next[1]);
      // service worker が止まっても、案内は残る。
      const again = new Controller(platform);
      await call(again, { type: "sync" });
      expect(again.view().restored).toMatchObject({ signers: 1 });
      await call(again, { type: "lock" });
      expect((await unlock(again)).ok).toBe(true);
    });

    it("もう一度確認しても、まだ有効な署名鍵の知らせは残る", async () => {
      const { c, older } = await lost();
      await call(c, loginRequest());
      await confirm(c);
      serve({ ...older });
      await call(c, loginRequest());
      expect((await confirm(c)).view).toMatchObject({ status: "unlocked", restored: { confirmed: true, signers: 1 } });
    });

    it("アカウントの鍵を作り直したら、ログインし直したあとに署名鍵の知らせを出さない", async () => {
      const { c } = await lost();
      await call(c, loginRequest());
      expect((await confirm(c)).view.restored).toMatchObject({ signers: 1 });
      await rotateAccountKey();
      await signIn(c);
      expect(c.view().restored).toMatchObject({ confirmed: true });
      expect(c.view().restored?.signers).toBeUndefined();
      const again = new Controller(platform);
      await call(again, { type: "sync" });
      expect(again.view().restored?.signers).toBeUndefined();
    });

    it("公開鍵ラップの Vault を選んでいなくても、CLI で戻したあとのログインで、知らせが消える", async () => {
      const { c, next } = await lost();
      await call(c, loginRequest());
      await confirm(c);
      await call(c, loginRequest());
      expect((await call(c, { type: "select", vaultIds: [other().id] })).view.restored).toMatchObject({ signers: 1 });
      serve(next[3]!);
      await call(c, loginRequest());
      const { view } = await call(c, { type: "select", vaultIds: [other().id] });
      expect(view.restored).toMatchObject({ confirmed: true });
      expect(view.restored?.signers).toBeUndefined();
      // service worker が止まっても、消えたまま。
      const again = new Controller(platform);
      await call(again, { type: "sync" });
      expect(again.view().restored?.signers).toBeUndefined();
    });

    it("ふつうの登録では止まらない。写しの無い拡張は、版とダイジェストだけで比べる", async () => {
      const { c, pin, next } = await lost(2);
      expect((await call(c, loginRequest())).view.restore).toBeUndefined();
      expect(copy()).toEqual(next[2]);
      await call(c, { type: "cancelSelect" });
      await platform.local.remove([copyName()]);
      await platform.local.set({ [pinName()]: JSON.stringify(pin) });
      serve(next[1]!);
      expect((await call(c, loginRequest())).view.restore).toBeUndefined();
      expect(copy()).toEqual(next[1]);
    });
  });

  it("MAC の合わない一覧には、確認値を合わせない", async () => {
    const { c, older, newer } = await rolledBack();
    server.creatorRegistries.set(EMAIL, { ...older, mac: newer.mac });
    await call(c, loginRequest());
    await confirm(c);
    expect(pinVersion()).toBe(2);
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
  });

  it("確認値を取り込んでいない拡張では、確認しても信頼の起点を作らない", async () => {
    const { c } = await publicVault();
    await platform.local.remove([pinName()]);
    await call(c, { type: "lock" });
    const res = await call(c, { ...loginRequest(), type: "confirmRestore", shown: ACCOUNT_KEY_SCOPE } as Request);
    expect(res).toMatchObject({ ok: true, view: { status: "selecting" } });
    expect(platform.local.read(pinName())).toBeUndefined();
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
  });

  it("保存の直後に止まっても、記録に残った新しい一覧で確認値を進めない", async () => {
    const { c, newer } = await rolledBack();
    await call(c, { type: "lock" });
    const internals = c as unknown as { account: StoredAccount };
    internals.account = { ...internals.account, creatorRegistry: newer };
    let kdfReads = 0;
    server.hold((_m, path) => path.endsWith("/account/master-kdf") && ++kdfReads > 1);
    void call(c, { ...loginRequest(), type: "confirmRestore", shown: ACCOUNT_KEY_SCOPE } as Request);
    await vi.waitFor(() => expect(pinVersion()).toBe(1));
    const again = new Controller(platform);
    expect((await unlock(again)).ok).toBe(false);
    expect(pinVersion()).toBe(1);
    await signIn(again);
    expect(titles(again)).toEqual(["古い"]);
  });

  it("控えた公開鍵の世代が古くなったときも入口が出て、確認すると開ける", async () => {
    await publicVault();
    const saved = platform.local.read("account") as StoredAccount;
    await platform.local.set({ account: { ...saved, accountEncryption: { ...saved.accountEncryption!, last_generation: 2, key: { ...saved.accountEncryption!.key!, generation: 2 } } } });
    await platform.session.clear();
    const c = new Controller(platform);
    expect((await call(c, loginRequest())).view.restore?.scope).toEqual({ ...scope, creators: false });
    // アイテムだけを出して聞いたのなら、受け入れない。
    expect(await confirm(c, { shown: ITEMS })).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER });
    expect(record().accountEncryption?.last_generation).toBe(2);
    // 続きが止まっても、確認で読んだ世代が下限として残る。
    let kdfReads = 0;
    server.failNext((_m, path) => path.endsWith("/account/master-kdf") && ++kdfReads > 1, "network");
    expect((await confirm(c)).ok).toBe(false);
    expect(keys().resets).toBe(1);
    expect(record().accountEncryption).toEqual(server.accountEncryption.get(EMAIL));
    expect((await call(c, loginRequest({ reselect: false }))).view.status).toBe("unlocked");
    expect(titles(c)).toEqual(["古い"]);
  });

  it("アイテムだけを出して聞いたら、前の一覧は受け入れない", async () => {
    const { c } = await rolledBack();
    await call(c, { type: "lock" });
    expect((await unlock(c)).view.restore?.scope).toMatchObject({ creators: true });
    const before = controls();
    const res = await call(c, { ...loginRequest(), type: "confirmRestore", shown: ITEMS } as Request);
    expect(res).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { creators: true } } } });
    expect(controls()).toEqual(before);
  });
});

describe("版 1 のころのバックアップに戻ったとき", () => {
  async function backToV1() {
    await seed(1);
    const c = new Controller(platform);
    await signIn(c);
    const restore = backupServer(server);
    await upgradeAccountToV2(EMAIL, PASSWORD, seeded.secretKey, BASE);
    await signIn(c);
    const newId = user().accountKeyId!;
    await call(c, { type: "lock" });
    restore();
    expect(await unlock(c)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    return { c, newId };
  }

  it("Vault を開けたら通し、版 2 に切り替えるまで版 1 を受け付け、そのあと版 1 に戻ったら止まる", async () => {
    const { c, newId } = await backToV1();
    expect((await confirm(c)).view.status).toBe("unlocked");
    expect(keys()).toMatchObject({ accountKeyId: null, retiredAccountKeyIds: [newId], v1Confirmed: true });
    const again = new Controller(platform);
    await call(again, { type: "lock" });
    expect((await unlock(again)).ok).toBe(true);
    const v1 = backupServer(server);
    await upgradeAccountToV2(EMAIL, PASSWORD, seeded.secretKey, BASE);
    await signIn(again);
    expect(keys()).not.toHaveProperty("v1Confirmed");
    expect(record()).not.toHaveProperty("v1Confirmed");
    await call(again, { type: "lock" });
    v1();
    expect(await unlock(again)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
  });

  it.each<[string, string, () => void]>([
    ["Vault を開けない", RESTORE_WRONG_PASSWORD, () => {
      for (const v of server.vaults.values()) v.wrapped_key = v.wrapped_key.slice(0, -4) + "AAAA";
    }],
    ["Vault が隠された", RESTORE_VAULTS_MISSING, () => {
      server.vaults.clear();
      server.items.clear();
    }],
  ])("%s なら、控えを変えない", async (_name, error, tamper) => {
    const { c } = await backToV1();
    const before = controls();
    tamper();
    expect(await confirm(c)).toMatchObject({ ok: false, error });
    expect(controls()).toEqual(before);
  });

  it("控えにもサーバにも Vault が無ければ通す", async () => {
    await seed(1);
    server.vaults.clear();
    server.items.clear();
    await platform.local.set({ [keysName()]: { accountKeyId: "a".repeat(32), pendingAccountKeyId: null, retiredAccountKeyIds: [] } });
    const c = new Controller(platform);
    expect(await call(c, loginRequest())).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect(await confirm(c)).toMatchObject({ ok: true, view: { status: "selecting" } });
    expect(keys()).toMatchObject({ retiredAccountKeyIds: ["a".repeat(32)], v1Confirmed: true });
  });
});

describe("画面に出した範囲より重い巻き戻し", () => {
  /** アイテムだけが止まった拡張で確認を始め、鍵の設定を答える前に `tamper` でサーバを替える。 */
  async function widen(c: Controller, tamper: () => void, password = PASSWORD): Promise<Response> {
    const release = server.hold((_m, path) => path.endsWith("/account/master-kdf"));
    const reached = requested("/account/master-kdf");
    const confirming = confirm(c, { password });
    await reached;
    tamper();
    release();
    return confirming;
  }

  it.each<[string, () => Promise<unknown>, Partial<RestoreScope>]>([
    ["前の Account Key", rotateAccountKey, { accountKey: true }],
    ["前の世代の Vault の鍵", () => seeded.other.rotate(chosen().id), { accountKey: false, vaults: 1 }],
  ])("確認の途中で%s に戻されたら、控えを書かずに止め、広げた範囲で聞き直す", async (_name, rekey, found) => {
    const { c, older } = await olderItem(rekey);
    const before = controls();
    const generation = user().masterGeneration;
    const res = await widen(c, () => {
      older();
      // 世代の番号は、今のものを名乗る。
      user().masterGeneration = generation;
    });
    expect(res).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { status: "unlocked", restore: { scope: found } } });
    expect(controls()).toEqual(before);
    // 広げた範囲で確認し直すと通る。
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c)).toEqual(["古い"]);
  });

  it("世代の番号を偽って変える前のマスターパスワードに戻されても、受け入れない", async () => {
    const { c, older } = await olderItem(() => replaceMaster(NEW_PASSWORD), NEW_PASSWORD);
    const before = controls();
    const generation = user().masterGeneration;
    // 認証の前に戻し、前のパスワードを入れさせる。
    older();
    user().masterGeneration = generation;
    const res = await confirm(c, { password: PASSWORD });
    expect(res).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true } } } });
    expect(controls()).toEqual(before);
    expect((await confirm(c, { password: PASSWORD })).ok).toBe(true);
  });

  it("別に置いた控えが無くても、選ぶ画面で開いた Account Key と比べる", async () => {
    const { c, restoreOld, restoreNew } = await rotated();
    restoreNew();
    // 前に Vault の鍵だけを確かめた版の控えにする（Account Key の ID が無く、アカウントの記録も無い）。
    await call(c, { type: "logout" });
    await platform.local.remove([keysName()]);
    const revisions = known();
    revisions.vaults[other().id] = [9, 1];
    await platform.local.set({ [knownName()]: JSON.stringify(revisions) });
    const again = new Controller(platform);
    expect((await call(again, loginRequest())).view.restore?.scope).toMatchObject({ accountKey: false, vaults: 1 });
    const generation = user().masterGeneration;
    const res = await widen(again, () => {
      restoreOld();
      user().masterGeneration = generation;
    });
    expect(res).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true } } } });
    expect(platform.local.read(keysName())).toBeUndefined();
  });
});

describe("確認が 1 回失敗したあとの、比べる相手", () => {
  /**
   * 別の端末が `rekey` で鍵を替えたあと、拡張が選ぶ画面まで進んだところ。拡張の保存した控えは、替える前のまま。Vault が
   * 1 つ古い世代で届くので、選ぶ画面に「Vault 1 個」の入口が出ている。
   */
  async function selecting(rekey: () => Promise<unknown>, password: string, loggedOut: boolean) {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const older = backupServer(server);
    await rekey();
    if (loggedOut) await call(c, { type: "logout" });
    else await call(c, { type: "lock" });
    const revisions = known();
    revisions.vaults[other().id] = [9, 1];
    await platform.local.set({ [knownName()]: JSON.stringify(revisions) });
    const again = new Controller(platform);
    const res = await call(again, loginRequest({ password }));
    expect(res.view).toMatchObject({ status: "selecting", restore: { scope: { accountKey: false, vaults: 1 } } });
    const generation = user().masterGeneration;
    /** 替える前の状態に戻し、世代の番号は今のものを名乗る。 */
    const rollBack = () => {
      older();
      user().masterGeneration = generation;
    };
    return { c: again, rollBack };
  }
  const SHOWN = { accountKey: false, vaults: 1, creators: false, items: 0 };
  const attempt = (c: Controller, password: string) =>
    call(c, { ...loginRequest({ password }), type: "confirmRestore", shown: SHOWN } as Request);
  const isLogin = (_m: string, path: string) => path.endsWith("/auth/login");

  const failures: [string, (c: Controller, password: string) => Promise<unknown>][] = [
    ["違うパスワード", (c) => attempt(c, "wrong password")],
    ["500", (c, password) => {
      server.failNext(isLogin, "server");
      return attempt(c, password);
    }],
    ["通信の失敗", (c, password) => {
      server.failNext((_m, path) => path.endsWith("/sync"), "network");
      return attempt(c, password);
    }],
    ["確認の途中のロック", async (c, password) => {
      const release = server.hold((_m, path) => path.endsWith("/sync"));
      const reached = requested("/sync");
      const confirming = attempt(c, password);
      await reached;
      await c.lock(null);
      release();
      return confirming;
    }],
    ["2 段階認証の承認の取りやめ", async (c, password) => {
      server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
      platform.openTab = async () => undefined;
      expect((await attempt(c, password)).view.status).toBe("approving");
      await call(c, { type: "cancelApproval" });
      server.recoveryCodes.clear();
      return { ok: false };
    }],
    ["2 段階認証の承認の期限切れ", async (c, password) => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
      platform.openTab = async () => undefined;
      await attempt(c, password);
      server.dropPendingLogins();
      await vi.advanceTimersByTimeAsync(3000);
      vi.useRealTimers();
      expect(c.view().status).not.toBe("approving");
      server.recoveryCodes.clear();
      return { ok: false };
    }],
  ];
  const rekeys: [string, () => Promise<unknown>, string][] = [
    ["前の Account Key", rotateAccountKey, PASSWORD],
    ["変える前のマスターパスワード", () => replaceMaster(NEW_PASSWORD), NEW_PASSWORD],
  ];
  const cases = failures.flatMap(([failure, fail]) => rekeys.map(([name, rekey, password]) => ({ failure, fail, name, rekey, password })));

  it.each(cases)("$failure のあとの 2 回目で $name に戻されたら、聞き直す", async ({ fail, rekey, password }) => {
    for (const loggedOut of [true, false]) {
      server = new FakeServer();
      Object.assign(server, { accountApi: true, keyHierarchyV2: true, kdfTarget: { memory_kib: 128, iterations: 1, parallelism: 1 } });
      server.install();
      platform = fakePlatform();
      const { c, rollBack } = await selecting(rekey, password, loggedOut);
      expect(await fail(c, password)).toMatchObject({ ok: false });
      const before = controls();
      rollBack();
      expect(await attempt(c, PASSWORD)).toMatchObject({
        ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true } } },
      });
      expect(controls()).toEqual(before);
      // 広げた範囲で確認し直すと通り、比べる相手も捨てる。
      expect((await confirm(c)).ok).toBe(true);
      expect((c as unknown as { openedKeys: unknown[] }).openedKeys).toEqual([]);
    }
  });

  it("失敗のあとも鍵が替わっていなければ、範囲を広げずに通る", async () => {
    const { c } = await selecting(rotateAccountKey, PASSWORD, false);
    await attempt(c, "wrong password");
    expect((await attempt(c, PASSWORD)).ok).toBe(true);
  });

  it("失敗のあとに普通のログインで前の鍵を開いても、比べる相手は弱くならない", async () => {
    const { c, rollBack } = await selecting(rotateAccountKey, PASSWORD, true);
    await attempt(c, "wrong password");
    rollBack();
    expect((await call(c, loginRequest())).view.restore?.scope).toMatchObject({ accountKey: false });
    expect(await attempt(c, PASSWORD)).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER });
  });

  it("失敗のあとに普通のロックの解除で新しいパスワードを確かめたら、それとも比べる", async () => {
    const { c } = await olderItem();
    await confirm(c, { password: "wrong password" });
    const old = structuredClone(user());
    await replaceMaster(NEW_PASSWORD);
    await call(c, { type: "lock" });
    await unlock(c, NEW_PASSWORD);
    expect(c.view().restore?.scope).toEqual(ITEMS);
    Object.assign(user(), old, { masterGeneration: user().masterGeneration });
    expect(await confirm(c)).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true } } } });
  });

  it("失敗のあとに前の鍵で普通にログインし終えても、前に開いた Account Key と比べ、通したら再生成を案内する", async () => {
    const { rollBack } = await selecting(rotateAccountKey, PASSWORD, true);
    // Account Key の ID の控えが無い拡張で、新しい鍵だけを見たあと、前の鍵のまま使い始めた。
    await platform.local.remove([keysName()]);
    const c = new Controller(platform);
    await call(c, loginRequest());
    await attempt(c, "wrong password");
    rollBack();
    await platform.local.set({ [knownName()]: JSON.stringify({ v: 1, items: {}, vaults: { [other().id]: [9, 1] } }) });
    await signIn(c);
    expect((await call(c, loginRequest())).view.restore?.scope).toEqual(SHOWN);
    expect(await attempt(c, PASSWORD)).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER });
    expect((await confirm(c)).view.restored).toMatchObject({ accountKey: true });
  });

  it("ロックの解除から始めた確認でも、2 回目に比べる相手は弱くならない", async () => {
    const { c, older } = await olderItem(() => replaceMaster(NEW_PASSWORD), NEW_PASSWORD);
    expect((await confirm(c, { password: "wrong password" })).ok).toBe(false);
    const generation = user().masterGeneration;
    older();
    user().masterGeneration = generation;
    const before = controls();
    expect(await confirm(c, { password: PASSWORD, shown: ITEMS })).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER });
    expect(controls()).toEqual(before);
  });

  it("確認の画面を開いたままロックで選ぶ画面が閉じても、比べる相手が残る", async () => {
    const { c, rollBack } = await selecting(rotateAccountKey, PASSWORD, true);
    await c.lock(null);
    rollBack();
    // 入口は無くなったので、軽い段の確認は受け付けない。
    expect(await attempt(c, PASSWORD)).toMatchObject({ ok: false, error: RESTORE_DISCARDED });
    await call(c, loginRequest());
    expect(await attempt(c, PASSWORD)).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER });
  });

  it("service worker が止まったら、軽い段の確認は受け付けず、普通のログインからやり直しになる", async () => {
    const { rollBack } = await selecting(rotateAccountKey, PASSWORD, false);
    rollBack();
    const before = controls();
    const again = new Controller(platform);
    expect(await attempt(again, PASSWORD)).toMatchObject({ ok: false, error: RESTORE_DISCARDED, view: { status: "locked" } });
    expect(again.view().restore).toBeUndefined();
    expect(controls()).toEqual(before);
    expect((await call(again, loginRequest())).view.status).toBe("selecting");
  });

  it("service worker が止まっても、アカウントの鍵の段と、解錠中に見つかる食い違いは、そのまま確認できる", async () => {
    const { c } = await olderItem();
    const { scope } = c.view().restore!;
    const again = new Controller(platform);
    const send = (shown: RestoreScope) => call(again, { ...loginRequest({ secretKey: null }), type: "confirmRestore", shown } as Request);
    expect((await send(scope)).ok).toBe(true);
    expect((await call(new Controller(platform), { ...loginRequest(), type: "confirmRestore", shown: ACCOUNT_KEY_SCOPE } as Request)).ok).toBe(true);
  });

  it("比べる相手に、Secret Key・トークンを入れない。ログアウトで捨てる", async () => {
    const { c } = await selecting(rotateAccountKey, PASSWORD, false);
    await attempt(c, "wrong password");
    const held = () => (c as unknown as { openedKeys: object[] }).openedKeys;
    expect(held().length).toBeGreaterThan(0);
    for (const o of held()) {
      expect(Object.keys(o).sort()).toEqual([
        "accountId", "accountKeyId", "email", "masterKdf", "pendingAccountKeyId", "resets", "retiredAccountKeyIds", "reverted", "serverUrl", "v1Confirmed",
      ]);
    }
    await call(c, { type: "logout" });
    expect(held()).toEqual([]);
    // 選ぶ画面を開いたままのログアウトでも残さない。
    await call(c, loginRequest());
    expect(c.view().restore).toBeDefined();
    await call(c, { type: "logout" });
    expect(held()).toEqual([]);
  });
});

describe("アカウントの取り違え", () => {
  /** 別のアカウントにログインしたことにする（モックサーバの Vault は 1 アカウント分なので、`account_id` とメールアドレスを替える）。 */
  function becomeOther() {
    const mine = user();
    server.users.set("other@example.com", { ...structuredClone(mine), email: "other@example.com", accountId: "acct-other" });
    return { email: "other@example.com" };
  }

  it("確認したあとの案内は、閉じずに別のアカウントへログインしても出ない", async () => {
    const { c } = await olderItem();
    await confirm(c);
    expect(c.view().restored).toMatchObject({ confirmed: true });
    const who = becomeOther();
    expect((await call(c, loginRequest(who))).view.status).toBe("selecting");
    expect((await call(c, { type: "select", vaultIds: [chosen().id] })).view).toMatchObject({ status: "unlocked", email: who.email });
    expect(c.view().restored).toBeUndefined();
    const again = new Controller(platform);
    expect((await call(again, { type: "getState" })).view.restored).toBeUndefined();
  });

  it("控えの保存を待つあいだにログアウトしたら、次のログインで案内を出さない", async () => {
    const { c } = await olderItem();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((r) => {
      platform.local.beforeSet = async (key) => {
        if (key !== keysName()) return;
        platform.local.beforeSet = null;
        r();
        await gate;
      };
    });
    const confirming = confirm(c);
    await reached;
    const leaving = call(c, { type: "logout" });
    release();
    await Promise.all([confirming, leaving]);
    expect(platform.session.read("restoreConfirmed")).toBeUndefined();
    await signIn(c);
    expect(c.view().restored).toBeUndefined();
  });

  it("解錠中の同期は、ログインで止まった入口を消さない", async () => {
    const { c, restoreOld } = await rotated();
    await unlock(c);
    const who = becomeOther();
    await platform.local.set({ [`accountKeys:${BASE}|acct-other`]: { accountKeyId: null, pendingAccountKeyId: null, retiredAccountKeyIds: [user().accountKeyId] } });
    expect((await call(c, loginRequest(who))).view).toMatchObject({ status: "unlocked", restore: { email: who.email, scope: ACCOUNT_KEY_SCOPE } });
    expect((await call(c, { type: "sync" })).ok).toBe(true);
    expect(c.view().restore).toMatchObject({ email: who.email });
    void restoreOld;
  });

  it("別のアカウントの記録に戻って比べる相手を捨てたら、軽い段の入口も残さない", async () => {
    const { c } = await olderItem();
    await confirm(c, { password: "wrong password" });
    expect(c.view().restore).toMatchObject({ scope: ITEMS });
    const mine = record();
    // 確定していないセッションが断られて、別のアカウントの前の記録に戻ったところ（`restoreHeld` から呼ばれる）。
    const inner = c as unknown as { advanceOpened(account: StoredAccount): void; openedKeys: unknown[]; restoreOffer: unknown };
    inner.advanceOpened(mine);
    expect(inner.restoreOffer).not.toBeNull();
    inner.advanceOpened({ ...mine, email: "other@example.com", accountId: "acct-other" });
    expect(inner.openedKeys).toEqual([]);
    expect(inner.restoreOffer).toBeNull();
  });

  it("解錠中の食い違いから広げた範囲は、食い違いが無くなった同期で消える", async () => {
    const { c } = await olderItem();
    server.failNext((_m, path) => path.endsWith("/auth/login"), "network");
    await confirm(c);
    expect(c.view().restore).toBeDefined();
    await update("新しい");
    await call(c, { type: "sync" });
    expect(c.view().restore).toBeUndefined();
  });

  it("`account_id` を控えていない古い記録でも、確認が通ったら同じエラーに戻らず、その記録は書き換えない", async () => {
    await seed();
    const c = new Controller(platform);
    await signIn(c);
    const restore = backupServer(server);
    await replaceMaster(PASSWORD, { memory_kib: 256, iterations: 1, parallelism: 1 });
    await call(c, { type: "lock" });
    await unlock(c);
    await call(c, { type: "lock" });
    const { accountId, ...legacy } = platform.local.read("account") as StoredAccount;
    expect(accountId).toBe(user().accountId);
    await platform.local.set({ account: legacy });
    restore();
    const again = new Controller(platform);
    expect(await call(again, loginRequest())).toMatchObject({ ok: false, error: COST_LOWERED });
    const res = await confirm(again);
    expect(res).toMatchObject({ ok: true, view: { status: "selecting" } });
    // どのアカウントのものか確かめられない記録なので、選び終えるまで触らない。
    expect(record().masterKdf).toEqual(legacy.masterKdf);
    expect(record().resets).toBeUndefined();
    await call(again, { type: "select", vaultIds: [chosen().id] });
    expect(titles(again)).toEqual(["古い"]);
    expect(record()).toMatchObject({ accountId, masterKdf: user().masterKdf });
  });

  it("確認のあとの続きでも、確かめたものよりコストが下がれば止まる", async () => {
    const { c } = await stopped();
    await call(c, { type: "logout" });
    await call(c, loginRequest());
    platform.local.beforeSet = async (key) => {
      if (key === keysName()) await replaceMaster(PASSWORD, { memory_kib: 64, iterations: 1, parallelism: 1 });
    };
    expect(await confirm(c)).toMatchObject({ ok: false, error: COST_LOWERED });
  });
});

describe("ほかの書き込みとの排他", () => {
  /** 確認の保存を始めたところで止める。`reached` は止まったとき、`release` で続ける。 */
  function holdSave() {
    let release!: () => void;
    let reach!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((r) => (reach = r));
    platform.local.beforeSet = async (key) => {
      if (key !== keysName()) return;
      platform.local.beforeSet = null;
      reach();
      await gate;
    };
    return { reached, release };
  }
  /** 控えの置き場所の全部が、確認の結果でそろっている。 */
  function expectRebuilt(oldId: string, newId: string) {
    expect(keys()).toMatchObject({ accountKeyId: oldId, retiredAccountKeyIds: [newId], resets: 1 });
    expect(known()).toMatchObject({ resets: 1 });
    expect(known().items[itemName()]![0]).toBe(1);
    if (platform.local.read("account") !== undefined) expect(idsOf(record())).toEqual(keys());
  }

  it("保存は 1 回の set にまとめ、ほかのアカウントの控えを変えず、秘密の値を書かない", async () => {
    const { c } = await stopped();
    await platform.local.set({ "accountKeys:other": "x", "known:other": "y" });
    const before = controls();
    const set = vi.spyOn(platform.local, "set");
    await confirm(c);
    const writes = set.mock.calls.map(([items]) => Object.keys(items)).filter((names) => names.includes(knownName()));
    expect(writes[0]).toEqual([knownName(), keysName(), "account"]);
    const after = controls();
    expect(Object.keys(after).filter((k) => JSON.stringify(before[k]) !== JSON.stringify(after[k])).sort())
      .toEqual([keysName(), "account", knownName(), `accounts:${BASE}`].filter((k) => JSON.stringify(before[k]) !== JSON.stringify(after[k])).sort());
    expect(after).toMatchObject({ "accountKeys:other": "x", "known:other": "y" });
    const all = JSON.stringify([...platform.local.values, ...platform.session.values, c.view()]);
    for (const secret of [PASSWORD, "site-password-1", "prod-secret-1", user().wrappedAccountKey!, user().authKey]) {
      expect(all).not.toContain(secret);
    }
  });

  it("保存を待つあいだに同期と別の保存を頼まれても、確認のあとに回り、前の控えを書き戻さない", async () => {
    const { c, oldId, newId } = await stopped();
    const { reached, release } = holdSave();
    const confirming = confirm(c);
    await reached;
    // メモリの控えは、保存が済むまで替えない。
    expect(c.view().restore).toBeDefined();
    const others = [unlock(c), call(c, { type: "getState" }), c.onAlarm()];
    release();
    expect((await confirming).view.status).toBe("unlocked");
    await Promise.all(others);
    await vi.waitFor(() => expect(c.view().syncing).toBe(false));
    expectRebuilt(oldId, newId);
    expect(titles(c)).toEqual(["古い"]);
  });

  it("保存を待つあいだに拡張用のセッションが期限切れになっても、作り直した控えが残る", async () => {
    const { c, oldId, newId } = await stopped();
    const { reached, release } = holdSave();
    const confirming = confirm(c);
    await reached;
    // キューを通らない書き込み（期限切れの処理）。
    const expiring = (c as unknown as { expireSession(): Promise<void> }).expireSession();
    release();
    await Promise.all([confirming, expiring]);
    expectRebuilt(oldId, newId);
  });

  it("保存を待つあいだにトークンが取り替わっても、前の控えを書き戻さず、新しいトークンを残す", async () => {
    const { c, oldId, newId } = await stopped();
    const { reached, release } = holdSave();
    const internals = c as unknown as { api: ApiClient; persistTokens(api: ApiClient, t: object): Promise<void> };
    const confirming = confirm(c);
    await reached;
    const written = internals.persistTokens(internals.api, { accessToken: "access-x", refreshToken: "refresh-x" });
    const seen: (string | null)[] = [];
    const set = platform.local.set.bind(platform.local);
    vi.spyOn(platform.local, "set").mockImplementation(async (items) => {
      await set(items);
      if ("account" in items) {
        seen.push(record().refreshToken);
        expect(idsOf(record())).toEqual(keys());
      }
    });
    release();
    await Promise.all([confirming, written]);
    expect(seen[0]).toBe("refresh-x");
    expectRebuilt(oldId, newId);
  });

  it("前のログインの書き写しが遅れて残っていても、確認のあとに届かない", async () => {
    const { c, oldId, newId, restoreOld } = await rotated();
    await call(c, { type: "logout" });
    // 起き直した拡張（基準をまだ開いていない）のログインの途中で、基準の書き写しが止まる。
    const again = new Controller(platform);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = 0;
    platform.local.beforeSet = async (key) => {
      if (key === knownName() && held++ === 0) await gate;
    };
    await seeded.other.rotate(other().id);
    const waiting = await call(again, loginRequest());
    expect(waiting.view.status).toBe("selecting");
    expect(held).toBe(1);
    await call(again, { type: "cancelSelect" });
    restoreOld();
    const stoppedAt = call(again, loginRequest());
    release();
    expect(await stoppedAt).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect((await confirm(again)).ok).toBe(true);
    expectRebuilt(oldId, newId);
  });

  it.each<[string, (c: Controller) => Promise<unknown>, string]>([
    ["ロック", (c) => c.lock(null), "locked"],
    ["ログアウト", (c) => call(c, { type: "logout" }), "signedOut"],
  ])("保存を待つあいだの%s：控えは全部そろい、鍵は開かず、アカウントを戻さない", async (_name, act, status) => {
    const { c, oldId, newId } = await stopped();
    const { reached, release } = holdSave();
    const confirming = confirm(c);
    await reached;
    const acting = act(c);
    release();
    expect((await confirming).ok).toBe(false);
    await acting;
    expect(c.view().status).toBe(status);
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
    expectRebuilt(oldId, newId);
    expect(platform.local.read("account") === undefined).toBe(status === "signedOut");
    // 続きは、確認し直さずに使える。
    if (status === "locked") expect((await unlock(c)).ok).toBe(true);
    else await signIn(c);
    expect(titles(c)).toEqual(["古い"]);
  });

  it("書き込みの順番を待っているあいだにロックしたら、控えを変えない", async () => {
    const { c } = await stopped();
    const before = controls();
    let release!: () => void;
    void (c as unknown as { persist(w: () => Promise<void>): Promise<void> }).persist(() => new Promise((r) => (release = r)));
    const synced = requested("/sync");
    const confirming = confirm(c);
    await synced;
    await new Promise((r) => setTimeout(r, 20));
    await c.lock(null);
    release();
    expect((await confirming).ok).toBe(false);
    expect(controls()).toEqual(before);
  });

  it("確かめているあいだに並んだ基準の書き写しは、確認の保存より先に済ませる", async () => {
    const { c, oldId, newId } = await stopped();
    const stale = platform.local.read(knownName());
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const go = server.hold((_m, path) => path.endsWith("/sync"));
    const synced = requested("/sync");
    const confirming = confirm(c);
    await synced;
    const { writes } = c as unknown as { writes: WriteQueue };
    const late = writes.run(() => gate.then(() => platform.local.set({ [knownName()]: stale })));
    go();
    await new Promise((r) => setTimeout(r, 20));
    release();
    await Promise.all([late, confirming]);
    expectRebuilt(oldId, newId);
  });

  it("基準は、並んでいる書き写しが済んでから読む", async () => {
    const writes = new WriteQueue();
    const first = await ChromeKnownStorage.open(platform.local, "known:x", writes);
    platform.local.beforeSet = () => new Promise((r) => setTimeout(r, 10));
    first.setItem("known:x", "新しい");
    expect((await ChromeKnownStorage.open(platform.local, "known:x", writes)).getItem("known:x")).toBe("新しい");
  });

  it("確かめているあいだにロックしたら、控えを変えない", async () => {
    const { c } = await stopped();
    const before = controls();
    const release = server.hold((_m, path) => path.endsWith("/sync"));
    const reached = requested("/sync");
    const confirming = confirm(c);
    await reached;
    await c.lock(null);
    release();
    expect((await confirming).ok).toBe(false);
    expect(controls()).toEqual(before);
  });
});

describe("service worker が止まったとき", () => {
  it("保存の前に止まったら前の控えのままで、また止まってやり直せる", async () => {
    const { c, oldId } = await stopped();
    const before = controls();
    // 保存が始まらないまま止まる。
    platform.local.beforeSet = (key) => (key === keysName() ? new Promise(() => undefined) : Promise.resolve());
    const synced = requested("/sync");
    void confirm(c);
    await synced;
    await new Promise((r) => setTimeout(r, 20));
    platform.local.beforeSet = null;
    const again = new Controller(platform);
    await again.start();
    expect(controls()).toEqual(before);
    expect(await unlock(again)).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect((await confirm(again)).ok).toBe(true);
    expect(keys()).toMatchObject({ accountKeyId: oldId, resets: 1 });
  });

  it("保存の直後に止まったら、控えの全部がそろっていて、ロックを解除すれば使える", async () => {
    const { c, oldId, newId } = await stopped();
    // 保存のあと、続きのログインが進まないまま止まる。
    let kdfReads = 0;
    server.hold((_m, path) => path.endsWith("/account/master-kdf") && ++kdfReads > 1);
    void confirm(c);
    await vi.waitFor(() => expect(keys().resets).toBe(1));
    const again = new Controller(platform);
    await again.start();
    expect(idsOf(record())).toEqual(keys());
    expect(keys()).toMatchObject({ accountKeyId: oldId, retiredAccountKeyIds: [newId] });
    expect(known().resets).toBe(1);
    expect((await unlock(again)).view.status).toBe("unlocked");
    expect(titles(again)).toEqual(["古い"]);
  });

  it("起きたときは、番号の大きい控えを正とする（記録と、別に置いた控えのどちらが古くても）", async () => {
    const { c } = await stopped();
    const before = { account: platform.local.read("account"), keys: platform.local.read(keysName()) };
    await confirm(c);
    const after = { account: platform.local.read("account") as object, keys: keys() };
    for (const mixed of [{ account: { ...after.account, ...before.keys as object, resets: undefined }, keys: after.keys }, { account: after.account, keys: before.keys }]) {
      await platform.local.set({ account: mixed.account, [keysName()]: mixed.keys });
      const again = new Controller(platform);
      await again.start();
      expect(keys()).toEqual(after.keys);
      expect((await unlock(again)).ok).toBe(true);
      expect(idsOf(record())).toEqual(after.keys);
    }
  });

  it("前のセッションの古い記録に戻しても、番号の大きい控えを上書きしない", async () => {
    const { c } = await stopped();
    const old = record();
    await confirm(c);
    const after = keys();
    const internals = c as unknown as { api: ApiClient; restoreHeld(api: ApiClient, held: StoredAccount, reason: string): Promise<void> };
    await internals.restoreHeld(internals.api, old, SESSION_EXPIRED);
    expect(keys()).toEqual(after);
    expect(idsOf(record())).toEqual(after);
  });

  it("確定前のセッションの控えの中の記録も、同じアカウントのものだけを何段でも書き換える", async () => {
    const { c, oldId } = await stopped();
    const mine = platform.local.read("account") as StoredAccount;
    const stranger = { ...mine, accountId: "acct-other", email: "other@example.com" };
    // 別のアカウントの記録の下に、このアカウントの記録が 2 段ある。
    const inner = { ...mine, unconfirmed: { previous: mine } };
    await platform.local.set({ account: { ...stranger, refreshToken: null, unconfirmed: { previous: { ...stranger, unconfirmed: { previous: inner } } } } });
    const again = new Controller(platform);
    void c;
    await call(again, loginRequest());
    let written: StoredAccount | null = null;
    const set = platform.local.set.bind(platform.local);
    vi.spyOn(platform.local, "set").mockImplementation(async (items) => {
      if (knownName() in items && "account" in items) written ??= structuredClone(items.account) as StoredAccount;
      await set(items);
    });
    expect((await confirm(again)).ok).toBe(true);
    const all = [written!, ...heldAccounts(written)];
    expect(all.map((a) => [a.accountId, a.accountKeyId === oldId, a.resets])).toEqual([
      ["acct-other", false, undefined], ["acct-other", false, undefined], [user().accountId, true, 1], [user().accountId, true, 1],
    ]);
    for (const a of all.slice(2)) expect(a).toMatchObject({ vaultIds: mine.vaultIds, secretKey: mine.secretKey });
  });
});

describe("確認できない形", () => {
  it("つなぐ形の記録があれば、常駐エージェントが無いときのログインで Vault が古くても、入口を出さない", async () => {
    await seed();
    const agent = new FakeAgent({ locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, extensionVaults: [chosen().id] }, seeded.vaultKeys, agentPeer);
    platform.connectNative = agent.connect;
    const c = new Controller(platform);
    await call(c, loginRequest({ reselect: false }));
    await platform.local.set({ [knownName()]: JSON.stringify({ v: 1, items: {}, vaults: { [other().id]: [9, 1] } }) });
    agent.unavailable = true;
    agent.drop();
    const again = new Controller(platform);
    const res = await call(again, loginRequest());
    expect(res.view.status).toBe("selecting");
    expect(res.view.candidates.map((v) => v.id)).toEqual([chosen().id]);
    expect(res.view.restore).toBeUndefined();
    // 拡張だけの形の確認で、つなぐ形の記録を書き換えない。
    const before = controls();
    const direct = await call(again, { ...loginRequest(), type: "confirmRestore", shown: ACCOUNT_KEY_SCOPE } as Request);
    expect(direct).toMatchObject({ ok: false, error: AGENT_HELLO_ONLY });
    expect(controls()).toEqual(before);
  });

  it("拡張だけの形で確認したら、常駐エージェントがあっても、つなぐ形に替えない", async () => {
    const { c } = await stopped();
    const agent = new FakeAgent({ locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, extensionVaults: [chosen().id] }, seeded.vaultKeys, agentPeer);
    platform.connectNative = agent.connect;
    expect((await confirm(c)).view).toMatchObject({ status: "unlocked", agent: null });
    expect(record().secretKey).not.toBeNull();
  });

  it("要求の形が違えば受け付けない", () => {
    const good = { type: "confirmRestore", serverUrl: BASE, email: EMAIL, password: "p", secretKey: null, storeSecretKey: true, shown: ITEMS };
    expect(parseRequest(good)).toEqual(good);
    for (const shown of [undefined, null, {}, { ...ITEMS, items: -1 }, { ...ITEMS, vaults: "1" }, { ...ITEMS, accountKey: 1 }]) {
      expect(parseRequest({ ...good, shown })).toBeNull();
    }
  });
});

describe("2 段階認証のアカウント", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    platform.openTab = async () => undefined;
  });
  async function approve(c: Controller) {
    expect(c.view()).toMatchObject({ status: "approving" });
    expect(c.view().restore).toBeUndefined();
    server.approvePendingLogins();
    await vi.advanceTimersByTimeAsync(3000);
    await vi.waitFor(() => expect(c.view().status).not.toBe("approving"));
  }

  it("承認のあとに確認が済む", async () => {
    const { c } = await stopped();
    server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
    await confirm(c);
    await approve(c);
    await vi.waitFor(() => expect(c.view().status).toBe("unlocked"));
    await vi.waitFor(() => expect(titles(c)).toEqual(["古い"]));
    expect(keys().resets).toBe(1);
  });

  it("承認のあとに重い巻き戻しが見つかったら、開き直したポップアップにも理由と広げた範囲を出す", async () => {
    const { c, restoreOld } = await rotated();
    restoreOld();
    await unlock(c);
    server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
    const before = controls();
    await call(c, { ...loginRequest(), type: "confirmRestore", shown: ITEMS } as Request);
    await approve(c);
    await vi.waitFor(() => expect(c.view().notices).toContain(RESTORE_SCOPE_WIDER));
    expect(c.view()).toMatchObject({ status: "locked", restore: { scope: { accountKey: true } } });
    expect(controls()).toEqual(before);
  });
});
