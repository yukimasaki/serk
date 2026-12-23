/**
 * 常駐エージェントにつなぐ形での、サーバの復元の確認（ADR 0019 の 7-1、#339）。
 *
 * 暗号は本物（serk-wasm）、サーバ・常駐エージェント・`chrome.storage` はモック。「公開鍵ラップ」は、形 2 で受け取る Vault
 * （ADR 0014 の 9-2）。モックの常駐エージェントは、預けた世代の鍵を、頼まれればいつも返す（本物は、署名鍵の一覧が
 * 控えと違うと断る）。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "@web/api/client";
import { fromBase64Url, toBase64Url, utf8 } from "@web/lib/encoding";
import { FakeServer } from "@web/test/fakeServer";
import { backupServer } from "@web/test/serverBackup";
import type { KnownRevisions } from "@web/vault/knownRevisions";
import {
  RESTORE_CONFLICT,
  RESTORE_SCOPE_WIDER,
  RESTORE_WRONG_PASSWORD,
  type RestoreScope,
} from "@web/vault/serverRestore";
import { KdfFirstStage, Keyring, format_secret_key, generate_master_kdf_salt, generate_secret_key, parse_secret_key } from "@web/wasm";
import { FakeAgent } from "../test/fakeAgent";
import { makePublicWrap, serveV2 } from "../test/fakeAgentV2";
import { fakePlatform, type FakePlatform } from "../test/fakeChrome";
import { OtherDevice, loginPayload, seedAccount, type Seeded } from "../test/seed";
import {
  AGENT_KEY_STALE,
  AGENT_POLICY_CHANGED,
  AGENT_UNAVAILABLE,
  AGENT_UPDATE_REQUIRED,
  Controller,
  RESTORE_AGENT_V1,
  RESTORE_DISCARDED,
  RESTORE_NEEDS_PASSWORD_LOGIN,
  RESTORE_NOT_SAVED,
  SESSION_EXPIRED,
} from "./controller";
import type { Request, Response } from "./messages";
import { parseAccount } from "./storage";

const BASE = "http://127.0.0.1:8080";
const EMAIL = "user@example.com";
/** 常駐エージェントのポリシーで、拡張に出す Vault を許可した相手。 */
const agentPeer = () => ({ origin: BASE, accountId: server.user(EMAIL).accountId });
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "another horse battery staple";
const ITEMS: RestoreScope = { accountKey: false, vaults: 0, creators: false, items: 1 };
const VAULT: RestoreScope = { accountKey: true, vaults: 1, creators: false, items: 0 };

type Wrap = "対称ラップ" | "公開鍵ラップ";
type Change = "アイテム" | "Vault の鍵" | "アカウントの鍵";
const WRAPS: Wrap[] = ["対称ラップ", "公開鍵ラップ"];
const CASES = WRAPS.flatMap((wrap) => (["アイテム", "Vault の鍵", "アカウントの鍵"] as Change[]).map((change) => [wrap, change] as const));

let server: FakeServer;
let seeded: Seeded;
let platform: FakePlatform;
let agent: FakeAgent;
let wrap: Wrap;

beforeEach(() => {
  server = new FakeServer();
  server.accountApi = true;
  server.keyHierarchyV2 = true;
  server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
  server.install();
  platform = fakePlatform();
  wrap = "対称ラップ";
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const user = () => server.user(EMAIL);
const chosen = () => seeded.vaults[0]!;
const other = () => seeded.vaults[1]!;
const row = (id = chosen().id) => server.vaults.get(id)!;
const itemName = (v = chosen()) => `${v.id}/${v.items[0]!.id}`;
const call = (c: Controller, req: Request): Promise<Response> => c.handle(req);
const titles = (c: Controller) => c.view().items.map((i) => i.title);
const hello = (c: Controller) => call(c, { type: "unlockAgent" });
const unlockRequests = () => agent.received.filter((m) => m.type === "unlock").length;

async function login(c: Controller, password = PASSWORD): Promise<void> {
  const res = await call(c, {
    type: "login", serverUrl: BASE, email: EMAIL, password, secretKey: seeded.secretKey, storeSecretKey: true, reselect: false,
  });
  expect(res).toMatchObject({ ok: true, view: { status: "locked", agent: "connected" } });
}

type Confirm = Extract<Request, { type: "confirmRestore" }>;
/** ポップアップと同じく、画面に出した範囲を付けて確認する。 */
function confirm(c: Controller, extra: Partial<Confirm> = {}): Promise<Response> {
  const { serverUrl, email, storeSecretKey, scope, secretKeyStored } = c.view().restore ?? {
    serverUrl: BASE, email: EMAIL, storeSecretKey: false, scope: ITEMS, secretKeyStored: false,
  };
  expect(secretKeyStored).toBe(false);
  return call(c, { type: "confirmRestore", serverUrl, email, password: PASSWORD, secretKey: seeded.secretKey, storeSecretKey, shown: scope, ...extra });
}

const keys = () => platform.local.read(`accountKeys:${BASE}|${user().accountId}`) as { accountKeyId: string; retiredAccountKeyIds: string[]; resets?: number } | undefined;
type Known = { items: Record<string, [number, number]>; vaults: Record<string, [number, number]>; resets?: number };
const known = () => JSON.parse(platform.local.read(`known:${BASE}|${user().accountId}`) as string) as Known;
const record = () => parseAccount(platform.local.read("account"))!;
/** この拡張の控えと記録の全部。 */
function stored(): Record<string, unknown> {
  return Object.fromEntries([...platform.local.values.keys()].sort().map((k) => [k, platform.local.read(k)]));
}

/** 署名鍵の一覧の確認値も含めて控える。 */
function backup(): () => void {
  const checkpoints = structuredClone(server.creatorCheckpoints);
  const restore = backupServer(server);
  return () => {
    restore();
    server.creatorCheckpoints = structuredClone(checkpoints);
  };
}

/** 今のサーバの鍵を開いた、別の端末。 */
async function otherDevice(password = PASSWORD): Promise<OtherDevice> {
  const api = new ApiClient({ baseUrl: BASE, credentials: "omit" });
  const { ring, authKey } = openRing(password);
  await api.login(EMAIL, authKey, "other");
  for (const v of server.vaults.values()) if (v.key_wrap_kind !== "hpke") ring.unlock_vault_with_account_key(v.id, BigInt(v.key_epoch), v.wrapped_key);
  return new OtherDevice(api, ring, { key_hierarchy: 2, account_key_id: user().accountKeyId! }, authKey);
}
function openRing(password = PASSWORD) {
  const { kdf, masterKdf, accountKeyId, wrappedAccountKey } = user();
  const stage = KdfFirstStage.derive(utf8(password), parse_secret_key(seeded.secretKey)!, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  const authKey = toBase64Url(stage.take_auth_key());
  const ring = stage.keyring_v2(masterKdf!.memory_kib, masterKdf!.iterations, masterKdf!.parallelism, fromBase64Url(masterKdf!.salt));
  ring.unlock_account_key_with_master(accountKeyId!, wrappedAccountKey!);
  return { ring, authKey };
}

/** `serk unlock` の代わり：今の世代の鍵を常駐エージェントに預ける。前の世代の鍵も残る。 */
function deposit(id = chosen().id): void {
  const v = row(id);
  const { ring } = openRing();
  ring.unlock_vault_with_account_key(id, BigInt(v.key_epoch), v.wrapped_key);
  ring.drop_master();
  agent.keys.get(id)!.set(v.key_epoch, ring.export_vault_key(id));
  ring.free();
}
/** 公開鍵ラップの試験なら、拡張に出す Vault の行を公開鍵ラップにする。 */
function publish(): void {
  if (wrap === "公開鍵ラップ") makePublicWrap(server, EMAIL, chosen().id, user().accountKeyId!);
}

const update = (title: string) => seeded.other.updateItem(chosen().id, chosen().items[0]!.id, loginPayload(title, "alice", "site-password-2"));
async function rotateAccountKey(): Promise<void> {
  await seeded.other.beginAccountKeyRotation();
  for (const v of seeded.vaults) await seeded.other.rotate(v.id);
  await seeded.other.finalizeAccountKeyRotation();
}
async function change(what: Change): Promise<void> {
  if (what === "アイテム") {
    await update("新しい");
    return;
  }
  if (what === "Vault の鍵") await seeded.other.rotate(chosen().id);
  else await rotateAccountKey();
  row().key_wrap_kind = "symmetric";
  deposit();
  if (row(other().id).key_epoch > 1) deposit(other().id);
  publish();
}
/** マスターパスワードを変える（Account Key は同じ。第 2 段のソルトは新しくなる）。 */
async function changePassword(password: string): Promise<void> {
  const { kdf, masterKdf } = user();
  const stage = KdfFirstStage.derive(utf8(password), parse_secret_key(seeded.secretKey)!, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  const salt = generate_master_kdf_salt();
  const authKey = toBase64Url(stage.take_auth_key());
  const ring = stage.keyring_v2(masterKdf!.memory_kib, masterKdf!.iterations, masterKdf!.parallelism, salt);
  Object.assign(user(), {
    authKey, masterKdf: { ...masterKdf!, salt: toBase64Url(salt) },
    masterGeneration: user().masterGeneration + 1, wrappedAccountKey: seeded.other.keyring.wrap_account_key_for(ring),
  });
}

/** つなぐ形で解錠した拡張。 */
async function connected(vaults: () => string[] = () => [chosen().id]): Promise<Controller> {
  seeded = await seedAccount(BASE, EMAIL, PASSWORD, [
    { name: "ログイン情報", items: [{ title: "古い", username: "alice", password: "site-password-1" }] },
    { name: "開発", items: [{ title: "ほか", username: "bob", password: "site-password-3" }] },
  ], { keyHierarchy: 2 });
  publish();
  agent = new FakeAgent({ locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, extensionVaults: vaults() }, seeded.vaultKeys, agentPeer);
  if (wrap === "公開鍵ラップ") serveV2(agent, platform, { server, baseUrl: BASE, email: EMAIL });
  else platform.connectNative = agent.connect;
  const c = new Controller(platform);
  await login(c);
  expect((await hello(c)).view.status).toBe("unlocked");
  return c;
}

/** バックアップのあとに `what` を変え、拡張もそれを使ってから、バックアップに戻して止まった拡張。 */
async function stopped(what: Change, vaults?: () => string[]) {
  const c = await connected(vaults);
  const oldId = user().accountKeyId!;
  const restoreOld = backup();
  await change(what);
  await login(c);
  expect((await hello(c)).view.status).toBe("unlocked");
  const restoreNew = backup();
  restoreOld();
  await login(c);
  const res = await hello(c);
  return { c, oldId, res, restoreOld, restoreNew };
}
const scopeOf = (what: Change) => (what === "アイテム" ? ITEMS : VAULT);

/** 失敗したあとも、控え・記録・セッション・解錠の状態が変わらないことを確かめる。 */
async function unchanged(c: Controller, attempt: () => Promise<Response>): Promise<Response> {
  const before = { stored: stored(), status: c.view().status, holds: c.holdsVaultKey(chosen().id) };
  const res = await attempt();
  expect(res.ok).toBe(false);
  expect(stored()).toEqual(before.stored);
  expect(c.view().status).toBe(before.status);
  expect(c.holdsVaultKey(chosen().id)).toBe(before.holds);
  expect(c.holdsAccountOrMasterKey()).toBe(false);
  return res;
}

describe.each(CASES)("復元の確認（%s、%sを変える前に復元）", (w, what) => {
  beforeEach(() => {
    wrap = w;
  });

  it("確認すると、つなぐ形のまま使い始められ、戻し直されたらまた止まる", async () => {
    const { c, oldId, res, restoreOld, restoreNew } = await stopped(what);
    // Vault が 1 つも開けなければロックのまま、アイテムだけなら解錠した画面に入口を出す。
    expect(res.view).toMatchObject({ status: what === "アイテム" ? "unlocked" : "locked", restore: { scope: scopeOf(what) } });
    const { sessionId } = record();
    const requests = unlockRequests();
    const from = server.requests.length;

    const done = await confirm(c);
    expect(done).toMatchObject({ ok: true, view: { status: "unlocked", agent: "connected", notices: [], secretKeyStored: false } });
    expect(done.view.restore).toBeUndefined();
    expect(titles(c)).toEqual(["古い"]);
    expect(unlockRequests()).toBe(requests + 1);
    expect(done.view.restored).toMatchObject({ confirmed: true, accountKey: what !== "アイテム" });
    // つなぐ形のまま。ログインし直さず、Auth Key も送らない。
    expect(record()).toMatchObject({ agent: true, secretKey: null, sessionId, vaultIds: [chosen().id], accountKeyId: oldId, resets: 1 });
    expect(server.requests.slice(from).map((r) => r.path).filter((p) => /login|logout|extension/.test(p))).toEqual([]);
    expect(JSON.stringify([stored(), [...platform.session.values], c.view(), agent.received])).not.toMatch(new RegExp(`${PASSWORD}|${seeded.secretKey}`));
    expect(platform.session.read("unlock")).toBeUndefined();
    expect(c.holdsAccountOrMasterKey()).toBe(false);
    expect(keys()).toMatchObject({ accountKeyId: oldId, resets: 1 });
    expect(known()).toMatchObject({ resets: 1 });
    expect(known().vaults[chosen().id]![0]).toBe(1);
    expect(known().items[itemName()]![0]).toBe(1);

    await call(c, { type: "lock" });
    expect((await hello(c)).view.status).toBe("unlocked");

    // 前の新しい状態に戻してから、もう一度古い状態に戻す。
    restoreNew();
    await login(c);
    expect((await hello(c)).view).toMatchObject({ status: "unlocked" });
    expect(c.view().restore).toBeUndefined();
    restoreOld();
    await login(c);
    // ID の控えは前の確認のときのままでも、アカウントの鍵の段を出す。
    expect((await hello(c)).view.restore?.scope).toEqual(scopeOf(what));
  });

  it("起き直しても、控えがそろっている", async () => {
    const { c } = await stopped(what);
    expect((await confirm(c)).ok).toBe(true);
    const again = new Controller(platform);
    expect((await call(again, { type: "getState" })).view.status).toBe("locked");
    expect((await hello(again)).view).toMatchObject({ status: "unlocked", restored: { confirmed: true, accountKey: what !== "アイテム" } });
    expect(titles(again)).toEqual(["古い"]);
  });
});

it("常駐サービスが形 3 に対応していなければ、鍵を求めずに更新を案内する（#368）", async () => {
  const { c } = await stopped("Vault の鍵");
  const requests = unlockRequests();
  for (const formats of [null, [2], [1, 2]]) {
    agent.transferFormats = formats;
    agent.set({});
    expect(await unchanged(c, () => confirm(c))).toMatchObject({ error: AGENT_UPDATE_REQUIRED });
    expect(unlockRequests()).toBe(requests);
  }
});

describe("段の出し方", () => {
  it.each(WRAPS)("%s：アイテムだけを出して確認し、途中で Vault の鍵が戻されたら、Windows Hello を求めずに聞き直す", async (w) => {
    wrap = w;
    const c = await connected();
    const older = backup();
    await change("Vault の鍵");
    await login(c);
    await hello(c);
    const restore = backup();
    await update("新しい");
    await call(c, { type: "sync" });
    restore();
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toEqual(ITEMS);
    older();
    const requests = unlockRequests();
    const res = await unchanged(c, () => confirm(c));
    expect(res).toMatchObject({ error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true, vaults: 1, items: 1 } } } });
    expect(unlockRequests()).toBe(requests);
    expect((await confirm(c)).view).toMatchObject({ status: "unlocked", restored: { accountKey: true } });
    expect(titles(c)).toEqual(["古い"]);
  });

  /** アカウントの鍵を作り直したあとの状態で、アイテムだけが古くなった拡張。`older` は作り直す前に戻す。 */
  async function olderItem(before: (c: Controller) => Promise<void> = async () => undefined) {
    const c = await connected();
    await before(c);
    const older = backup();
    const old = { ...row() };
    await change("アカウントの鍵");
    await login(c);
    await hello(c);
    const restore = backup();
    await update("新しい");
    await call(c, { type: "sync" });
    restore();
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toEqual(ITEMS);
    return { c, older, old, restore };
  }

  it("途中でアカウントの鍵を作り直す前に戻され、Vault の鍵の世代だけ新しいと偽られても、控えを変えない", async () => {
    const { c, older } = await olderItem();
    older();
    row().key_epoch = 2;
    // 世代 2 の鍵では、作り直す前の Vault を開けない。
    await unchanged(c, () => confirm(c));
    expect(c.view().restore?.scope).toEqual(ITEMS);
  });

  it("確かめているあいだに控えの世代が進んだら、書く直前の判定で聞き直す", async () => {
    const { c } = await stopped("アイテム");
    const before = stored();
    const requests = unlockRequests();
    agent.hold();
    const confirming = confirm(c);
    await vi.waitFor(() => expect(unlockRequests()).toBe(requests + 1));
    (c as unknown as { known: KnownRevisions }).known.noteVault(chosen().id, 2, 1000);
    agent.release();
    expect(await confirming).toMatchObject({ ok: false, error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true, vaults: 1 } } } });
    expect(known().resets).toBeUndefined();
    expect(known().items).toEqual((JSON.parse(before[`known:${BASE}|${user().accountId}`] as string) as Known).items);
  });

  it("前に控えた Account Key の ID と違えば、アイテムだけのときも聞き直す", async () => {
    const { c, oldId } = await stopped("アイテム");
    expect((await confirm(c)).ok).toBe(true);
    expect(keys()?.accountKeyId).toBe(oldId);
    const restore = backup();
    await update("もう一度");
    await call(c, { type: "sync" });
    restore();
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toEqual(ITEMS);
    // サーバが、別の Account Key で包んだ鍵の設定を返す（Vault の行は変えない）。
    const { ring } = openRing();
    const id = ring.create_next_account_key();
    Object.assign(user(), { accountKeyId: id, wrappedAccountKey: ring.wrap_next_account_key_for(ring) });
    const requests = unlockRequests();
    const res = await unchanged(c, () => confirm(c));
    expect(res).toMatchObject({ error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true, items: 1 } } } });
    expect(unlockRequests()).toBe(requests);
    // Vault の行が、確かめた Account Key のものでなければ、範囲を広げても書かない。
    await unchanged(c, () => confirm(c)).then((r) => expect(r).toMatchObject({ error: RESTORE_CONFLICT }));
  });

  it("変える前のマスターパスワードに戻されたら聞き直し、失敗してログインし直しても、比べる相手を忘れない", async () => {
    const c = await connected();
    const older = backup();
    await changePassword(NEW_PASSWORD);
    await login(c, NEW_PASSWORD);
    await hello(c);
    const restore = backup();
    await update("新しい");
    await call(c, { type: "sync" });
    restore();
    await call(c, { type: "sync" });
    expect(c.view().restore?.scope).toEqual(ITEMS);
    await unchanged(c, () => confirm(c, { password: "wrong" }));
    older();
    await login(c);
    await hello(c);
    // アイテムの控えは新しいまま。
    expect(c.view().restore?.scope).toEqual(ITEMS);
    const requests = unlockRequests();
    const res = await unchanged(c, () => confirm(c));
    expect(res).toMatchObject({ error: RESTORE_SCOPE_WIDER, view: { restore: { scope: { accountKey: true } } } });
    expect(unlockRequests()).toBe(requests);
    expect((await confirm(c)).ok).toBe(true);
  });

  it("ログインし直さずに確認したときも、記録の第 2 段を、確かめたものに書き換える", async () => {
    const c = await connected();
    const older = backup();
    await changePassword(NEW_PASSWORD);
    await login(c, NEW_PASSWORD);
    await hello(c);
    await update("新しい");
    await call(c, { type: "sync" });
    older();
    await call(c, { type: "sync" });
    expect(await confirm(c)).toMatchObject({ error: RESTORE_SCOPE_WIDER });
    expect(record().masterKdf).not.toEqual(user().masterKdf);
    expect((await confirm(c)).ok).toBe(true);
    expect(record().masterKdf).toEqual(user().masterKdf);
  });

  it("別に置いた控えにだけ残っている Account Key の ID とも、Windows Hello を求める前に比べる", async () => {
    const { c } = await stopped("アイテム");
    await platform.local.set({
      [`accountKeys:${BASE}|${user().accountId}`]: { accountKeyId: "f".repeat(32), pendingAccountKeyId: null, retiredAccountKeyIds: [user().accountKeyId] },
    });
    const requests = unlockRequests();
    expect(await unchanged(c, () => confirm(c))).toMatchObject({ error: RESTORE_SCOPE_WIDER });
    expect(unlockRequests()).toBe(requests);
  });

  it("食い違いが無くなったら、入口も消える", async () => {
    const { c, restoreNew } = await stopped("Vault の鍵");
    expect(c.view().restore).toBeDefined();
    restoreNew();
    await login(c);
    expect(c.view().restore).toBeUndefined();
    await hello(c);
    expect(c.view().restore).toBeUndefined();
  });

  it("食い違いが無くなっていれば、解錠が承認されなくても入口を消す", async () => {
    const { c, restoreNew } = await stopped("Vault の鍵");
    restoreNew();
    agent.deny = { code: "denied", reason: "rejected" };
    expect((await hello(c)).ok).toBe(false);
    expect(c.view().restore).toBeUndefined();
  });

  it("入口は、ログインし直しの画面では出さない", async () => {
    const { c } = await stopped("アイテム");
    for (const s of server.sessions.values()) s.revoked = true;
    const res = await confirm(c);
    expect(res).toMatchObject({ ok: false, error: SESSION_EXPIRED, view: { status: "needsLogin" } });
    expect(res.view.restore).toBeUndefined();
  });
});

describe.each(["アイテム", "Vault の鍵"] as const)("控えを変えないとき（%s）", (what) => {
  const deny = (reason: string | null, code = "denied") => () => {
    agent.deny = { code, reason };
  };
  it.each<[string, string | null, number, () => void, Partial<Confirm>?]>([
    ["違うパスワード", RESTORE_WRONG_PASSWORD, 0, () => undefined, { password: "wrong password" }],
    ["違う Secret Key", RESTORE_WRONG_PASSWORD, 0, () => undefined, { secretKey: format_secret_key(generate_secret_key()) }],
    ["Secret Key が無い", "Secret Key を入力してください。", 0, () => undefined, { secretKey: null }],
    ["Hello の拒否", "承認されませんでした。", 1, deny("hello_canceled")],
    ["Hello の時間切れ", "承認の画面が時間切れになりました。", 1, deny("timeout")],
    ["サービスのロック", "承認のあいだに常駐エージェントがロックされました。", 1, deny(null, "locked")],
    ["サービスに合う鍵が無い", AGENT_KEY_STALE, 1, () => agent.keys.get(chosen().id)!.delete(1)],
    ["違う鍵が返る", null, 1, () => { agent.wrongKey = new Uint8Array(32).fill(7); }],
    ["鍵の設定を取れない", null, 0, () => server.failNext((_m, p) => p.endsWith("/account/master-kdf"), "network")],
    ["Vault の行を取れない", null, 0, () => server.failNext((_m, p) => p.includes("/vaults/"), "network")],
    ["全件を取れない", null, 1, () => server.failNext((_m, p) => p.endsWith("/sync"), "network")],
    ["終わりの読み直しができない", null, 1, () => {
      let reads = 0;
      server.failNext((_m, p) => p.endsWith("/account/master-kdf") && ++reads > 1, "server");
    }],
    ["保存できない", RESTORE_NOT_SAVED, 1, () => {
      platform.local.beforeSet = async (key) => {
        if (key.startsWith("accountKeys:")) throw new Error("quota");
      };
    }],
  ])("%s", async (_name, error, asked, arrange, extra) => {
    const { c } = await stopped(what);
    const requests = unlockRequests();
    arrange();
    const res = await unchanged(c, () => confirm(c, extra));
    if (error !== null) expect(res).toMatchObject({ error });
    // マスターパスワードを確かめる前に、Windows Hello を求めない。
    expect(unlockRequests()).toBe(requests + asked);
    expect(res.view.restore?.scope).toEqual(scopeOf(what));
    // 直れば、同じ画面からやり直せる。
    agent.deny = null;
    agent.wrongKey = null;
    platform.local.beforeSet = null;
    agent.keys.get(chosen().id)!.set(1, seeded.vaultKeys[chosen().id]!);
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c)).toEqual(["古い"]);
  });

  /** Windows Hello の承認を待っているところで `during` を行い、承認を返す。 */
  async function whileWaiting(c: Controller, during: () => unknown): Promise<Response> {
    agent.hold();
    const requests = unlockRequests();
    const confirming = confirm(c);
    await vi.waitFor(() => expect(unlockRequests()).toBe(requests + 1));
    await during();
    agent.release();
    return confirming;
  }

  it("マスターパスワードの確かめで作った鍵は、Windows Hello を求める前に捨てる", async () => {
    const { c } = await stopped(what);
    const made: { free: () => void; freed: boolean }[] = [];
    const track = <T extends { free: () => void }>(value: T): T => {
      const entry = { free: value.free.bind(value), freed: false };
      value.free = () => {
        entry.freed = true;
        entry.free();
      };
      made.push(entry);
      return value;
    };
    const { derive } = KdfFirstStage;
    vi.spyOn(KdfFirstStage, "derive").mockImplementation((...args) => track(derive.apply(KdfFirstStage, args)));
    const { keyring_v2 } = KdfFirstStage.prototype;
    vi.spyOn(KdfFirstStage.prototype, "keyring_v2").mockImplementation(function (this: KdfFirstStage, ...args) {
      return track(keyring_v2.apply(this, args));
    });
    const openers = (["unlock_vault", "unlock_vault_with_account_key", "unlock_vault_with_next_account_key"] as const).map((name) => vi.spyOn(Keyring.prototype, name));
    const res = await whileWaiting(c, () => {
      expect(made.map((m) => m.freed)).toEqual([true, true]);
      expect(c.view().agentFingerprint).not.toBeNull();
    });
    expect(res.ok).toBe(true);
    await call(c, { type: "lock" });
    // 確かめに失敗したときも捨てる。
    made.length = 0;
    await call(c, { type: "confirmRestore", serverUrl: BASE, email: EMAIL, password: "wrong", secretKey: seeded.secretKey, storeSecretKey: false, shown: VAULT });
    expect(made.map((m) => m.freed)).toEqual([true, true]);
    // Master Key や Account Key で Vault の鍵を開かない。
    for (const opener of openers) expect(opener).not.toHaveBeenCalled();
  });

  it.each<[string, (c: Controller) => unknown, string]>([
    ["拡張のロック", (c) => call(c, { type: "lock" }), "locked"],
    ["つなぎの切断", () => agent.drop(), "locked"],
    ["ログアウト", (c) => { void call(c, { type: "logout" }); }, "signedOut"],
  ])("承認を待つあいだの%s", async (_name, during, status) => {
    const { c } = await stopped(what);
    const before = stored();
    const res = await whileWaiting(c, () => during(c));
    expect(res.ok).toBe(false);
    await vi.waitFor(() => expect(c.view().status).toBe(status));
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
    if (status === "signedOut") {
      await vi.waitFor(() => expect(platform.local.read("account")).toBeUndefined());
      delete before.account;
      expect(stored()).toMatchObject(before);
    } else expect(stored()).toEqual(before);
    expect(known().resets).toBeUndefined();
  });

  it.each<[string, Parameters<FakeAgent["set"]>[0]]>([
    ["ロック", { locked: true, unlockGeneration: null, lockEpoch: 5 }],
    ["解錠の世代の変化", { unlockGeneration: 9 }],
    ["ポリシーの変化", { policyVersion: 2 }],
  ])("鍵を受け取ったあと、全件を取るあいだの、常駐エージェントの%s", async (_name, patch) => {
    const { c } = await stopped(what);
    const before = stored();
    const release = server.hold((_m, p) => p.endsWith("/sync"));
    const from = server.requests.length;
    const confirming = confirm(c);
    await vi.waitFor(() => expect(server.requests.slice(from).some((q) => q.path.includes("/sync"))).toBe(true));
    agent.set(patch);
    release();
    expect((await confirming).ok).toBe(false);
    expect(c.view().status).toBe("locked");
    expect(stored()).toEqual(before);
  });

  it.each<[string, () => Promise<unknown> | void]>([
    ["Vault の鍵の世代", async () => { await (await otherDevice()).rotate(chosen().id); }],
    ["Account Key", () => {
      const { ring } = openRing();
      Object.assign(user(), { accountKeyId: ring.create_next_account_key(), wrappedAccountKey: ring.wrap_next_account_key_for(ring) });
    }],
    ["第 2 段", async () => {
      Object.assign(seeded, { other: await otherDevice() });
      await changePassword(PASSWORD);
      // 世代の番号は同じだと偽る。
      user().masterGeneration -= 1;
    }],
    ["第 2 段のソルトだけ", () => {
      user().masterKdf = { ...user().masterKdf!, salt: toBase64Url(generate_master_kdf_salt()) };
    }],
  ])("承認を待つあいだに、サーバの%sが変わった", async (_name, during) => {
    const { c } = await stopped(what);
    const res = await unchanged(c, () => whileWaiting(c, during));
    expect(res).toMatchObject({ error: RESTORE_CONFLICT });
  });

  it("全件を取ったあと、書く前にサーバの鍵の設定が変わった", async () => {
    const { c, restoreNew } = await stopped(what);
    const release = server.hold((_m, p) => p.endsWith("/sync"), true);
    const from = server.requests.length;
    const attempt = unchanged(c, async () => {
      const confirming = confirm(c);
      await vi.waitFor(() => expect(server.requests.slice(from).some((r) => r.path.includes("/sync"))).toBe(true));
      restoreNew();
      Object.assign(seeded, { other: await otherDevice() });
      await changePassword(PASSWORD);
      release();
      return confirming;
    });
    expect(await attempt).toMatchObject({ error: RESTORE_CONFLICT });
  });

  it.each<[string, (c: Controller) => unknown]>([
    ["常駐エージェント", () => agent.set({ locked: true, unlockGeneration: null, lockEpoch: 5 })],
    ["拡張だけ", (c) => c.lock(null)],
  ])("書く直前（書き込みの列を待つあいだ）に、%sがロックされた", async (_name, lock) => {
    const { c } = await stopped(what);
    const before = stored();
    // 列に入る直前の読み直しで変える。
    let reads = 0;
    const get = platform.local.get.bind(platform.local);
    vi.spyOn(platform.local, "get").mockImplementation(async (names) => {
      const out = await get(names);
      if (names[0]?.startsWith("accountKeys:") && ++reads === 2) {
        void lock(c);
      }
      return out;
    });
    expect(await confirm(c)).toMatchObject({ ok: false });
    expect(reads).toBe(2);
    expect(stored()).toEqual(before);
    await vi.waitFor(() => expect(c.view().status).toBe("locked"));
  });

  it("保存を待つあいだにロックされたら、控えは新しくなり、鍵は残さない", async () => {
    const { c } = await stopped(what);
    let locking: Promise<unknown> | null = null;
    platform.local.beforeSet = async (key) => {
      if (key.startsWith("accountKeys:")) locking ??= c.lock(null);
    };
    expect((await confirm(c)).ok).toBe(false);
    await locking;
    platform.local.beforeSet = null;
    expect(known().resets).toBe(1);
    expect(c.view().status).toBe("locked");
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
    expect((await hello(c)).view.status).toBe("unlocked");
    expect(titles(c)).toEqual(["古い"]);
  });

  it("保存を待つあいだに常駐エージェントがロックされたら、受け取った鍵を残さない", async () => {
    const { c } = await stopped(what);
    platform.local.beforeSet = async (key) => {
      if (key.startsWith("accountKeys:")) agent.set({ locked: true, unlockGeneration: null, lockEpoch: 5 });
    };
    expect((await confirm(c)).ok).toBe(false);
    expect(c.view().status).toBe("locked");
    expect(c.holdsVaultKey(chosen().id)).toBe(false);
    expect(known().resets).toBe(1);
  });

  it("承認を待つあいだに service worker が止まったら、前の控えのまま、やり直せる", async () => {
    const { c } = await stopped(what);
    const before = stored();
    agent.hold();
    const requests = unlockRequests();
    void confirm(c);
    await vi.waitFor(() => expect(unlockRequests()).toBe(requests + 1));
    agent.drop();
    const again = new Controller(platform);
    await call(again, { type: "getState" });
    expect(stored()).toEqual(before);
    // 比べる相手も入口も残っていないので、軽い段の確認は受け付けない。
    expect(again.view().restore).toBeUndefined();
    expect(await confirm(again)).toMatchObject({ ok: false, error: RESTORE_DISCARDED });
    agent.release();
    expect((await hello(again)).view.restore?.scope).toEqual(scopeOf(what));
    expect((await confirm(again)).ok).toBe(true);
  });
});

describe("Vault が 2 つあるとき", () => {
  const both = () => [chosen().id, other().id];

  it("一部の Vault だけ鍵が無ければ、開けたものだけ下げ、残りは控えを残して案内を出す", async () => {
    const { c } = await stopped("アカウントの鍵", both);
    expect(c.view().restore?.scope).toEqual({ ...VAULT, vaults: 2 });
    agent.keys.get(other().id)!.delete(1);
    const res = await confirm(c);
    expect(res.view).toMatchObject({ status: "unlocked", restored: { accountKey: true } });
    expect(res.view.notices).toContain(AGENT_KEY_STALE);
    expect(res.view.vaults.map((v) => v.state)).toEqual(res.view.vaults.map((v) => (v.id === chosen().id ? "ok" : "rollback")));
    expect(known().vaults[chosen().id]![0]).toBe(1);
    expect(known().vaults[other().id]![0]).toBe(2);
    expect(known().items[itemName(other())]![0]).toBe(1);
    // 鍵を預け直すと、残りの Vault も同じ操作で使える。
    agent.keys.get(other().id)!.set(1, seeded.vaultKeys[other().id]!);
    expect(res.view.restore?.scope).toEqual(VAULT);
    expect((await confirm(c)).ok).toBe(true);
    expect(titles(c).sort()).toEqual(["ほか", "古い"]);
    expect(known().vaults[other().id]![0]).toBe(1);
  });

  it("拡張に出していない Vault は取らず、その控えも変えない", async () => {
    const { c } = await stopped("アカウントの鍵");
    const from = server.requests.length;
    await confirm(c);
    const synced = server.requests.slice(from).filter((r) => r.path.includes("/sync"));
    expect(synced.length).toBeGreaterThan(0);
    expect(server.requests.slice(from).some((r) => r.path.includes(other().id))).toBe(false);
    expect(known().vaults[other().id]).toBeUndefined();
  });
});

describe("確認したあとの案内", () => {
  it("鍵の再生成の案内は、ログインし直しても残り、作り直すと消える", async () => {
    const { c } = await stopped("アカウントの鍵");
    await confirm(c);
    await call(c, { type: "dismissRestoreNotice" });
    await login(c);
    await hello(c);
    expect(c.view().restored).toEqual({ confirmed: false, accountKey: true, vaults: 1 });
    Object.assign(seeded, { other: await otherDevice() });
    await change("アカウントの鍵");
    await login(c);
    expect((await hello(c)).view.status).toBe("unlocked");
    expect(c.view().restored).toBeUndefined();
  });

  it("アイテムだけのときは、再生成を促さない", async () => {
    const { c } = await stopped("アイテム");
    await confirm(c);
    expect(c.view().restored).toEqual({ confirmed: true, accountKey: false, vaults: 0 });
    await call(c, { type: "dismissRestoreNotice" });
    expect(c.view().restored).toBeUndefined();
  });
});

it("別の端末でメールアドレスを変えたあとも、記録の鍵導出のパラメータで確かめられる", async () => {
  const { c } = await stopped("アイテム");
  // 前のメールアドレスには、サーバがダミーのソルトを返す（ADR 0016 の 3-2）。
  const handle = globalThis.fetch;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    const res = await handle(url, init);
    if (!url.endsWith("/auth/kdf-params")) return res;
    return new Response(JSON.stringify({ ...((await res.json()) as object), salt: toBase64Url(new Uint8Array(16).fill(9)) }), { status: 200, headers: { "content-type": "application/json" } });
  });
  expect(titles(c)).toEqual([]);
  expect((await confirm(c)).ok).toBe(true);
  expect(titles(c)).toEqual(["古い"]);
});

describe("確認できないとき", () => {
  it("パスキーの承認でログインした拡張は、マスターパスワードでのログインを案内する", async () => {
    const { c } = await stopped("アイテム");
    const handle = globalThis.fetch;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) =>
      url.endsWith("/account/master-kdf")
        ? new Response(JSON.stringify({ error: "out_of_scope" }), { status: 403, headers: { "content-type": "application/json" } })
        : handle(url, init));
    const requests = unlockRequests();
    expect(await unchanged(c, () => confirm(c))).toMatchObject({ error: RESTORE_NEEDS_PASSWORD_LOGIN });
    expect(unlockRequests()).toBe(requests);
    // 案内のとおりにログインし直すと、つなぐ形のまま確認できる。
    vi.stubGlobal("fetch", handle);
    await call(c, { type: "logout" });
    await login(c);
    expect((await hello(c)).view.restore?.scope).toEqual(ITEMS);
    expect((await confirm(c)).view).toMatchObject({ status: "unlocked", agent: "connected" });
  });

  it("第 2 段を控えていない記録では、パスワードを比べず、控えにも書かない", async () => {
    const { c } = await stopped("アイテム");
    await call(c, { type: "lock" });
    await platform.local.set({ account: { ...(platform.local.read("account") as object), masterKdf: null, kdf: null } });
    const again = new Controller(platform);
    expect((await hello(again)).view.restore?.scope).toEqual(ITEMS);
    expect((await confirm(again)).ok).toBe(true);
    expect(record().masterKdf).toBeNull();
  });

  it("版 1 のころに戻ったら断る", async () => {
    const { c } = await stopped("アイテム");
    Object.assign(user(), { keyHierarchy: 1, accountKeyId: null, wrappedAccountKey: null });
    const requests = unlockRequests();
    expect(await unchanged(c, () => confirm(c))).toMatchObject({ error: RESTORE_AGENT_V1 });
    expect(unlockRequests()).toBe(requests);
  });

  it("常駐エージェントにつながらないか、拡張に出す Vault が変わっていたら、範囲を変えずに断る", async () => {
    const { c } = await stopped("アイテム");
    await call(c, { type: "lock" });
    await hello(c);
    const { vaultIds, sessionId } = record();
    agent.set({ extensionVaults: [chosen().id, other().id], policyVersion: 2 });
    await vi.waitFor(() => expect(c.view().status).toBe("locked"));
    const requests = unlockRequests();
    const shown = { ...VAULT };
    const attempt = () => call(c, { type: "confirmRestore", serverUrl: BASE, email: EMAIL, password: PASSWORD, secretKey: seeded.secretKey, storeSecretKey: false, shown });
    expect(await attempt()).toMatchObject({ ok: false, error: AGENT_POLICY_CHANGED });
    expect(record()).toMatchObject({ vaultIds, sessionId });
    agent.unavailable = true;
    agent.drop();
    expect(await attempt()).toMatchObject({ ok: false, error: AGENT_UNAVAILABLE });
    expect(unlockRequests()).toBe(requests);
    expect(known().resets).toBeUndefined();
  });
});
