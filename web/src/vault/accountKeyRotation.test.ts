/**
 * 鍵の階層の版 2 への自動の切り替え（ADR 0017 の 1）と、Account Key の作り直し（ADR 0019）。
 *
 * 暗号は本物（serk-wasm）、サーバはモック（`FakeServer`）。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type ServerVault } from "../api/client";
import { FakeServer } from "../test/fakeServer";
import { upgradeAccountToV2 } from "../test/keyHierarchy";
import { COST_LOWERED, KEY_SETTINGS_ROLLED_BACK } from "./kdfState";
import {
  ACCOUNT_KEY_FINALIZE_UNKNOWN,
  ACCOUNT_KEY_ROTATION_STARTED,
  ACCOUNT_KEY_UNOPENED,
  ConflictError,
  KEY_SETTINGS_CHANGED,
  OutcomeUnknownError,
  ROTATION_PENDING_NOTICE,
  VaultSession,
  newSecretKey,
  registerAccount,
  type AccountKeyRotationProgress,
  type ConfirmAccount,
  type StepUp,
} from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
/** テストの目標（偽サーバの第 1 段は 64 KiB・1 回）。 */
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.accountApi = true;
  server.kdfTarget = TARGET;
  server.install();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function payload(title: string): ItemPayload {
  return {
    ...emptyPayload(),
    title,
    sections: [{ name: "", fields: [{ name: "password", value: "s3cret", type: "hidden", protected: false }] }],
  };
}

const accept: ConfirmAccount = async () => true;
const login = (secretKey: string) =>
  VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, undefined, undefined, undefined, accept);
const requests = (method: string, path: string | RegExp) =>
  server.requests.filter(
    (r) => r.method === method && (typeof path === "string" ? r.path === `/api/v1${path}` : path.test(r.path)),
  );

/** 版 1 のアカウントに Vault を 2 つ（アイテムを 1 つずつ）作る。版 2 への切り替えはまだ受け付けない。 */
async function v1Account(): Promise<{ secretKey: string; vaults: { id: string; itemId: string }[] }> {
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await login(secretKey);
  const vaults = [];
  for (const name of ["開発", "個人"]) {
    const id = await session.createVault(name);
    vaults.push({ id, itemId: await session.createItem(id, payload(`${name}のアイテム`)) });
  }
  await session.logout();
  expect(server.user(EMAIL).keyHierarchy).toBe(1);
  return { secretKey, vaults };
}

/** 版 2 のアカウント（WebUI のログインで自動で切り替える）。 */
async function v2Account() {
  const account = await v1Account();
  server.keyHierarchyV2 = true;
  const session = await login(account.secretKey);
  expect(server.user(EMAIL).keyHierarchy).toBe(2);
  return { ...account, session };
}

function titles(session: VaultSession): string[] {
  return session
    .getSnapshot()
    .items.map((i) => i.payload?.title ?? "(復号できない)")
    .sort();
}

const passkeyStepUp = (session: VaultSession): StepUp => async (run) => {
  try {
    return await run();
  } catch {
    await session.api.request("POST", "/account/step-up", { body: {} });
    return run();
  }
};

describe("版 2 への自動の切り替え", () => {
  it("パスワードでログインしたあと、全 Vault を Account Key でラップし直して版 2 にする", async () => {
    const { secretKey, vaults } = await v1Account();
    server.keyHierarchyV2 = true;
    const session = await login(secretKey);

    const user = server.user(EMAIL);
    expect(user).toMatchObject({ keyHierarchy: 2, masterGeneration: 2 });
    const sent = requests("POST", "/account/key-hierarchy");
    expect(sent).toHaveLength(1);
    const body = sent[0]!.body as Record<string, unknown>;
    expect(body).toMatchObject({ expected_generation: 1, account_key_id: user.accountKeyId });
    expect((body.vaults as unknown[]).length).toBe(2);
    for (const v of server.vaults.values()) expect(v.account_key_id).toBe(user.accountKeyId);
    // 送る前に、切り替えられるかを空の一時保存で照らす。
    expect(requests("POST", "/account/key-hierarchy/staged-vaults")[0]!.body).toMatchObject({ vaults: [] });
    // 秘密の値は送らない。
    expect(JSON.stringify(server.requests.map((r) => r.body))).not.toContain(PASSWORD);

    // そのまま読み書きでき、Vault の作成には版 2 の欄を付ける。
    expect(session.keyHierarchy).toBe(2);
    expect(session.item(vaults[0]!.id, vaults[0]!.itemId)?.payload?.title).toBe("開発のアイテム");
    await session.createVault("版 2");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ key_hierarchy: 2, account_key_id: user.accountKeyId });
    // ログインし直しても開ける（2 回目は切り替えない）。
    const again = await login(secretKey);
    expect(titles(again)).toEqual(["個人のアイテム", "開発のアイテム"]);
    expect(requests("POST", "/account/key-hierarchy")).toHaveLength(1);
  });

  it("サーバが版 2 を有効にしていなければ（409 key_hierarchy_disabled）、何もせず案内も出さない", async () => {
    const { secretKey } = await v1Account();
    const probes = requests("POST", "/account/key-hierarchy/staged-vaults").length;
    const session = await login(secretKey);
    expect(requests("POST", "/account/key-hierarchy/staged-vaults")).toHaveLength(probes + 1);
    expect(requests("POST", "/account/key-hierarchy")).toHaveLength(0);
    expect(server.user(EMAIL).keyHierarchy).toBe(1);
    expect(session.getSnapshot().kdfNotice).toBeNull();
    expect(session.keyHierarchy).toBe(1);
  });

  it("保留中の Vault Key のローテーションがあれば見送って案内する", async () => {
    const { secretKey, vaults } = await v1Account();
    const session = await login(secretKey);
    // 鍵のローテーションを始めたまま止める。
    server.failNext((m, p) => m === "PUT" && p.endsWith("/rotation/items"), "network");
    await expect(session.rotateVaultKey(vaults[0]!.id)).rejects.toThrow();
    expect(server.rotations.size).toBe(1);
    server.keyHierarchyV2 = true;
    const again = await login(secretKey);
    expect(server.user(EMAIL).keyHierarchy).toBe(1);
    expect(again.getSnapshot().kdfNotice).toBe(ROTATION_PENDING_NOTICE);
  });

  it("ほかの端末が先に切り替えたら、自分の Account Key を捨て、勝った端末の Account Key を開く", async () => {
    const { secretKey, vaults } = await v1Account();
    server.keyHierarchyV2 = true;
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/key-hierarchy");
    const loggingIn = login(secretKey);
    await vi.waitFor(() => expect(requests("POST", "/account/key-hierarchy")).toHaveLength(1));
    const winner = await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
    release();
    const session = await loggingIn;

    expect(server.user(EMAIL).accountKeyId).toBe(winner);
    // ロックせずに勝った端末の Account Key で開き、書き込みにはその ID を付ける。
    expect(session.locked).toBe(false);
    expect(session.item(vaults[1]!.id, vaults[1]!.itemId)?.payload?.title).toBe("個人のアイテム");
    await session.createVault("あとから");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ key_hierarchy: 2, account_key_id: winner });
  });

  it("確定の応答が届かなかったら、サーバの Account Key の ID が自分のものなら確定として受け付ける", async () => {
    const { secretKey, vaults } = await v1Account();
    server.keyHierarchyV2 = true;
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/key-hierarchy", "after");
    const session = await login(secretKey);
    const sentId = (requests("POST", "/account/key-hierarchy")[0]!.body as { account_key_id: string }).account_key_id;
    expect(server.user(EMAIL)).toMatchObject({ keyHierarchy: 2, accountKeyId: sentId });
    expect(session.locked).toBe(false);
    expect(session.item(vaults[0]!.id, vaults[0]!.itemId)?.payload?.title).toBe("開発のアイテム");
    await session.createVault("応答のあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: sentId });
  });

  it("確定の要求が届かなかったら（サーバは版 1 のまま）、保留の鍵を捨てて版 1 のまま使う", async () => {
    const { secretKey, vaults } = await v1Account();
    server.keyHierarchyV2 = true;
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/key-hierarchy", "network");
    const session = await login(secretKey);
    expect(server.user(EMAIL).keyHierarchy).toBe(1);
    expect(session.keyHierarchy).toBe(1);
    expect(session.item(vaults[0]!.id, vaults[0]!.itemId)?.payload?.title).toBe("開発のアイテム");
    await session.createVault("版 1 のまま");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ master_key_generation: 1 });
    // 次のログインで切り替える。
    await login(secretKey);
    expect(server.user(EMAIL).keyHierarchy).toBe(2);
  });

  it("サーバの目標が今のコストより低ければ切り替えない", async () => {
    const { secretKey } = await v1Account();
    server.keyHierarchyV2 = true;
    server.kdfTarget = { memory_kib: 64, iterations: 1, parallelism: 1 };
    const session = await login(secretKey);
    expect(server.user(EMAIL).keyHierarchy).toBe(1);
    expect(requests("POST", "/account/key-hierarchy")).toHaveLength(0);
    expect(session.locked).toBe(false);
  });
  it("版 2 への切り替えの route を知らないサーバ（404 not_found）でも、第 2 段は切り替える", async () => {
    const { secretKey } = await v1Account();
    server.keyHierarchyApi = false;
    server.kdfTarget = { memory_kib: 256, iterations: 1, parallelism: 1 };
    const session = await login(secretKey);
    expect(session.locked).toBe(false);
    expect(server.user(EMAIL).masterKdf?.memory_kib).toBe(256);
    expect(requests("POST", "/account/master-kdf")).toHaveLength(1);
  });

  it("ほかの端末の版 2 への切り替えに追従するときも、第 2 段のコストの低下は受け付けない", async () => {
    server.kdfTarget = { memory_kib: 256, iterations: 1, parallelism: 1 };
    const { secretKey } = await v1Account();
    const syncs = requests("GET", /\/sync/).length;
    const release = server.hold((m, p) => m === "GET" && p === "/api/v1/sync");
    const loggingIn = login(secretKey);
    await vi.waitFor(() => expect(requests("GET", /\/sync/).length).toBeGreaterThan(syncs));
    server.keyHierarchyV2 = true;
    await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
    const user = server.user(EMAIL);
    user.masterKdf = { ...user.masterKdf!, memory_kib: 128 };
    release();
    await expect(loggingIn).rejects.toThrow(COST_LOWERED);
  });
});

describe("Account Key の作り直し", () => {
  it("始める → Vault ごとのローテーション → 確定。古い Account Key は使わなくなる", async () => {
    const { secretKey, vaults, session } = await v2Account();
    const user = server.user(EMAIL);
    const oldId = user.accountKeyId!;
    const generation = user.masterGeneration;
    const other = await login(secretKey);

    const started = await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    expect(started.passkeys).toBe(0);
    const pending = user.pendingAccountKeyId!;
    expect(pending).toMatch(/^[0-9a-f]{32}$/);
    expect(pending).not.toBe(oldId);
    const begin = requests("POST", "/account/account-key/rotation")[0]!.body as Record<string, unknown>;
    expect(begin).toMatchObject({
      expected_account_key_id: oldId,
      expected_generation: generation,
      remove_passkeys: [],
      pending_account_key_id: pending,
    });
    expect(JSON.stringify(begin)).not.toContain(PASSWORD);
    // ほかの端末はログインし直しになる。この端末は新しいセッションで続ける。
    await expect(other.sync()).rejects.toThrow();
    expect(session.getSnapshot().accountKeyRotation).toEqual({ remaining: 2 });
    expect(await session.accountKeyRotationState()).toEqual({ pendingId: pending, switched: 0, total: 2, started: false });

    const progress: AccountKeyRotationProgress[] = [];
    await session.continueAccountKeyRotation((p) => progress.push(p));
    expect(progress[0]).toEqual({ vaultsDone: 0, vaultsTotal: 2, items: null });
    expect(progress.at(-1)).toEqual({ vaultsDone: 2, vaultsTotal: 2, items: null });
    expect(progress.some((p) => p.items !== null)).toBe(true);
    // ローテーションの開始は保留の ID で包む。
    for (const r of requests("POST", /\/vaults\/[^/]+\/rotation$/)) expect(r.body).toMatchObject({ account_key_id: pending });

    expect(user).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null, masterGeneration: generation + 1 });
    for (const v of server.vaults.values()) {
      expect(v.account_key_id).toBe(pending);
      expect(v.key_epoch).toBe(2);
    }
    expect(session.getSnapshot().accountKeyRotation).toBeNull();
    expect(session.locked).toBe(false);
    expect(titles(session)).toEqual(["個人のアイテム", "開発のアイテム"]);
    await session.createVault("作り直しのあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: pending });
    // ログインし直しても開ける。
    const again = await login(secretKey);
    expect(again.item(vaults[0]!.id, vaults[0]!.itemId)?.payload?.title).toBe("開発のアイテム");
  });

  it("疑わしいパスキーを消すときは、パスキーで確かめてから始める", async () => {
    const { secretKey, session } = await v2Account();
    server.recoveryCodes.set(EMAIL, new Set(["c1"]));
    await expect(session.beginAccountKeyRotation(PASSWORD, secretKey, [1])).rejects.toThrow();
    expect(server.user(EMAIL).pendingAccountKeyId ?? null).toBeNull();
    const started = await session.beginAccountKeyRotation(PASSWORD, secretKey, [1], passkeyStepUp(session));
    expect(started.passkeys).toBe(0);
    expect(server.recoveryCodes.has(EMAIL)).toBe(false);
    expect(requests("POST", "/account/account-key/rotation").at(-1)!.body).toMatchObject({ remove_passkeys: [1] });
  });

  it("違うマスターパスワードでは、何も送らずに断る", async () => {
    const { secretKey, session } = await v2Account();
    await expect(session.beginAccountKeyRotation("wrong password", secretKey, [])).rejects.toThrow();
    expect(requests("POST", "/account/account-key/rotation")).toHaveLength(0);
  });

  it("途中で止まったら（ロックした）、次に続きから行い、確定する", async () => {
    const { secretKey, vaults, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    let commits = 0;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/commit") && ++commits === 2, "network");
    await expect(session.continueAccountKeyRotation()).rejects.toThrow();
    expect([...server.vaults.values()].filter((v) => v.account_key_id === pending)).toHaveLength(1);
    expect(server.rotations.size).toBe(1);
    expect(session.getSnapshot().accountKeyRotation).toEqual({ remaining: 1 });
    expect(await session.accountKeyRotationState()).toMatchObject({ switched: 1, started: true });
    // 切り替えた Vault は保留の Account Key で、まだの Vault は今の Account Key で開く。
    expect(titles(session)).toEqual(["個人のアイテム", "開発のアイテム"]);

    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(titles(session)).toEqual(["個人のアイテム", "開発のアイテム"]);
    expect(session.getSnapshot().accountKeyRotation).toEqual({ remaining: 1 });
    const rotationsBefore = requests("POST", /\/vaults\/[^/]+\/rotation$/).length;
    await session.continueAccountKeyRotation();
    // 保留中のローテーションは、新しく始めずに続きから送る。
    expect(requests("POST", /\/vaults\/[^/]+\/rotation$/)).toHaveLength(rotationsBefore);
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });
    expect(session.item(vaults[1]!.id, vaults[1]!.itemId)?.payload?.title).toBe("個人のアイテム");
  });

  it("作り直しの途中でログインした端末は、今と保留の Account Key を Vault ごとに選んで開き、続きを行える", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    let commits = 0;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/commit") && ++commits === 2, "network");
    await expect(session.continueAccountKeyRotation()).rejects.toThrow();

    const other = await login(secretKey);
    expect(titles(other)).toEqual(["個人のアイテム", "開発のアイテム"]);
    expect(other.getSnapshot().accountKeyRotation).toEqual({ remaining: 1 });
    // 作り直しのあいだの Vault の作成は、保留の Account Key で包む。
    await other.createVault("途中で作る");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: pending });

    await other.continueAccountKeyRotation();
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });

    // 始めた端末は、同期で確定に追従する（ロックしない）。
    await session.sync();
    expect(session.locked).toBe(false);
    expect(session.getSnapshot().accountKeyRotation).toBeNull();
    expect(titles(session)).toEqual(["個人のアイテム", "開発のアイテム"]);
    await session.createVault("確定のあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: pending });
  });

  it("取りやめ：1 つも切り替えていなければ取りやめ、取りやめた ID は受け付けない", async () => {
    const { secretKey, session } = await v2Account();
    const current = server.user(EMAIL).accountKeyId!;
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const user = server.user(EMAIL);
    const aborted = { id: user.pendingAccountKeyId!, wrapped: user.pendingWrappedAccountKey! };
    await session.abortAccountKeyRotation();
    expect(user.pendingAccountKeyId).toBeNull();
    expect(session.getSnapshot().accountKeyRotation).toBeNull();
    await session.createVault("取りやめのあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: current });

    // サーバが取りやめた保留の鍵を出し直しても、受け付けない。
    Object.assign(user, { pendingAccountKeyId: aborted.id, pendingWrappedAccountKey: aborted.wrapped });
    await expect(session.accountKeyRotationState()).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    session.lock();
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it("1 つでも Vault を切り替えたら、取りやめられない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    let commits = 0;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/commit") && ++commits === 2, "network");
    await expect(session.continueAccountKeyRotation()).rejects.toThrow();
    await expect(session.abortAccountKeyRotation()).rejects.toThrow(ACCOUNT_KEY_ROTATION_STARTED);
    expect(server.user(EMAIL).pendingAccountKeyId).not.toBeNull();
  });

  it("保留の鍵で始めたローテーションが残っていれば、切り替えた Vault が無くても取りやめられない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    server.failNext((m, p) => m === "PUT" && p.endsWith("/rotation/items"), "network");
    await expect(session.continueAccountKeyRotation()).rejects.toThrow();
    expect(await session.accountKeyRotationState()).toMatchObject({ switched: 0, started: true });
    await expect(session.abortAccountKeyRotation()).rejects.toThrow(ACCOUNT_KEY_ROTATION_STARTED);
  });

  it("取りやめた保留の鍵で包んだ Vault は、サーバが出し直しても開かない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    const id = await session.createVault("保留の鍵で作った");
    expect(session.getSnapshot().vaults.find((v) => v.id === id)?.meta?.name).toBe("保留の鍵で作った");
    const saved: ServerVault = { ...server.vaults.get(id)! };
    expect(saved.account_key_id).toBe(pending);
    // ほかの端末がこの Vault を消してから取りやめた。
    server.removeVault(id);
    await session.sync();
    await session.abortAccountKeyRotation();
    // サーバが古いバックアップから、その Vault を出し直した。
    const seq = ++server.seq;
    server.vaults.set(id, { ...saved, version: seq, sync_cursor: seq, generation: seq });
    await session.sync();
    expect(session.getSnapshot().vaults.find((v) => v.id === id)?.meta ?? null).toBeNull();
  });

  it("確定の応答が届かなくても、サーバの今の Account Key が送った ID なら手元の更新だけで終える", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/finalize"), "after");
    await session.continueAccountKeyRotation();
    expect(server.user(EMAIL).accountKeyId).toBe(pending);
    expect(session.getSnapshot().accountKeyRotation).toBeNull();
    await session.createVault("確定のあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: pending });
  });

  it("確定の応答も状態も届かなかったあと、ほかの端末が次の作り直しを始めていても、それは進めない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/finalize"), "after");
    server.failNext(
      (m, p) => m === "GET" && p.endsWith("/account/master-kdf") && requests("POST", /\/finalize$/).length > 0,
      "network",
    );
    await expect(session.continueAccountKeyRotation()).rejects.toThrow(ACCOUNT_KEY_FINALIZE_UNKNOWN);
    expect(server.user(EMAIL).accountKeyId).toBe(pending);
    // ほかの端末が次の作り直しを始めた（サーバの保留の欄だけをまねる）。
    Object.assign(server.user(EMAIL), { pendingAccountKeyId: "f".repeat(32), pendingWrappedAccountKey: "x" });
    const rotationsBefore = requests("POST", /\/vaults\/[^/]+\/rotation$/).length;
    await session.continueAccountKeyRotation();
    expect(requests("POST", /\/vaults\/[^/]+\/rotation$/)).toHaveLength(rotationsBefore);
    expect(requests("POST", /\/finalize$/)).toHaveLength(1);
    expect(titles(session)).toEqual(["個人のアイテム", "開発のアイテム"]);
  });

  it("新しい Account Key は、今の Master Key で開けるときだけ受け付ける", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const other = await login(secretKey);
    await session.continueAccountKeyRotation();
    // サーバが、確定した ID に別のラップ（古い Account Key のもの）を付けて返す。
    const user = server.user(EMAIL);
    const firstWrap = requests("POST", "/account/key-hierarchy")[0]!.body as { wrapped_account_key: string };
    user.wrappedAccountKey = firstWrap.wrapped_account_key;
    await other.sync();
    expect(other.locked).toBe(true);
    expect(other.getSnapshot().lockReason).toBe(KEY_SETTINGS_CHANGED);
    await expect(other.unlock(PASSWORD, secretKey)).rejects.toThrow(ACCOUNT_KEY_UNOPENED);
  });

  it("作り直しで捨てた古い Account Key を、サーバが新しい世代として出し直しても受け付けない", async () => {
    const { secretKey, session } = await v2Account();
    const user = server.user(EMAIL);
    const old = { id: user.accountKeyId!, wrapped: user.wrappedAccountKey! };
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await session.continueAccountKeyRotation();
    Object.assign(user, { accountKeyId: old.id, wrappedAccountKey: old.wrapped, masterGeneration: user.masterGeneration + 1 });
    await session.sync();
    expect(session.locked).toBe(true);
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it("始める要求の応答が届かなかったら、鍵を捨ててログインし直してもらい、ログインのあと続きから行える", async () => {
    const { secretKey, session } = await v2Account();
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/account-key/rotation", "after");
    await expect(session.beginAccountKeyRotation(PASSWORD, secretKey, [])).rejects.toBeInstanceOf(OutcomeUnknownError);
    expect(session.locked).toBe(true);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    const again = await login(secretKey);
    expect(again.getSnapshot().accountKeyRotation).toEqual({ remaining: 2 });
    await again.continueAccountKeyRotation();
    expect(server.user(EMAIL).accountKeyId).toBe(pending);
  });

  it("作り直しのあいだは、第 2 段の自動の切り替えを行わない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    server.kdfTarget = { memory_kib: 256, iterations: 1, parallelism: 1 };
    const before = requests("POST", "/account/master-kdf").length;
    await login(secretKey);
    expect(requests("POST", "/account/master-kdf")).toHaveLength(before);
  });

  it("始める要求の応答を待つあいだは、まだ確かめていない保留の鍵で包んだ Vault の作成とローテーションを送らない", async () => {
    const { secretKey, vaults, session } = await v2Account();
    const current = server.user(EMAIL).accountKeyId!;
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/account-key/rotation");
    const beginning = session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await vi.waitFor(() => expect(requests("POST", "/account/account-key/rotation")).toHaveLength(1));
    const creates = requests("POST", "/vaults").length;
    await expect(session.createVault("待つあいだ")).rejects.toBeInstanceOf(ConflictError);
    await expect(session.rotateVaultKey(vaults[0]!.id)).rejects.toBeInstanceOf(ConflictError);
    expect(requests("POST", "/vaults")).toHaveLength(creates);
    expect(requests("POST", /\/vaults\/[^/]+\/rotation$/)).toHaveLength(0);
    expect(server.vaults.size).toBe(2);
    release();
    await beginning;
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    expect(pending).not.toBe(current);
    const id = await session.createVault("始めたあと");
    expect(server.vaults.get(id)!.account_key_id).toBe(pending);
    expect(session.getSnapshot().vaults.find((v) => v.id === id)?.meta?.name).toBe("始めたあと");
  });

  it("始める要求の応答を待つあいだにログアウトしたら、届いたトークンを使い始めない", async () => {
    const { secretKey, session } = await v2Account();
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/account-key/rotation", true);
    const beginning = session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await vi.waitFor(() => expect(requests("POST", "/account/account-key/rotation")).toHaveLength(1));
    await session.logout();
    release();
    await expect(beginning).rejects.toThrow();
    expect(session.api.signedIn).toBe(false);
  });

  it("［続ける］の同期でほかの端末の確定に追従しても、キャンセル扱いにせずに完了とする", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    const other = await login(secretKey);
    await session.continueAccountKeyRotation();
    expect(server.user(EMAIL).accountKeyId).toBe(pending);
    // 確定を知らない端末で［続ける］を押す。
    await other.continueAccountKeyRotation();
    expect(other.getSnapshot().accountKeyRotation).toBeNull();
    await other.createVault("確定のあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: pending });
  });

  it("ほかの端末が取りやめたら（世代は進まない）、同期で手元の保留の鍵を捨てる", async () => {
    const { secretKey, session } = await v2Account();
    const current = server.user(EMAIL).accountKeyId!;
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const other = await login(secretKey);
    expect(other.getSnapshot().accountKeyRotation).toEqual({ remaining: 2 });
    await session.abortAccountKeyRotation();
    await other.sync();
    expect(other.getSnapshot().accountKeyRotation).toBeNull();
    await other.createVault("取りやめのあと");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: current });
  });

  it("ほかの端末が取りやめたあとの書き込みが断られたら、取り直して保留の鍵を捨てる", async () => {
    const { secretKey, session } = await v2Account();
    const current = server.user(EMAIL).accountKeyId!;
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const other = await login(secretKey);
    await session.abortAccountKeyRotation();
    await expect(other.createVault("断られる")).rejects.toBeInstanceOf(ConflictError);
    expect(other.getSnapshot().accountKeyRotation).toBeNull();
    await other.createVault("やり直し");
    expect(requests("POST", "/vaults").at(-1)!.body).toMatchObject({ account_key_id: current });
  });
});

describe("版 2 への自動の切り替えと step-up", () => {
  it("パスキーのあるアカウントで step-up を求められたら、パスキーを求めずに見送る", async () => {
    const { secretKey } = await v1Account();
    server.keyHierarchyV2 = true;
    server.recoveryCodes.set(EMAIL, new Set(["c1"]));
    const api = new ApiClient();
    const session = await VaultSession.login(
      api,
      EMAIL,
      PASSWORD,
      secretKey,
      undefined,
      undefined,
      (pending) => api.recoveryLogin(pending, "c1"),
      accept,
    );
    expect(requests("POST", "/account/key-hierarchy")).toHaveLength(1);
    expect(server.requests.some((r) => r.path.includes("/account/step-up"))).toBe(false);
    expect(server.user(EMAIL).keyHierarchy).toBe(1);
    expect(session.locked).toBe(false);
    expect(session.keyHierarchy).toBe(1);
  });
});

describe("2 台で進める・ロックと重なる", () => {
  /**
   * `session` の 2 回目の同期の前に `then` を待つ。［続ける］は、最初の同期のあとで一覧を作り、Vault ごとの処理の
   * 前に同期し直すので、一覧を作り終えたところに割り込める。
   */
  function beforeSecondSync(session: VaultSession, then: () => Promise<void>) {
    const original = session.sync.bind(session);
    let calls = 0;
    vi.spyOn(session, "sync").mockImplementation(async () => {
      if (++calls === 2) await then();
      return original();
    });
  }

  it("一覧を作ったあとにほかの端末が作り直しを確定したら、もう暗号化し直さずに完了とする", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    const other = await login(secretKey);
    beforeSecondSync(other, () => session.continueAccountKeyRotation());
    await other.continueAccountKeyRotation();
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });
    // 先に進めた端末の 2 回だけで、ほかの端末は暗号化し直していない。
    expect(requests("POST", /\/vaults\/[^/]+\/rotation$/)).toHaveLength(2);
    for (const v of server.vaults.values()) expect(v.key_epoch).toBe(2);
    expect(other.getSnapshot().accountKeyRotation).toBeNull();
    expect(titles(other)).toEqual(["個人のアイテム", "開発のアイテム"]);
  });

  it("一覧を作ったあとにほかの端末が切り替えた Vault は飛ばし、残りだけを進める", async () => {
    const { secretKey, vaults, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    const other = await login(secretKey);
    const sorted = [...vaults].map((v) => v.id).sort();
    // ほかの端末が、1 つ目の Vault だけを切り替える。
    beforeSecondSync(other, () => session.rotateVaultKey(sorted[0]!));
    await other.continueAccountKeyRotation();
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });
    expect(server.vaults.get(sorted[0]!)!.key_epoch).toBe(2);
    expect(server.vaults.get(sorted[1]!)!.key_epoch).toBe(2);
    expect(requests("POST", /\/vaults\/[^/]+\/rotation$/)).toHaveLength(2);
  });

  it("最後の Vault のあとにロックされたら、確定を送らない", async () => {
    const { secretKey, session } = await v2Account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const original = session.rotateVaultKey.bind(session);
    let rotated = 0;
    vi.spyOn(session, "rotateVaultKey").mockImplementation(async (id, onProgress) => {
      await original(id, onProgress);
      if (++rotated === 2) session.lock();
    });
    await expect(session.continueAccountKeyRotation()).rejects.toThrow("ロックされています。");
    expect(requests("POST", /\/finalize$/)).toHaveLength(0);
    expect(server.user(EMAIL).pendingAccountKeyId).not.toBeNull();
  });
});

