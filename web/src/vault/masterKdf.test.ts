/**
 * 鍵導出の第 2 段（ADR 0012）：登録、ログイン・ロック解除での切り替え、ほかの端末の切り替えへの追従。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type MasterKdf, type VaultRewrap } from "../api/client";
import { FakeServer } from "../test/fakeServer";
import { KdfUnavailableError, WasmLoadError } from "../wasm";
import { KeyringHost, READY_ID, transferables, type KeyringRequest, type KeyringResponse } from "../wasm/keyringHost";
import { KeyringClient } from "../wasm/remoteKeyring";
import { KnownRevisions, storageKey } from "./knownRevisions";
import { WASM_COST_CHECKS, setCostChecksForTests } from "./kdfPolicy";
import {
  ConflictError,
  KEY_SETTINGS_CHANGED,
  ROTATION_PENDING_NOTICE,
  UserError,
  VaultSession,
  describeAuthError,
  newSecretKey,
  registerAccount,
  RegistrationNotSentError,
} from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
/** テストの目標（偽サーバの第 1 段は 64 KiB・1 回）。 */
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };
/** wasm32 で作業領域を確保できないコスト。 */
const UNALLOCATABLE = { memory_kib: 2 * 1024 * 1024, iterations: 1, parallelism: 1 };

let server: FakeServer;
const defaultChunk = VaultSession.switchChunk;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.install();
});

afterEach(() => {
  vi.unstubAllGlobals();
  VaultSession.switchChunk = defaultChunk;
  // test-setup.ts の広い範囲に戻す。
  setCostChecksForTests(testChecks);
});

const inTestRange = (c: { memory_kib: number; iterations: number; parallelism: number }) =>
  c.memory_kib >= 8 &&
  c.memory_kib <= 4 * 1024 * 1024 &&
  c.iterations >= 1 &&
  c.iterations <= 10 &&
  c.parallelism >= 1 &&
  c.parallelism <= 4;
const testChecks = { base: inTestRange, master: inTestRange };

function payload(title: string, secret = "s3cret"): ItemPayload {
  return {
    ...emptyPayload(),
    title,
    sections: [{ name: "", fields: [{ name: "password", value: secret, type: "hidden", protected: false }] }],
  };
}

const login = (secretKey: string) => VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);

/**
 * `crash` に当たる呼び出しで止まる Worker をまねた鍵束のクライアント（ブラウザがメモリ不足で Worker を
 * 止めたことにする）。`log` には Worker に届いた呼び出しと、その応答を残す。
 */
function crashingClient(crash: (req: KeyringRequest) => boolean) {
  const host = new KeyringHost();
  const log: { req: KeyringRequest; res?: KeyringResponse }[] = [];
  let respond: (res: KeyringResponse) => void = () => undefined;
  let fail: (err: Error) => void = () => undefined;
  let crashed = false;
  const client = new KeyringClient({
    post: (req, transfer) => {
      const copy = structuredClone(req, { transfer });
      const entry: { req: KeyringRequest; res?: KeyringResponse } = { req: copy };
      log.push(entry);
      if (crashed || crash(copy)) {
        crashed = true;
        setTimeout(() => fail(new WasmLoadError()), 0);
        return;
      }
      void host.handle(copy).then((res) => {
        entry.res = res;
        respond(structuredClone(res, { transfer: res.ok ? transferables(res.value) : [] }));
      });
    },
    onResponse: (h) => {
      respond = h;
      setTimeout(() => h({ id: READY_ID, ok: true, value: null }), 0);
    },
    onFailure: (h) => {
      fail = h;
    },
  });
  return { client, log };
}

/** 目標のコストで鍵束を作る呼び出し。 */
const derivesTarget = (req: KeyringRequest) =>
  req.op === "stage_keyring" && (req.args[0] as { memoryKib?: number } | null)?.memoryKib === TARGET.memory_kib;

const switches = () => server.requests.filter((r) => r.method === "POST" && r.path === "/api/v1/account/master-kdf");

/** v1 のアカウントに Vault とアイテムを作っておく。 */
async function v1Account(): Promise<{ secretKey: string; session: VaultSession; vaultId: string; itemId: string }> {
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await login(secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, payload("GitHub", "ghp_xxx"));
  return { secretKey, session, vaultId, itemId };
}

describe("鍵導出の第 2 段", () => {
  it("目標があれば、最初から第 2 段を持つアカウントを登録し、その Master Key で開ける", async () => {
    server.kdfTarget = TARGET;
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const register = server.requests.find((r) => r.path.endsWith("/auth/register"))!;
    const master = (register.body as { master_kdf: MasterKdf }).master_kdf;
    expect(master).toMatchObject(TARGET);
    expect(master.salt).toHaveLength(22);
    expect(server.user(EMAIL)).toMatchObject({ masterGeneration: 1 });

    const session = await login(secretKey);
    const vaultId = await session.createVault("v");
    // Vault の作成に Master Key の世代を付ける（ADR 0012 の 5-1）。
    const create = server.requests.find((r) => r.method === "POST" && r.path === "/api/v1/vaults")!;
    expect(create.body).toMatchObject({ master_key_generation: 1 });
    await session.createItem(vaultId, payload("a"));
    expect(switches()).toHaveLength(0);

    const again = await login(secretKey);
    expect(again.getSnapshot().items[0]?.payload?.title).toBe("a");
  });

  it("目標が登録のあいだに変わったら、取り直して 1 回だけやり直す", async () => {
    server.kdfTarget = TARGET;
    const secretKey = newSecretKey();
    const next = { memory_kib: 256, iterations: 1, parallelism: 1 };
    // 目標を取ったあとに、サーバの目標が変わったことにする。
    const release = server.hold((m, p) => m === "POST" && p.endsWith("/auth/register"));
    const registering = registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await vi.waitFor(() => expect(server.requests.some((r) => r.path.endsWith("/auth/register"))).toBe(true));
    server.kdfTarget = next;
    release();
    await registering;
    expect(server.user(EMAIL).masterKdf).toMatchObject(next);
    await expect(login(secretKey)).resolves.toBeDefined();
  });

  it("このデバイスで目標のコストを導出できなければ、アカウントを作らずに伝える", async () => {
    server.kdfTarget = UNALLOCATABLE;
    const err = await registerAccount(new ApiClient(), EMAIL, PASSWORD, newSecretKey()).catch((e: unknown) => e);
    // 登録の要求を送る前の失敗なので、包んで投げる（元のエラーは `cause`）。
    expect(err).toBeInstanceOf(RegistrationNotSentError);
    expect((err as RegistrationNotSentError).cause).toBeInstanceOf(KdfUnavailableError);
    expect(describeAuthError(err)).toContain("このデバイス");
    expect(server.users.size).toBe(0);
  });

  it("目標より低いアカウントは、ログインで第 2 段を切り替え、Vault Key を新しい Master Key でラップし直す", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    const before = server.vaults.get(vaultId)!;
    const wrappedBefore = before.wrapped_key;
    server.kdfTarget = TARGET;

    const session = await login(secretKey);
    const [sent] = switches();
    const body = sent!.body as { expected_generation: number; master_kdf: MasterKdf; vaults: VaultRewrap[] };
    expect(body.expected_generation).toBe(0);
    expect(body.master_kdf).toMatchObject(TARGET);
    // 鍵の世代は変えずに、全 Vault を送る（ADR 0012 の 5 節）。
    expect(body.vaults).toEqual([
      expect.objectContaining({ vault_id: vaultId, generation: before.generation, key_epoch: 1 }),
    ]);
    // パスワード・Secret Key・平文は送らない。
    const all = JSON.stringify(server.requests.map((r) => r.body));
    expect(all).not.toContain(PASSWORD);
    expect(all).not.toContain(secretKey);
    expect(all).not.toContain("ghp_xxx");

    expect(server.user(EMAIL)).toMatchObject({ masterGeneration: 1, masterKdf: body.master_kdf });
    expect(server.vaults.get(vaultId)!.wrapped_key).not.toBe(wrappedBefore);
    // 切り替えたセッションで、そのまま読み書きできる（Vault の作成には新しい世代を付ける）。
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("w");
    const creates = server.requests.filter((r) => r.method === "POST" && r.path === "/api/v1/vaults");
    expect(creates.at(-1)!.body).toMatchObject({ master_key_generation: 1 });

    // 新しくログインしても（新しい Master Key を導出し直して）開ける。もう切り替えない。
    const again = await login(secretKey);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(switches()).toHaveLength(1);
  });

  it("ロックの解除でも、サーバの今の第 2 段で開き、目標より低ければ切り替える", async () => {
    const { session, secretKey, vaultId, itemId } = await v1Account();
    session.lock();
    server.kdfTarget = TARGET;
    await session.unlock(PASSWORD, secretKey);
    expect(switches()).toHaveLength(1);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(switches()).toHaveLength(1);
  });

  it("ログインのあとでほかのデバイスが先に切り替えたら、同期で気づいてロックし、パスワードを聞き直して開く", async () => {
    const { session, secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = TARGET;
    // ほかの端末がログインして切り替える。
    await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(1);

    // 第 1 段は持っていないので、ロックしてパスワードを聞き直す（平文も捨てる）。
    await session.sync();
    expect(session.locked).toBe(true);
    expect(session.getSnapshot().lockReason).toBe(KEY_SETTINGS_CHANGED);
    expect(session.item(vaultId, itemId)).toBeUndefined();
    await session.unlock(PASSWORD, secretKey);
    expect(session.getSnapshot().lockReason).toBeNull();
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // 新しい世代で Vault を作れる。ほかの端末からも開ける。
    const created = await session.createVault("後から");
    await session.createItem(created, payload("b"));
    const other = await login(secretKey);
    expect(other.getSnapshot().items.map((i) => i.payload?.title).sort()).toEqual(["GitHub", "b"]);
    expect(switches()).toHaveLength(1);
  });
  it("ロックのあいだにほかのデバイスが切り替えても、ロックを解除できる", async () => {
    const { session, secretKey, vaultId, itemId } = await v1Account();
    session.lock();
    server.kdfTarget = TARGET;
    await login(secretKey);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(switches()).toHaveLength(1);
  });

  it("切り替えに気づく前に Vault を作ろうとして断られたら、ロックしてパスワードを聞き直す", async () => {
    const { session, secretKey } = await v1Account();
    server.kdfTarget = TARGET;
    await login(secretKey);
    // このセッションはまだ同期していない（世代 0 のまま）。旧い Master Key でラップした Vault は作られない。
    const vaults = server.vaults.size;
    await expect(session.createVault("w")).rejects.toBeInstanceOf(ConflictError);
    expect(server.vaults.size).toBe(vaults);
    expect(session.locked).toBe(true);
    await session.unlock(PASSWORD, secretKey);
    const id = await session.createVault("w");
    const other = await login(secretKey);
    expect(other.getSnapshot().vaults.find((v) => v.id === id)?.meta?.name).toBe("w");
  });
  it("2 つのデバイスが同時に切り替えたら、後から送ったほうは追従し、新しいラップと版も取り込む", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = TARGET;
    // 1 つ目の切り替えを止めておき、そのあいだに 2 つ目が先に切り替える。
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/master-kdf");
    const first = login(secretKey);
    await vi.waitFor(() => expect(switches()).toHaveLength(1));
    const second = await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    release();
    const late = await first;
    // 後から届いた切り替えは 409（世代が違う）で、もう切り替えない。
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    expect(late.locked).toBe(false);
    expect(late.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(second.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // 切り替えで進んだ Vault の版を取り込んであるので、名前を変えても衝突しない。
    expect(late.getSnapshot().vaults[0]?.server.version).toBe(server.vaults.get(vaultId)!.version);
    await late.renameVault(vaultId, "改名");
    await late.createVault("w");
    await expect(login(secretKey)).resolves.toBeDefined();
  });
  it("切り替えの応答が失われても、次の同期で気づいてパスワードを聞き直し、次のログインでも開ける", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = TARGET;
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/master-kdf", "after");
    const session = await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    await session.sync();
    expect(session.locked).toBe(true);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("w");
    const again = await login(secretKey);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });
  it("切り替えがサーバで失敗しても、今の Master Key のまま開け、次のログインで切り替える", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = TARGET;
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/master-kdf", "server");
    const session = await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(0);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("w");
    const again = await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("保留中の Vault Key のローテーションがあれば、終えも取りやめもせず、切り替えを見送って案内する", async () => {
    const { session, secretKey, vaultId, itemId } = await v1Account();
    // ローテーションを始めたが、確定の前に止まった。
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/commit"), "server");
    await expect(session.rotateVaultKey(vaultId)).rejects.toBeDefined();
    expect(server.rotations.has(vaultId)).toBe(true);
    const begin = server.requests.find((r) => r.method === "POST" && r.path.endsWith("/rotation"))!;
    expect(begin.body).toMatchObject({ master_key_generation: 0 });
    const rotation = server.rotations.get(vaultId)!.rotation_id;

    server.kdfTarget = TARGET;
    const other = await login(secretKey);
    expect(other.getSnapshot().kdfNotice).toBe(ROTATION_PENDING_NOTICE);
    expect(server.rotations.get(vaultId)?.rotation_id).toBe(rotation);
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(1);
    expect(server.user(EMAIL).masterGeneration).toBe(0);
    expect(server.requests.some((r) => r.method === "DELETE" && r.path.endsWith("/rotation"))).toBe(false);
    expect(other.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    other.dismissKdfNotice();
    expect(other.getSnapshot().kdfNotice).toBeNull();

    // 利用者がローテーションを終えたら、次のロック解除で切り替える。
    await other.rotateVaultKey(vaultId);
    other.lock();
    await other.unlock(PASSWORD, secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    expect(other.getSnapshot().kdfNotice).toBeNull();
    expect(other.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });
  it("Vault が多ければ、ラップを分けて預けてから確定する", async () => {
    const { session, secretKey } = await v1Account();
    await session.createVault("b");
    await session.createVault("c");
    VaultSession.switchChunk = 2;
    server.kdfTarget = TARGET;
    const upgraded = await login(secretKey);
    const staged = server.requests.filter((r) => r.path === "/api/v1/account/master-kdf/staged-vaults");
    expect(staged.map((r) => (r.body as { vaults: unknown[] }).vaults.length)).toEqual([2, 1]);
    expect((switches()[0]!.body as { vaults: unknown[] }).vaults).toEqual([]);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
    expect(upgraded.getSnapshot().vaults.every((v) => v.meta !== null)).toBe(true);
    const again = await login(secretKey);
    expect(again.getSnapshot().vaults.map((v) => v.meta?.name).sort()).toEqual(["b", "c", "開発"]);
  });

  it("このデバイスで目標のコストを導出できなければ、切り替えずに今の値のままログインする", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = UNALLOCATABLE;
    const session = await login(secretKey);
    expect(switches()).toHaveLength(0);
    expect(server.user(EMAIL).masterGeneration).toBe(0);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("アカウントの第 2 段をこのデバイスで導出できなければ、ログインせずに伝える", async () => {
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    server.user(EMAIL).masterKdf = { ...UNALLOCATABLE, salt: "AAAAAAAAAAAAAAAAAAAAAA" };
    server.user(EMAIL).masterGeneration = 1;
    const err = await login(secretKey).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KdfUnavailableError);
    expect(describeAuthError(err)).toBe(new KdfUnavailableError().message);
    // 発行されたセッションは失効させる。
    expect(server.requests.at(-1)?.path).toBe("/api/v1/auth/logout");
  });

  describe("serk-core の範囲での検査", () => {
    beforeEach(() => setCostChecksForTests(null));

    it("第 1 段のコストが範囲の外なら、導出もログインもしない", async () => {
      server.kdf = { memory_kib: 64, iterations: 1, parallelism: 1 };
      await expect(login(newSecretKey())).rejects.toBeInstanceOf(UserError);
      server.kdf = { memory_kib: 4 * 1024 * 1024, iterations: 3, parallelism: 1 };
      await expect(login(newSecretKey())).rejects.toBeInstanceOf(UserError);
      expect(server.requests.some((r) => r.path.endsWith("/auth/login"))).toBe(false);
    });

    // 第 1 段はテストの軽いコストのまま、第 2 段だけを serk-core の範囲で検査する。
    const masterInCoreRange = () => setCostChecksForTests({ base: testChecks.base, master: WASM_COST_CHECKS.master });

    it("第 2 段のコストが範囲の外なら、導出せずにログインをやめる", async () => {
      masterInCoreRange();
      const secretKey = newSecretKey();
      await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
      // 下限より低いコスト（サーバが弱い鍵を作らせようとした）。
      server.user(EMAIL).masterKdf = { memory_kib: 64, iterations: 1, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" };
      server.user(EMAIL).masterGeneration = 1;
      await expect(login(secretKey)).rejects.toBeInstanceOf(UserError);
      expect(server.requests.some((r) => r.path.endsWith("/auth/logout"))).toBe(true);
      // 上限より高いコスト（サーバが極端なメモリを要求した）。
      server.user(EMAIL).masterKdf = { ...UNALLOCATABLE, salt: "AAAAAAAAAAAAAAAAAAAAAA" };
      await expect(login(secretKey)).rejects.toBeInstanceOf(UserError);
      // ソルトが 16 バイトでない。
      server.user(EMAIL).masterKdf = { ...TARGET, memory_kib: 64 * 1024, iterations: 3, salt: "AAAA" };
      await expect(login(secretKey)).rejects.toBeInstanceOf(UserError);
    });

    it("目標が範囲の外なら、登録では断り、ログインでは切り替えない", async () => {
      masterInCoreRange();
      const { secretKey, vaultId, itemId } = await v1Account();
      server.kdfTarget = { memory_kib: 2 * 1024 * 1024, iterations: 3, parallelism: 1 };
      const err = await registerAccount(new ApiClient(), "other@example.com", PASSWORD, newSecretKey()).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(RegistrationNotSentError);
      expect((err as RegistrationNotSentError).cause).toBeInstanceOf(UserError);
      expect(server.users.size).toBe(1);
      const session = await login(secretKey);
      expect(switches()).toHaveLength(0);
      expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    });
  });

  it("目標のコストの導出で Worker が止まっても、新しい Worker で今の値のまま開いてログインする", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    server.kdfTarget = TARGET;
    const { client } = crashingClient(derivesTarget);
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    expect(client.broken).toBe(true);
    expect(session.locked).toBe(false);
    expect(switches()).toHaveLength(0);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("w");
    // このセッションでは、ロックを解除しても、もう切り替えない。
    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(switches()).toHaveLength(0);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("ロック解除のあとの切り替えで Worker が止まったら、ロックして導出からやり直させる", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    const { client } = crashingClient(derivesTarget);
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    session.lock();
    server.kdfTarget = TARGET;
    await session.unlock(PASSWORD, secretKey);
    expect(session.locked).toBe(true);
    await session.unlock(PASSWORD, secretKey);
    expect(session.locked).toBe(false);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(switches()).toHaveLength(0);
  });

  it("切り替えの応答を待つあいだにロックしたら、候補の鍵束も捨てる", async () => {
    const { secretKey } = await v1Account();
    const { client, log } = crashingClient(() => false);
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    session.lock();
    server.kdfTarget = TARGET;
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/master-kdf");
    const unlocking = session.unlock(PASSWORD, secretKey);
    await vi.waitFor(() => expect(switches()).toHaveLength(1));
    const handle = (log.find((e) => derivesTarget(e.req))!.res as { value: number }).value;
    const freed = () => log.some((e) => e.req.op === "free" && e.req.handle === handle);
    expect(freed()).toBe(false);
    session.lock();
    expect(freed()).toBe(true);
    release();
    await unlocking;
    // ロックのあとに届いた切り替えの応答で、捨てた鍵束を使わない。
    expect(log.some((e) => e.req.op === "adopt_master")).toBe(false);
  });

  it("ログインの同期でページを取ったあとにさらに次の世代へ切り替わったら、そのページを当てずに取り直す", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    // ログインの初回の同期を、ページを作る前に止める。
    const syncs = () => server.requests.filter((r) => r.path.startsWith("/api/v1/sync")).length;
    const before = syncs();
    const releaseSync = server.hold((m, p) => m === "GET" && p === "/api/v1/sync");
    const loggingIn = login(secretKey);
    await vi.waitFor(() => expect(syncs()).toBeGreaterThan(before));
    // そのあいだに、ほかの端末が世代 1 に切り替える。
    server.kdfTarget = TARGET;
    await login(secretKey);
    // 世代 1 のページを作らせ、追従で取る第 2 段を止めて、そのあいだにほかの端末が世代 2 に切り替える。
    const reads = () => server.requests.filter((r) => r.method === "GET" && r.path === "/api/v1/account/master-kdf").length;
    const seen = reads();
    const releaseRead = server.hold((m, p) => m === "GET" && p === "/api/v1/account/master-kdf");
    releaseSync();
    await vi.waitFor(() => expect(reads()).toBeGreaterThan(seen));
    server.kdfTarget = { memory_kib: 256, iterations: 1, parallelism: 1 };
    await login(secretKey);
    expect(server.user(EMAIL).masterGeneration).toBe(2);
    releaseRead();
    const session = await loggingIn;
    expect(session.locked).toBe(false);
    expect(session.getSnapshot().syncFailed).toBe(false);
    expect(session.getSnapshot().vaults[0]?.meta?.name).toBe("開発");
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });
  it("ロック解除の導出で Worker が止まったら、このデバイスでは開けないと伝え、次のロック解除で作り直す", async () => {
    const { secretKey, vaultId, itemId } = await v1Account();
    const { client } = crashingClient(derivesTarget);
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    server.kdfTarget = TARGET;
    await login(secretKey);
    await session.sync();
    expect(session.locked).toBe(true);
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toBeInstanceOf(KdfUnavailableError);
    expect(client.broken).toBe(true);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("ロック解除で、ロックの前に確かめたコストより低い第 2 段は受け付けない", async () => {
    server.kdfTarget = TARGET;
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const session = await login(secretKey);
    session.lock();
    // サーバが、新しい世代として低いコストを返した。
    server.user(EMAIL).masterKdf = { memory_kib: 64, iterations: 1, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" };
    server.user(EMAIL).masterGeneration = 2;
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toBeInstanceOf(UserError);
    expect(session.locked).toBe(true);
  });
  it("切り替えのあいだに認証が切れたら、ログインを失敗にして鍵と平文を捨てる", async () => {
    const { secretKey } = await v1Account();
    server.kdfTarget = TARGET;
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/master-kdf");
    const api = new ApiClient();
    const loggingIn = VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    await vi.waitFor(() => expect(switches()).toHaveLength(1));
    // アクセストークンもリフレッシュトークンも使えなくなった。
    server.expireAccessTokens();
    server.refresh.clear();
    release();
    await expect(loggingIn).rejects.toMatchObject({ status: 401 });
    expect(api.signedIn).toBe(false);
    expect(server.user(EMAIL).masterGeneration).toBe(0);
  });

  it("切り替えを確定した直後に認証が切れても（あとの同期で気づく）、ログインを失敗にする", async () => {
    const { secretKey } = await v1Account();
    server.kdfTarget = TARGET;
    // 切り替えはサーバで確定させ、応答を返す前に止める。
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/master-kdf", true);
    const api = new ApiClient();
    const loggingIn = VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    await vi.waitFor(() => expect(switches()).toHaveLength(1));
    server.expireAccessTokens();
    server.refresh.clear();
    release();
    await expect(loggingIn).rejects.toMatchObject({ status: 401 });
    expect(api.signedIn).toBe(false);
    expect(server.user(EMAIL).masterGeneration).toBe(1);
  });
  it("ラップし直す前にほかのタブが鍵の世代を進めていたら、切り替えずに、その Vault の平文を外す", async () => {
    const { session, secretKey, vaultId, itemId } = await v1Account();
    session.lock();
    server.kdfTarget = TARGET;
    // ロック解除の初回の同期のあと、切り替えが目標を取るところで止める（ロック解除で 2 回目の取得）。
    let reads = 0;
    const release = server.hold((m, p) => m === "GET" && p === "/api/v1/account/master-kdf" && ++reads === 2);
    const unlocking = session.unlock(PASSWORD, secretKey);
    await vi.waitFor(() => expect(reads).toBe(2));
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // そのあいだに、ほかのタブがこの Vault の鍵の世代 2 を確かめた。
    new KnownRevisions(storageKey(EMAIL)).noteVault(vaultId, 2, server.seq + 100);
    release();
    await unlocking;
    expect(switches()).toHaveLength(0);
    expect(session.item(vaultId, itemId)?.payload).toBeNull();
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)?.meta).toBeNull();
  });
});
