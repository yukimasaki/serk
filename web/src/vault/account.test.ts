/**
 * アカウントの基本機能（ADR 0016）：`account_id` による端末の記録の判定、マスターパスワードと
 * メールアドレスの変更、アカウントの削除。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, RefreshUnavailableError } from "../api/client";
import { getDeviceAccount, saveDeviceAccount, savedSecretKey } from "../lib/deviceAccount";
import { FakeServer } from "../test/fakeServer";
import { loadWasm } from "../wasm";
import {
  SERVER_OUTDATED,
  WEB_MARKERS_KEY,
  checkAccount,
  recordAccount,
  webRevisionsKey,
} from "./accountRecords";
import { storageKey } from "./knownRevisions";
import {
  AccountChangedError,
  OutcomeUnknownError,
  PASSWORD_OUTCOME_UNKNOWN,
  UserError,
  VaultSession,
  newSecretKey,
  registerAccount,
  forgetChangedAccount,
  type StepUp,
} from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "another long passphrase";
/** テストの目標（偽サーバの第 1 段は 64 KiB・1 回）。 */
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.accountApi = true;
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


async function signUp() {
  const api = new ApiClient();
  const secretKey = newSecretKey();
  await registerAccount(api, EMAIL, PASSWORD, secretKey);
  const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
  return { session, secretKey, api };
}

describe("account_id によるデバイスの記録の判定（ADR 0016 の 3-3）", () => {
  const info = (id: string) => ({ account_id: id, email: EMAIL, master_key_generation: 0, passkeys: 0 });

  it("このサーバで初めてなら確かめずに始め、印のある ID はそのまま使う", () => {
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("a"), "none")).toEqual({ kind: "first", accountId: "a" });
    recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "a");
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("a"), "none").kind).toBe("known");
    // ほかの端末でメールアドレスを変えたあとでも、サーバの一覧にある ID ならそのまま使う。
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, "new@example.com", info("a"), "none").kind).toBe("known");
  });

  it("メールアドレスの鍵の古い記録があれば作り直しとし、知らない ID は初めてのアカウントとする", () => {
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("a"), "this").kind).toBe("rebuild");
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("a"), "other").kind).toBe("newAccount");
    recordAccount(localStorage, WEB_MARKERS_KEY, "other@example.com", "b");
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("a"), "none").kind).toBe("newAccount");
  });

  it("組の印と違う ID は止め、移した印のあるサーバで GET /account が無ければ古い版を疑う", () => {
    recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "a");
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, info("b"), "none").kind).toBe("changed");
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, null, "none").kind).toBe("outdated");
    localStorage.clear();
    expect(checkAccount(localStorage, WEB_MARKERS_KEY, EMAIL, null, "this").kind).toBe("legacy");
  });

  it("前の版の記録から作り直すときは確かめずに始め、account_id を鍵に基準を置き、メールアドレスの鍵の古い記録は写さずに残す", async () => {
    localStorage.setItem(storageKey(EMAIL), JSON.stringify({ v: 1, items: { "x/y": [9, 9] } }));
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("a"));
    const accountId = server.user(EMAIL).accountId;
    expect(localStorage.getItem(webRevisionsKey(accountId))).toContain(vaultId);
    expect(localStorage.getItem(storageKey(EMAIL))).toContain("x/y");
    expect(localStorage.getItem(webRevisionsKey(accountId))).not.toContain("x/y");
  });

  it("このブラウザで初めてのアカウントは確かめずに始める", async () => {
    recordAccount(localStorage, WEB_MARKERS_KEY, "other@example.com", "b");
    const { session } = await signUp();
    expect(session.accountId).toBe(server.user(EMAIL).accountId);
    expect(localStorage.getItem(WEB_MARKERS_KEY)).toContain(server.user(EMAIL).accountId);
  });

  it("初回の同期が失敗したら、印を残さない", async () => {
    localStorage.setItem(storageKey(EMAIL), JSON.stringify({ v: 1, items: {} }));
    const api = new ApiClient();
    const secretKey = newSecretKey();
    await registerAccount(api, EMAIL, PASSWORD, secretKey);
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "server");
    await expect(VaultSession.login(api, EMAIL, PASSWORD, secretKey)).rejects.toBeTruthy();
    expect(localStorage.getItem(WEB_MARKERS_KEY)).toBeNull();
    await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(localStorage.getItem(WEB_MARKERS_KEY)).toContain(server.user(EMAIL).accountId);
  });

  it("前と違うアカウントなら同期せずに止め、［このデバイスから削除］のあとはログインし直せる", async () => {
    const { session, secretKey } = await signUp();
    const before = server.user(EMAIL).accountId;
    await session.createVault("v");
    await saveDeviceAccount(EMAIL, secretKey);
    await session.logout();
    // アカウントを消して、同じメールアドレスで作り直したことにする（account_id が変わる）。
    server.user(EMAIL).accountId = "acct-recreated";
    const syncs = server.requests.filter((r) => r.path.endsWith("/sync")).length;
    const err = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AccountChangedError);
    expect(err).toMatchObject({ email: EMAIL, previousId: before });
    expect(server.requests.filter((r) => r.path.endsWith("/sync"))).toHaveLength(syncs);
    expect([...server.sessions.values()].every((s) => s.revoked)).toBe(true);

    expect(await forgetChangedAccount(EMAIL, before)).toBe("removed");
    expect(localStorage.getItem(webRevisionsKey(before))).toBeNull();
    expect(localStorage.getItem(WEB_MARKERS_KEY)).not.toContain(before);
    expect(getDeviceAccount()).toBeNull();
    const again = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(again.accountId).toBe("acct-recreated");
  });

  it("［このデバイスから削除］は、ほかのメールアドレスで保存した Secret Key を消さない", async () => {
    await loadWasm();
    recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "a");
    await saveDeviceAccount("other@example.com", newSecretKey());
    expect(await forgetChangedAccount(EMAIL, "a")).toBe("removed");
    expect(getDeviceAccount()?.email).toBe("other@example.com");
    expect(localStorage.getItem(WEB_MARKERS_KEY)).not.toContain('"a"');
  });

  it("前の ID をほかのメールアドレスで使い続けていれば、このメールアドレスの組だけを外し、基準は残す", async () => {
    await loadWasm();
    // ほかの端末でメールアドレスを old から new に変え、この端末でも new でログインした。そのあと old で別のアカウントを作った。
    recordAccount(localStorage, WEB_MARKERS_KEY, "old@example.com", "x");
    recordAccount(localStorage, WEB_MARKERS_KEY, "new@example.com", "x");
    localStorage.setItem(webRevisionsKey("x"), JSON.stringify({ v: 1, items: { "v/i": [3, 0] } }));
    expect(await forgetChangedAccount("old@example.com", "x")).toBe("removed");
    const markers = JSON.parse(localStorage.getItem(WEB_MARKERS_KEY)!) as { ids: string[]; pairs: Record<string, string> };
    expect(markers.pairs).toEqual({ "new@example.com": "x" });
    expect(markers.ids).toContain("x");
    expect(localStorage.getItem(webRevisionsKey("x"))).not.toBeNull();
    // 同じことをもう一度しても変わらない。
    expect(await forgetChangedAccount("old@example.com", "x")).toBe("removed");
    expect(localStorage.getItem(webRevisionsKey("x"))).not.toBeNull();
  });

  it("保存のロックを待つあいだにほかのタブが新しいアカウントの Secret Key を保存したら、その保存を消さない", async () => {
    await loadWasm();
    recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "a");
    await saveDeviceAccount(EMAIL, newSecretKey());
    const fresh = newSecretKey();
    // ロックを取る前に、ほかのタブが同じメールアドレスで新しいアカウント "b" にログインし、保存し直した。
    vi.stubGlobal("navigator", {
      ...navigator,
      locks: {
        request: async (_name: string, fn: () => unknown) => {
          recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "b");
          vi.unstubAllGlobals();
          await saveDeviceAccount(EMAIL, fresh);
          return fn();
        },
      },
    });
    expect(await forgetChangedAccount(EMAIL, "a")).toBe("stale");
    expect(getDeviceAccount()?.email).toBe(EMAIL);
    expect(savedSecretKey(EMAIL)).toBe(fresh);
  });

  it("止めたあとにほかのタブで新しいアカウントと組になっていたら、新しいアカウントの記録と保存を消さない", async () => {
    await loadWasm();
    // 古いタブが止めたときの組は "a"。そのあと、ほかのタブで前の記録を消し、新しいアカウント "b" でログインし直した。
    recordAccount(localStorage, WEB_MARKERS_KEY, EMAIL, "b");
    localStorage.setItem(webRevisionsKey("b"), JSON.stringify({ v: 1, items: {} }));
    await saveDeviceAccount(EMAIL, newSecretKey());
    expect(await forgetChangedAccount(EMAIL, "a")).toBe("stale");
    expect(localStorage.getItem(WEB_MARKERS_KEY)).toContain('"b"');
    expect(localStorage.getItem(webRevisionsKey("b"))).not.toBeNull();
    expect(getDeviceAccount()?.email).toBe(EMAIL);
  });

  it("移した印のあるサーバが GET /account を返さなければ、同期せずに止める", async () => {
    const { secretKey } = await signUp();
    server.accountApi = false;
    await expect(VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey)).rejects.toThrow(SERVER_OUTDATED);
  });

  it("GET /account の無い古いサーバでは、メールアドレスの鍵の記録で今のまま使い、アカウントの機能を出さない", async () => {
    server.accountApi = false;
    const { session } = await signUp();
    expect(session.accountId).toBeNull();
    await session.createVault("v");
    expect(localStorage.getItem(storageKey(EMAIL))).not.toBeNull();
    await expect(session.changeEmail(PASSWORD, "x", "new@example.com")).rejects.toBeInstanceOf(UserError);
  });
});

describe("マスターパスワードの変更（ADR 0016 の 2）", () => {
  it("Vault Key は変えずにラップし直し、新しいパスワードでどのデバイスからも読め、古いパスワードは断る", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("GitHub"));
    const before = server.items.get(`${vaultId}/${itemId}`)!.encrypted_payload;
    const beforeGeneration = server.user(EMAIL).masterGeneration;

    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);

    // 暗号文は変わらない（Vault Key を変えない）。第 2 段の世代は進む。
    expect(server.items.get(`${vaultId}/${itemId}`)!.encrypted_payload).toBe(before);
    expect(server.user(EMAIL).masterGeneration).toBe(beforeGeneration + 1);
    // 送ったのは Auth Key だけ。
    const sent = JSON.stringify(server.requests.map((r) => r.body));
    expect(sent).not.toContain(NEW_PASSWORD);
    expect(sent).not.toContain(secretKey);
    // このセッションは新しいトークンで使い続けられ、ロック解除は新しいパスワードで照らす。
    await session.createItem(vaultId, payload("after"));
    session.lock();
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toBeInstanceOf(UserError);
    await session.unlock(NEW_PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");

    const other = await VaultSession.login(new ApiClient(), EMAIL, NEW_PASSWORD, secretKey);
    expect(other.getSnapshot().items.map((i) => i.payload?.title).sort()).toEqual(["GitHub", "after"]);
    await expect(VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey)).rejects.toMatchObject({ status: 401 });
  });

  it("目標の無いサーバでは、v2 のアカウントは今のコストのまま、ソルトを作り直す", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey } = await signUp();
    server.kdfTarget = null;
    const before = server.user(EMAIL).masterKdf!;
    await session.createVault("v");
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    const after = server.user(EMAIL).masterKdf!;
    expect({ ...after, salt: "" }).toEqual({ ...before, salt: "" });
    expect(after.salt).not.toBe(before.salt);
  });

  it("今のパスワードか Secret Key が違えば、サーバに送らない", async () => {
    server.kdfTarget = TARGET;
    const { session } = await signUp();
    await expect(session.changePassword("wrong password!!", newSecretKey(), NEW_PASSWORD)).rejects.toThrow("正しくありません");
    expect(server.requests.some((r) => r.path.endsWith("/account/password"))).toBe(false);
  });

  it("Vault が多ければ預けてから確定する", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey } = await signUp();
    for (const name of ["a", "b", "c"]) await session.createVault(name);
    const chunk = VaultSession.switchChunk;
    VaultSession.switchChunk = 2;
    try {
      await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    } finally {
      VaultSession.switchChunk = chunk;
    }
    expect(server.requests.filter((r) => r.path.endsWith("/account/password/staged-vaults"))).toHaveLength(2);
    const commit = server.requests.find((r) => r.path.endsWith("/account/password"))!;
    expect((commit.body as { vaults: unknown[] }).vaults).toEqual([]);
  });

  it("預ける段階の切断では、ログアウトせずにやり直せる", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey, api } = await signUp();
    for (const name of ["a", "b", "c"]) await session.createVault(name);
    const chunk = VaultSession.switchChunk;
    VaultSession.switchChunk = 2;
    try {
      server.failNext((m, p) => m === "POST" && p.endsWith("/account/password/staged-vaults"), "server");
      await expect(session.changePassword(PASSWORD, secretKey, NEW_PASSWORD)).rejects.not.toBeInstanceOf(OutcomeUnknownError);
      expect(session.locked).toBe(false);
      expect(api.signedIn).toBe(true);
      await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    } finally {
      VaultSession.switchChunk = chunk;
    }
    expect(server.user(EMAIL).authKey).not.toBe("");
  });

  it("ほかのデバイスの変更と重なったら、同期し直してやり直す", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    // 送る前に、ほかの端末が Vault を変えた（version が進む）。
    const release = server.hold((m, p) => m === "POST" && p.endsWith("/account/password"));
    const done = session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    await vi.waitFor(() => expect(server.requests.some((r) => r.path.endsWith("/account/password"))).toBe(true));
    const vault = server.vaults.get(vaultId)!;
    const seq = ++server.seq;
    Object.assign(vault, { version: seq, sync_cursor: seq });
    release();
    await done;
    expect(server.requests.filter((r) => r.path.endsWith("/account/password"))).toHaveLength(2);
    expect(server.user(EMAIL).authKey).not.toBe("");
  });

  it("結果が分からなければ、鍵を捨ててログアウトし、どちらのパスワードで入るかを案内する", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey, api } = await signUp();
    await session.createVault("v");
    server.failNext((m, p) => m === "POST" && p.endsWith("/account/password"), "after");
    await expect(session.changePassword(PASSWORD, secretKey, NEW_PASSWORD)).rejects.toBeInstanceOf(OutcomeUnknownError);
    expect(session.locked).toBe(true);
    expect(session.abandonedReason).toBe(PASSWORD_OUTCOME_UNKNOWN);
    expect(api.signedIn).toBe(false);
    // サーバでは確定していたので、新しいパスワードで入れる。
    await VaultSession.login(new ApiClient(), EMAIL, NEW_PASSWORD, secretKey);
  });

  it("トークンを取り替えられずに送れなかっただけなら、鍵もログインも残し、もう一度送れる", async () => {
    server.kdfTarget = TARGET;
    for (const kind of ["network", "server", "after"] as const) {
      const { session, secretKey, api } = await signUp();
      await session.createVault("v");
      const isChange = (m: string, p: string) => m === "POST" && p.endsWith("/account/password");
      const release = server.hold(isChange);
      const sent = () => server.requests.filter((r) => isChange(r.method, r.path)).length;
      const before = sent();
      const changing = session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
      await vi.waitFor(() => expect(sent()).toBe(before + 1));
      server.expireAccessTokens();
      server.failNext((_m, p) => p === "/api/v1/auth/refresh", kind);
      release();
      await expect(changing, kind).rejects.toBeInstanceOf(RefreshUnavailableError);
      expect(session.locked).toBe(false);
      expect(session.abandonedReason).toBeNull();
      expect(api.signedIn).toBe(true);
      await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
      server.users.clear();
      server.vaults.clear();
      localStorage.clear();
    }
  });

  it("パスキーのあるアカウントは step-up してから送る", async () => {
    server.kdfTarget = TARGET;
    const { session, secretKey } = await signUp();
    await session.createVault("v");
    server.recoveryCodes.set(EMAIL, new Set(["c1"]));
    let steppedUp = 0;
    const stepUp: StepUp = async (run) => {
      try {
        return await run();
      } catch {
        steppedUp += 1;
        await session.api.request("POST", "/account/step-up", { body: {} });
        return run();
      }
    };
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD, stepUp);
    expect(steppedUp).toBe(1);
    expect(server.user(EMAIL).masterGeneration).toBe(2);
  });
});

describe("メールアドレスの変更（ADR 0016 の 3）", () => {
  it("鍵は変えずにメールアドレスを変え、このデバイスの印と保存したアカウントを新しいアドレスに移す", async () => {
    const { session, secretKey } = await signUp();
    await loadWasm();
    await saveDeviceAccount(EMAIL, secretKey);
    const vaultId = await session.createVault("v");
    const email = await session.changeEmail(PASSWORD, secretKey, "New@Example.com");
    expect(email).toBe("new@example.com");
    expect(session.email).toBe("new@example.com");
    expect(getDeviceAccount()?.email).toBe("new@example.com");
    // 新しいメールアドレスでログインすると、同じ account_id の基準をそのまま使う。
    const other = await VaultSession.login(new ApiClient(), "new@example.com", PASSWORD, secretKey);
    expect(other.getSnapshot().vaults.map((v) => v.id)).toEqual([vaultId]);
  });

  it("使われているメールアドレスは断る", async () => {
    await registerAccount(new ApiClient(), "taken@example.com", PASSWORD, newSecretKey());
    const { session, secretKey } = await signUp();
    await expect(session.changeEmail(PASSWORD, secretKey, "taken@example.com")).rejects.toMatchObject({
      code: "email_taken",
    });
    expect(session.email).toBe(EMAIL);
  });
});

describe("アカウントの削除（ADR 0016 の 5）", () => {
  it("消したら、このデバイスのそのアカウントの記録を消してログアウトの状態にする", async () => {
    const { session, secretKey, api } = await signUp();
    await loadWasm();
    await saveDeviceAccount(EMAIL, secretKey);
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("a"));
    const accountId = server.user(EMAIL).accountId;
    expect(localStorage.getItem(webRevisionsKey(accountId))).not.toBeNull();

    await session.deleteAccount(PASSWORD, secretKey);

    expect(server.users.has(EMAIL)).toBe(false);
    expect(session.locked).toBe(true);
    expect(api.signedIn).toBe(false);
    expect(localStorage.getItem(webRevisionsKey(accountId))).toBeNull();
    expect(localStorage.getItem(WEB_MARKERS_KEY)).not.toContain(accountId);
    expect(getDeviceAccount()).toBeNull();
  });

  it("結果が分からなければ、確認済みの基準を残す", async () => {
    const { session, secretKey } = await signUp();
    await session.createVault("v");
    const accountId = server.user(EMAIL).accountId;
    server.failNext((m, p) => m === "DELETE" && p.endsWith("/account"), "network");
    await expect(session.deleteAccount(PASSWORD, secretKey)).rejects.toBeInstanceOf(OutcomeUnknownError);
    session.forgetKeys();
    expect(session.locked).toBe(true);
    expect(localStorage.getItem(webRevisionsKey(accountId))).not.toBeNull();
  });

  it("マスターパスワードが違えば消さない", async () => {
    const { session } = await signUp();
    await expect(session.deleteAccount("wrong password!!", newSecretKey())).rejects.toBeInstanceOf(UserError);
    expect(server.users.has(EMAIL)).toBe(true);
  });
});
