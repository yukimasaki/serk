/**
 * Account Key の ID の控え（ADR 0019 の 7）。画面を開き直したあとも、サーバが捨てた Account Key の ID と古い
 * ラップを組にして返したら、鍵を開く前に断る。
 *
 * 暗号は本物（serk-wasm）、サーバと認証器はモック。画面の開き直しは、新しいセッションでまねる。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { startRecovery } from "../api/recovery";
import { toBase64Url } from "../lib/encoding";
import { FakeServer } from "../test/fakeServer";
import { RemoteKeyring } from "../wasm/remoteKeyring";
import { WEB_MARKERS_KEY, recordAccount, webAccountKeysKey, webRevisionsKey } from "./accountRecords";
import { KEY_SETTINGS_ROLLED_BACK, type MasterState } from "./kdfState";
import { KnownAccountKeys, MAX_RETIRED_ACCOUNT_KEYS, readCheckedMasterState, type AccountKeysRecord } from "./knownAccountKeys";
import {
  PRF_LOGIN_UNOPENED_ENTERED, VaultSession, forgetChangedAccount, newSecretKey, openRecoveryKey, recoveryAuthKey, registerAccount,
} from "./session";
import { emptyPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };
const CREDENTIAL_ID = new Uint8Array(16).fill(7);
const FAKE_ID = "0".repeat(32);

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.accountApi = true;
  server.kdfTarget = TARGET;
  server.keyHierarchyV2 = true;
  server.install();
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => ({
        id: toBase64Url(CREDENTIAL_ID),
        rawId: CREDENTIAL_ID.slice().buffer,
        type: "public-key",
        response: {
          clientDataJSON: new ArrayBuffer(1),
          authenticatorData: new ArrayBuffer(2),
          signature: new ArrayBuffer(3),
          userHandle: new ArrayBuffer(4),
        },
        getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(9).buffer } } }),
      })),
    },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const user = () => server.user(EMAIL);
const login = (secretKey: string) => VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
const passkeyLogin = (secretKey: string) => VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
const storageKey = () => webAccountKeysKey(user().accountId);
const stored = () =>
  JSON.parse(localStorage.getItem(storageKey()) ?? "null") as
    | { current: string | null; pending: string | null; retired: string[] }
    | null;

/** 版 2 のアカウントに Vault とアイテムを 1 つずつ作る。 */
async function account() {
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await login(secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, { ...emptyPayload(), title: "GitHub" });
  const title = (s: VaultSession) => s.item(vaultId, itemId)?.payload?.title;
  return { secretKey, session, title };
}

/** サーバの今の Account Key と PRF・復旧キーのラップを控え、あとで出し直せるようにする。 */
function backup() {
  const { accountKeyId, wrappedAccountKey } = user();
  const prf = server.prfWraps.get(EMAIL);
  const recovery = server.recoveryKeys.get(EMAIL);
  return {
    id: accountKeyId!,
    replay: () => {
      Object.assign(user(), {
        accountKeyId, wrappedAccountKey, pendingAccountKeyId: null, pendingWrappedAccountKey: null,
      });
      if (prf) server.prfWraps.set(EMAIL, prf);
      if (recovery) server.recoveryKeys.set(EMAIL, recovery);
    },
  };
}

async function rotate(session: VaultSession, secretKey: string) {
  await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
  await session.continueAccountKeyRotation();
}

async function recoveryMaterial(text: string, secretKey: string) {
  const signal = new AbortController().signal;
  const keys = { recoveryKey: text, secretKey };
  const api = new ApiClient();
  const started = await startRecovery(api, EMAIL, await recoveryAuthKey(keys), "test", signal);
  if (started.kind !== "verified") throw new Error("2 つ目の要素は無いはず");
  return { api, keys, signal, ref: started.ref, material: started.material };
}

describe("画面を開き直したあとの、捨てた Account Key の出し直し", () => {
  it("パスワードのログインで、鍵を開く前に断る", async () => {
    const { secretKey, session } = await account();
    const old = backup();
    await rotate(session, secretKey);
    const current = user().accountKeyId!;
    expect(stored()).toMatchObject({ current, pending: null, retired: [old.id] });
    await session.logout();
    old.replay();

    const open = vi.spyOn(RemoteKeyring.prototype, "unlockAccountKey");
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(open).not.toHaveBeenCalled();
    expect(stored()).toMatchObject({ current, retired: [old.id] });
  });

  it("ロック解除で、このセッションが見ていない、ほかのタブの作り直しで捨てた ID も断る", async () => {
    const { secretKey, session } = await account();
    const old = backup();
    const other = await login(secretKey);
    other.lock();
    await rotate(session, secretKey);
    old.replay();
    // 作り直しで失効した、ほかのタブのセッションも使える状態にする（断る理由を控えだけにする）。
    for (const s of server.sessions.values()) s.revoked = false;
    const open = vi.spyOn(RemoteKeyring.prototype, "unlockAccountKey");
    await expect(other.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(open).not.toHaveBeenCalled();
  });

  it("同期で状態を読んだときに届いたら、ロックする", async () => {
    const { secretKey, session } = await account();
    const old = backup();
    await rotate(session, secretKey);
    old.replay();
    user().masterGeneration += 1;
    await session.sync();
    expect(session.locked).toBe(true);
  });

  it("PRF のログインとロック解除で、鍵を開く前に断る", async () => {
    const { secretKey, session, title } = await account();
    await session.enablePasskeyUnlock(1, secretKey, null);
    const old = backup();
    const byPasskey = await passkeyLogin(secretKey);
    expect(title(byPasskey)).toBe("GitHub");
    byPasskey.lock();
    await rotate(session, secretKey);
    old.replay();
    for (const s of server.sessions.values()) s.revoked = false;

    const open = vi.spyOn(RemoteKeyring.prototype, "unlockAccountKeyWithPrf");
    await expect(byPasskey.unlockWithPasskey(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    await expect(passkeyLogin(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(open).not.toHaveBeenCalled();
  });

  it("復旧キーで開く前に断り、開いたあとに捨てた ID も、再設定を送る前に断る", async () => {
    const { secretKey, session } = await account();
    const signal = new AbortController().signal;
    const { text } = await session.prepareRecoveryKey(null, { password: PASSWORD, secretKey }, signal);
    const old = backup();
    const before = await recoveryMaterial(text, secretKey);
    const opened = await openRecoveryKey(before.keys, before.material, signal, EMAIL);
    await rotate(session, secretKey);
    old.replay();

    const open = vi.spyOn(RemoteKeyring.prototype, "unlockAccountKeyWithRecovery");
    const { api, keys, ref, material } = await recoveryMaterial(text, secretKey);
    await expect(openRecoveryKey(keys, material, signal, EMAIL)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(open).not.toHaveBeenCalled();
    await expect(
      VaultSession.recover(api, { email: EMAIL, password: "a new test password", secretKey, ref, material, opened, signal }),
    ).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(server.requests.some((r) => r.path.endsWith("/auth/recovery/complete"))).toBe(false);
    opened.keyring.free();
  });

  it("取りやめた保留の ID を断る", async () => {
    const { secretKey, session, title } = await account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const { pendingAccountKeyId, pendingWrappedAccountKey } = user();
    await session.abortAccountKeyRotation();
    await session.logout();
    expect(title(await login(secretKey))).toBe("GitHub");
    Object.assign(user(), { pendingAccountKeyId, pendingWrappedAccountKey });
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it("パスキーだけで使っていたブラウザでも、作り直しで置き換えた ID を捨てる", async () => {
    const { secretKey, session } = await account();
    await session.enablePasskeyUnlock(1, secretKey, null);
    const old = backup();
    await session.logout();
    localStorage.removeItem(storageKey());
    const byPasskey = await passkeyLogin(secretKey);
    expect(stored()).toBeNull();
    await rotate(byPasskey, secretKey);
    expect(stored()).toMatchObject({ current: user().accountKeyId, retired: [old.id] });
    old.replay();
    await expect(passkeyLogin(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });
});

describe("版 2 で使ったあとの、版 1 の応答", () => {
  /** 版 1 で作ったアカウントを版 2 に切り替える。`replay` は、サーバの鍵の状態と Vault の行を版 1 のころに戻す。 */
  async function switched() {
    server.keyHierarchyV2 = false;
    const { secretKey, session, title } = await account();
    await session.logout();
    const keysOf = () => {
      const { masterKdf, masterGeneration, keyHierarchy, accountKeyId, wrappedAccountKey } = user();
      const vaults = [...server.vaults.values()].map((v) => [v, v.wrapped_key, v.account_key_id] as const);
      return () => {
        Object.assign(user(), { masterKdf, masterGeneration, keyHierarchy, accountKeyId, wrappedAccountKey });
        for (const [vault, wrapped_key, account_key_id] of vaults) Object.assign(vault, { wrapped_key, account_key_id });
      };
    };
    expect(user().keyHierarchy).toBe(1);
    const replay = keysOf();
    server.keyHierarchyV2 = true;
    const current = await login(secretKey);
    expect(user().keyHierarchy).toBe(2);
    return { secretKey, session: current, title, replay, restore: keysOf() };
  }

  it("新しいログインを断り、切り替えをやり直さず、正しい応答に戻ればログインできる", async () => {
    const { secretKey, session, title, replay, restore } = await switched();
    await session.logout();
    const before = localStorage.getItem(storageKey());
    expect(stored()).toMatchObject({ current: user().accountKeyId, retired: [] });

    replay();
    server.requests.length = 0;
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(server.requests.some((r) => r.path.includes("/account/key-hierarchy"))).toBe(false);
    expect(user().keyHierarchy).toBe(1);
    expect(localStorage.getItem(storageKey())).toBe(before);

    restore();
    expect(title(await login(secretKey))).toBe("GitHub");
  });

  it("控えの無いブラウザでは、版 1 のアカウントでログインして版 2 に切り替えられる", async () => {
    const { secretKey, session, title, replay } = await switched();
    await session.logout();
    localStorage.removeItem(storageKey());
    replay();
    expect(title(await login(secretKey))).toBe("GitHub");
    expect(stored()).toEqual({ v: 1, current: user().accountKeyId, pending: null, retired: [] });
  });
});

describe("控えを進める条件", () => {
  it("サーバが PRF のラップに嘘の ID を付けて返したら開かず、控えも進めない", async () => {
    const { secretKey, session, title } = await account();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const real = user().accountKeyId!;
    const wrap = server.prfWraps.get(EMAIL)!;
    const before = localStorage.getItem(storageKey());
    expect(stored()).toMatchObject({ current: real, retired: [] });

    user().accountKeyId = FAKE_ID;
    server.prfWraps.set(EMAIL, { ...wrap, accountKeyId: FAKE_ID });
    // 読まなくなった v1 のラップでも同じことは、`wrapFormat.test.tsx` で確かめる。
    await expect(passkeyLogin(secretKey)).rejects.toThrow(PRF_LOGIN_UNOPENED_ENTERED);
    expect(localStorage.getItem(storageKey())).toBe(before);

    user().accountKeyId = real;
    server.prfWraps.set(EMAIL, wrap);
    expect(title(await passkeyLogin(secretKey))).toBe("GitHub");
    expect(title(await login(secretKey))).toBe("GitHub");
  });

  it("Master Key のラップを開けなかった ID では進めない", async () => {
    const { secretKey, session, title } = await account();
    await session.logout();
    const real = user().accountKeyId!;
    const before = localStorage.getItem(storageKey());
    user().accountKeyId = FAKE_ID;
    await expect(login(secretKey)).rejects.toThrow();
    expect(localStorage.getItem(storageKey())).toBe(before);
    user().accountKeyId = real;
    expect(title(await login(secretKey))).toBe("GitHub");
  });

  it("復旧キーで開いただけでは進めない", async () => {
    const { secretKey, session } = await account();
    const signal = new AbortController().signal;
    const { text } = await session.prepareRecoveryKey(null, { password: PASSWORD, secretKey }, signal);
    await session.logout();
    localStorage.removeItem(storageKey());
    const { api, keys, ref, material } = await recoveryMaterial(text, secretKey);
    const opened = await openRecoveryKey(keys, material, signal, EMAIL);
    await VaultSession.recover(api, {
      email: EMAIL, password: "a new test password", secretKey, ref, material, opened, signal,
    });
    expect(stored()).toBeNull();
  });
});

describe("控えを読めない・使えないとき", () => {
  it.each([
    ["無い", null],
    ["JSON ではない", "{"],
    ["null", "null"],
    ["版が違う", JSON.stringify({ v: 2, current: FAKE_ID, retired: [FAKE_ID] })],
    ["形が違う", JSON.stringify({ v: 1, current: 1, pending: {}, retired: "x" })],
  ])("控えが%sブラウザでも、今までどおり使え、控えを作り直す", async (_name, raw) => {
    const { secretKey, session, title } = await account();
    await session.logout();
    if (raw === null) localStorage.removeItem(storageKey());
    else localStorage.setItem(storageKey(), raw);
    expect(title(await login(secretKey))).toBe("GitHub");
    expect(stored()).toEqual({ v: 1, current: user().accountKeyId, pending: null, retired: [] });
  });

  it("控えを保存できなくても作り直せて、そのセッションの中では捨てた ID を断る", async () => {
    const setItem = Storage.prototype.setItem;
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key: string, value: string) {
      if (key.startsWith("serk.accountKeys.")) throw new Error("quota");
      setItem.call(this, key, value);
    });
    const { secretKey, session, title } = await account();
    const old = backup();
    await rotate(session, secretKey);
    expect(title(session)).toBe("GitHub");
    expect(stored()).toBeNull();
    old.replay();
    session.lock();
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });
});

describe("控えの範囲と削除", () => {
  it("ログアウトでは消さず、アカウントの削除と［このデバイスから削除］で、そのアカウントの分だけ消す", async () => {
    const { secretKey, session } = await account();
    const other = webAccountKeysKey("other-account");
    localStorage.setItem(other, "other");
    await session.logout();
    expect(stored()).not.toBeNull();

    const previous = "previous-account";
    recordAccount(localStorage, WEB_MARKERS_KEY, "old@example.com", previous);
    localStorage.setItem(webAccountKeysKey(previous), "x");
    localStorage.setItem(webRevisionsKey(previous), "x");
    await expect(forgetChangedAccount("old@example.com", previous)).resolves.toBe("removed");
    expect(localStorage.getItem(webAccountKeysKey(previous))).toBeNull();
    expect(stored()).not.toBeNull();

    const key = storageKey();
    await (await login(secretKey)).deleteAccount(PASSWORD, secretKey);
    expect(localStorage.getItem(key)).toBeNull();
    expect(localStorage.getItem(other)).toBe("other");
  });
});

describe("KnownAccountKeys", () => {
  const id = (n: number) => n.toString(16).padStart(32, "0");
  const state = (account: number, pending: number | null = null): MasterState => ({
    generation: 1,
    kdf: null,
    account: { id: id(account), wrapped: "w" },
    pending: pending === null ? null : { id: id(pending), wrapped: "w" },
  });
  const both = { account: true, pending: true };
  const tab = (accountId = "a") => new KnownAccountKeys(accountId, localStorage);
  /** サーバに聞いてから確かめるまでを、続けて行う。 */
  const see = (keys: KnownAccountKeys, s: MasterState) => keys.advance({ ...s, seen: keys.snapshot() }, both);

  it("2 つのタブが順に書いても、それぞれが捨てた ID が残る", () => {
    const [one, two] = [tab(), tab()];
    see(one, state(1, 2));
    see(two, state(1, 2));
    see(one, state(1));
    see(two, state(3));
    see(one, state(3, 4));
    for (const keys of [one, two, tab()]) {
      expect([1, 2, 3, 4].map((n) => keys.isRetired(id(n)))).toEqual([true, true, false, false]);
    }
  });

  it("ほかのタブの古い書き込みで消えた ID を、次に書くときに戻す", () => {
    const one = tab();
    see(one, state(1));
    const stale = localStorage.getItem(webAccountKeysKey("a"))!;
    see(one, state(2));
    localStorage.setItem(webAccountKeysKey("a"), stale);
    see(one, state(2));
    expect(tab().isRetired(id(1))).toBe(true);
  });

  it("応答を待つあいだにほかのタブが控えた新しい ID を、古い応答で捨てない", () => {
    const [one, two] = [tab(), tab()];
    see(one, state(1));
    // two が古い状態を受け取るあいだに、one が作り直しを始めた。
    const seen = two.snapshot();
    see(one, state(1, 2));
    two.advance({ ...state(1), seen }, both);
    expect(tab().isRetired(id(2))).toBe(false);
    // そのまま確定まで進んだ。
    see(one, state(2));
    two.advance({ ...state(1), seen }, both);
    expect(tab().rejects(state(2))).toBe(false);
    expect(tab().rejects(state(1))).toBe(true);
  });

  it("応答を待つあいだにほかのタブが捨てた ID なら、読み直してから決める", async () => {
    const one = tab();
    see(one, state(1, 2));
    const answers = [id(1), id(2)];
    const api = {
      masterKdf: vi.fn(async () => {
        const current = answers.shift()!;
        if (current === id(1)) see(one, state(2));
        return {
          master_key_generation: 1, master_kdf: { ...TARGET, salt: "AAAAAAAAAAAAAAAAAAAAAA" }, master_kdf_target: null,
          key_hierarchy: 2, account_key_id: current, wrapped_account_key: "w",
        };
      }),
    } as unknown as ApiClient;
    await expect(readCheckedMasterState(api, tab())).resolves.toMatchObject({ account: { id: id(2) } });
    expect(api.masterKdf).toHaveBeenCalledTimes(2);
  });

  /** 版 1 か、`answers` の順の Account Key の ID を返すサーバ。 */
  const masterKdfApi = (answers: (string | null)[], onAnswer: () => void = () => undefined) => {
    const masterKdf = vi.fn(async () => {
      const current = answers.shift()!;
      onAnswer();
      return {
        master_key_generation: 1, master_kdf: { ...TARGET, salt: "AAAAAAAAAAAAAAAAAAAAAA" }, master_kdf_target: null,
        key_hierarchy: current === null ? 1 : 2, account_key_id: current, wrapped_account_key: current && "w",
      };
    });
    return { masterKdf } as unknown as ApiClient & { masterKdf: typeof masterKdf };
  };

  it("捨てた ID だけの控えでも、版 1 の応答を断る", async () => {
    tab().retire(id(1));
    await expect(readCheckedMasterState(masterKdfApi([null]), tab())).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it("版 1 の応答を待つあいだにほかのタブが版 2 に切り替えたら、読み直す", async () => {
    const one = tab();
    let answered = false;
    const api = masterKdfApi([null, id(1)], () => {
      if (!answered) see(one, state(1));
      answered = true;
    });
    await expect(readCheckedMasterState(api, tab())).resolves.toMatchObject({ account: { id: id(1) } });
    expect(api.masterKdf).toHaveBeenCalledTimes(2);
  });

  it("控えが無ければ、版 1 の応答を受け付ける", async () => {
    await expect(readCheckedMasterState(masterKdfApi([null]), tab())).resolves.toMatchObject({ account: null });
  });

  it("確かめていない保留の ID は控えず、捨てもしない", () => {
    const keys = tab();
    keys.advance({ ...state(1, 2), seen: keys.snapshot() }, { account: true, pending: false });
    see(keys, state(1));
    expect(keys.isRetired(id(2))).toBe(false);
  });

  it("別のアカウントの控えに影響しない", () => {
    see(tab("a"), state(1));
    see(tab("a"), state(2));
    expect(tab("b").isRetired(id(1))).toBe(false);
  });

  describe("確認の番号（#339）", () => {
    const record = (resets: number, current: number, retired: number[]): AccountKeysRecord => ({
      resets, current: id(current), pending: null, retired: retired.map(id), v1Confirmed: false,
      reverted: { account: null, vaults: {} },
    });
    const ids = (keys: KnownAccountKeys) => {
      const { resets, current, retired } = keys.read();
      return { resets, current, retired };
    };

    it("番号の無い、今までの控えは 0 と読み、番号が 0 のあいだは今までの形で書く", () => {
      localStorage.setItem(webAccountKeysKey("a"), JSON.stringify({ v: 1, current: id(1), pending: null, retired: [] }));
      const keys = tab();
      expect(ids(keys)).toEqual({ resets: 0, current: id(1), retired: [] });
      see(keys, state(2));
      expect(JSON.parse(localStorage.getItem(webAccountKeysKey("a"))!)).toEqual({
        v: 1, current: id(2), pending: null, retired: [id(1)],
      });
    });

    it("大きい番号を読んだら、手元の控えと、このセッションだけで断る ID を捨てて、読んだものに替える", () => {
      const [one, two] = [tab(), tab()];
      see(two, state(2));
      two.retireInSession(state(1), state(2));
      expect(two.isRetired(id(1))).toBe(true);
      one.reset(record(1, 1, [2]));
      expect([1, 2].map((n) => two.isRetired(id(n)))).toEqual([false, true]);
      two.retire(id(3));
      expect(ids(tab())).toEqual({ resets: 1, current: id(1), retired: [id(2), id(3)] });
    });

    it("小さい番号は合わせずに捨て、次の保存で手元のものに替える", () => {
      const keys = tab();
      keys.reset(record(2, 1, [2]));
      const mine = localStorage.getItem(webAccountKeysKey("a"));
      localStorage.setItem(webAccountKeysKey("a"), JSON.stringify({ v: 1, current: id(2), pending: null, retired: [id(1)] }));
      expect(ids(keys)).toEqual({ resets: 2, current: id(1), retired: [id(2)] });
      see(keys, state(1));
      expect(localStorage.getItem(webAccountKeysKey("a"))).toBe(mine);
    });

    it("同じ番号は、捨てた ID を合わせる", () => {
      const [one, two] = [tab(), tab()];
      one.reset(record(1, 1, [2]));
      two.reset(record(1, 1, [3]));
      see(one, state(1));
      expect(ids(tab())).toEqual({ resets: 1, current: id(1), retired: [id(3), id(2)] });
    });

    it("サーバに聞いたあとにほかのタブが復元を確認したら、前の応答で控えを進めない", () => {
      const [one, two] = [tab(), tab()];
      see(one, state(2));
      const seen = two.snapshot();
      one.reset(record(1, 2, [1]));
      const before = localStorage.getItem(webAccountKeysKey("a"));
      two.advance({ ...state(3), seen }, both);
      expect(localStorage.getItem(webAccountKeysKey("a"))).toBe(before);
    });

    it("応答を待つあいだにほかのタブが復元を確認したら、読み直す", async () => {
      const one = tab();
      see(one, state(1));
      let answered = false;
      const api = masterKdfApi([id(1), id(1)], () => {
        if (!answered) one.reset(record(1, 1, [2]));
        answered = true;
      });
      const checked = await readCheckedMasterState(api, tab());
      expect(checked.seen.resets).toBe(1);
      expect(api.masterKdf).toHaveBeenCalledTimes(2);
    });

    it("版 1 に戻ったと確認した印は、版 2 の Account Key を確かめたら消え、ほかのタブの印でも戻らない", async () => {
      const [one, two] = [tab(), tab()];
      const confirmed = { ...record(1, 1, [1, 2]), current: null, v1Confirmed: true };
      one.reset(confirmed);
      two.snapshot();
      await expect(readCheckedMasterState(masterKdfApi([null]), two)).resolves.toMatchObject({ account: null });
      see(one, state(3));
      two.retire(id(4));
      await expect(readCheckedMasterState(masterKdfApi([null]), tab())).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    });

    it("控えを保存できなければ、手元の控えも変えない", () => {
      const keys = tab();
      see(keys, state(2));
      vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
        throw new Error("quota");
      });
      expect(() => keys.reset(record(1, 1, [2]))).toThrow("quota");
      expect(ids(keys)).toEqual({ resets: 0, current: id(2), retired: [] });
    });
  });

  it("捨てた ID は上限まで控え、古いものから外す", () => {
    const keys = tab();
    for (let n = 1; n <= MAX_RETIRED_ACCOUNT_KEYS + 2; n++) see(keys, state(n));
    expect([1, 2, MAX_RETIRED_ACCOUNT_KEYS + 1].map((n) => tab().isRetired(id(n)))).toEqual([false, true, true]);
  });
});
