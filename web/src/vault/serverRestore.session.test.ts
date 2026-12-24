/**
 * サーバを古いバックアップから復元したあとの、復元の確認（ADR 0019 の 7-1、#339）。
 *
 * 暗号は本物（serk-wasm）、サーバはモック。画面の開き直しは、新しいセッションでまねる。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type CreatorRegistry } from "../api/client";
import { getDeviceAccount, saveDeviceAccount } from "../lib/deviceAccount";
import { toBase64Url } from "../lib/encoding";
import { FakeServer } from "../test/fakeServer";
import { addPublicVaultWrap, checkpointOf } from "../test/publicVault";
import { backupServer } from "../test/serverBackup";
import {
  LOST_REVOCATIONS, browserCreatorPin, browserCreatorRegistry, creatorRegistryKey, saveBrowserCreatorPin,
} from "../wasm/creatorPin";
import { RemoteKeyring } from "../wasm/remoteKeyring";
import { webAccountKeysKey, webRevisionsKey } from "./accountRecords";
import { KEY_SETTINGS_ROLLED_BACK } from "./kdfState";
import type { AccountKeysRecord } from "./knownAccountKeys";
import { ACCOUNT_KEY_SCOPE, RESTORE_CONFLICT, RESTORE_SCOPE_WIDER, RESTORE_VAULTS_MISSING, RESTORE_WRONG_PASSWORD } from "./serverRestore";
import { RESTORED_IN_OTHER_TAB, RESTORE_NOT_SAVED, VaultSession, newSecretKey, registerAccount } from "./session";
import { emptyPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "another horse battery staple";

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.accountApi = true;
  server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
  server.keyHierarchyV2 = true;
  server.install();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const user = () => server.user(EMAIL);
const login = (secretKey: string, password = PASSWORD) => VaultSession.login(new ApiClient(), EMAIL, password, secretKey);
/** ログインの画面から、復元を確認してログインする。 */
const confirmLogin = (secretKey: string, password = PASSWORD) =>
  VaultSession.login(new ApiClient(), EMAIL, password, secretKey, undefined, undefined, undefined, undefined, ACCOUNT_KEY_SCOPE);
const keysName = () => webAccountKeysKey(user().accountId);
const revisionsName = () => webRevisionsKey(user().accountId);
const keys = () => JSON.parse(localStorage.getItem(keysName()) ?? "null") as Partial<AccountKeysRecord>;
type StoredRevisions = {
  items: Record<string, [number, number]>;
  vaults: Record<string, [number, number]>;
  removed: { items: Record<string, number>; vaults: Record<string, number> };
  resets?: number;
};
const revisions = () => JSON.parse(localStorage.getItem(revisionsName()) ?? "null") as StoredRevisions;
/** このブラウザに置いたものすべて。 */
const stored = () => Object.fromEntries(Object.entries({ ...localStorage }).sort()) as Record<string, string>;
const payload = (title: string) => ({ ...emptyPayload(), title });

/** PRF の値を返す認証器。 */
function stubAuthenticator() {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  const rawId = new Uint8Array(16).fill(7);
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => ({
        id: toBase64Url(rawId), rawId: rawId.slice().buffer, type: "public-key",
        response: {
          clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(2),
          signature: new ArrayBuffer(3), userHandle: new ArrayBuffer(4),
        },
        getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(9).buffer } } }),
      })),
    },
  });
}

/** Vault 1 つとアイテム 1 つのアカウント（版 2）。 */
async function account() {
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await login(secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, payload("古い"));
  const title = (s: VaultSession) => s.item(vaultId, itemId)?.payload?.title;
  return { secretKey, session, vaultId, itemId, title, itemKey: `${vaultId}/${itemId}` };
}

async function rotateAccountKey(session: VaultSession, secretKey: string) {
  await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
  await session.continueAccountKeyRotation();
}

/** バックアップのあとに、アカウントの鍵を作り直してアイテムを直し、バックアップに戻す。 */
async function restoredAfterRotation() {
  const a = await account();
  const oldId = user().accountKeyId!;
  const restoreOld = backupServer(server);
  await rotateAccountKey(a.session, a.secretKey);
  await a.session.updateItem(a.vaultId, a.itemId, payload("新しい"));
  const newId = user().accountKeyId!;
  const restoreNew = backupServer(server);
  await a.session.logout();
  restoreOld();
  return { ...a, oldId, newId, restoreOld, restoreNew };
}

describe("ログインで止まったとき", () => {
  it("復元を確認すると使い始められ、別の状態に戻されたらまた止まる", async () => {
    const { secretKey, title, oldId, newId, restoreOld, restoreNew, vaultId, itemKey } = await restoredAfterRotation();
    await expect(login(secretKey)).rejects.toMatchObject({ name: "KeySettingsRolledBackError" });
    expect(keys()).toMatchObject({ current: newId, retired: [oldId] });

    const session = await confirmLogin(secretKey);
    expect(title(session)).toBe("古い");
    expect(session.getSnapshot().rolledBack).toBeNull();
    expect(keys()).toMatchObject({ current: oldId, retired: [newId], resets: 1 });
    expect(revisions()).toMatchObject({ resets: 1 });
    expect(revisions().vaults[vaultId]![0]).toBe(1);
    expect(revisions().items[itemKey]![0]).toBe(1);
    // 普通のログインも通る。
    expect(title(await login(secretKey))).toBe("古い");

    // 前の新しい状態に戻し直しても止まり、同じ確認で使える（続けて 2 回、違うバックアップに戻る）。
    restoreNew();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(title(await confirmLogin(secretKey))).toBe("新しい");
    expect(keys()).toMatchObject({ current: newId, retired: [oldId], resets: 2 });
    restoreOld();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it("作り直しの途中のバックアップに戻ったら、保留の鍵も確かめて、続きから作り直せる", async () => {
    const { secretKey, session, title } = await account();
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const { accountKeyId, pendingAccountKeyId } = user();
    const restore = backupServer(server);
    await session.continueAccountKeyRotation();
    await rotateAccountKey(session, secretKey);
    const newId = user().accountKeyId!;
    await session.logout();
    restore();

    const again = await confirmLogin(secretKey);
    expect(keys()).toMatchObject({ current: accountKeyId, pending: pendingAccountKeyId, retired: [newId] });
    await again.continueAccountKeyRotation();
    expect(user().accountKeyId).toBe(pendingAccountKeyId);
    expect(title(again)).toBe("古い");
  });

  describe("作り直しの途中のバックアップに戻り、前の確定のあとに署名鍵を失効させていたとき（#401）", () => {
    const pin = (id: string) => browserCreatorPin(user().accountId, id);
    const copy = (id: string) => browserCreatorRegistry(user().accountId, id);
    /** 確定した Account Key で署名鍵の失効まで確かめたブラウザの、サーバを作り直しの途中に戻す。 */
    async function restoredToPending() {
      const a = await account();
      await a.session.logout();
      await addPublicVaultWrap(server, "", EMAIL, PASSWORD, a.secretKey, a.vaultId);
      const session = await login(a.secretKey);
      await session.beginAccountKeyRotation(PASSWORD, a.secretKey, []);
      const id = user().pendingAccountKeyId!;
      const restore = backupServer(server);
      await session.continueAccountKeyRotation();
      await session.logout();
      const next: CreatorRegistry[] = [];
      await addPublicVaultWrap(server, "", EMAIL, PASSWORD, a.secretKey, a.vaultId, next, 2);
      server.creatorRegistries.set(EMAIL, next[0]!);
      await login(a.secretKey);
      expect(copy(id)).toEqual(next[0]);
      restore();
      return { ...a, id };
    }

    it("復元を確認すると、保留の鍵の確認値も写しも残さず、続きから確定して新しい署名鍵の Vault を開ける", async () => {
      const { secretKey, vaultId, title, id } = await restoredToPending();
      const again = await confirmLogin(secretKey);
      expect([pin(id), copy(id)]).toEqual([null, null]);
      await again.continueAccountKeyRotation();
      expect(user().accountKeyId).toBe(id);
      expect(await again.verifiedCreatorCheckpoint()).toMatchObject({ account_key_id: id, version: 1 });
      await again.logout();
      await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, undefined, 2);
      const opened = await login(secretKey);
      expect(title(opened)).toBe("古い");
      expect(opened.getSnapshot().rolledBack).toBeNull();
    });

    it("ほかのデバイスが続きから確定しても、その確認値を取り込める", async () => {
      const { secretKey, vaultId, title, id } = await restoredToPending();
      await (await confirmLogin(secretKey)).logout();
      const mine = stored();
      const elsewhere = await login(secretKey);
      await elsewhere.continueAccountKeyRotation();
      await elsewhere.logout();
      await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, undefined, 2);
      localStorage.clear();
      for (const [key, value] of Object.entries(mine)) localStorage.setItem(key, value as string);

      const again = await login(secretKey);
      await again.importCreatorCheckpoint(JSON.stringify(server.creatorCheckpoints.get(EMAIL)));
      expect(title(again)).toBe("古い");
      expect(pin(id)?.version).toBe(2);
      expect(copy(id)).toEqual(server.creatorRegistries.get(EMAIL));
    });

    it("控えを書く途中で失敗したら、保留の鍵の確認値と写しも前に戻す", async () => {
      const { secretKey, id } = await restoredToPending();
      const before = stored();
      const setItem = Storage.prototype.setItem;
      const name = keysName();
      const broken = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
        if (key === name) throw new Error("quota");
        setItem.call(this, key, value);
      });
      await expect(confirmLogin(secretKey)).rejects.toThrow(RESTORE_NOT_SAVED);
      broken.mockRestore();
      expect(copy(id)).not.toBeNull();
      expect(stored()).toEqual(before);
    });
  });

  it.each([
    ["パスワードが違う", RESTORE_WRONG_PASSWORD, (key: string) => confirmLogin(key, "wrong password")],
    ["Secret Key が違う", RESTORE_WRONG_PASSWORD, () => confirmLogin(newSecretKey())],
    ["ラップを開けない", RESTORE_WRONG_PASSWORD, (key: string) => {
      user().accountKeyId = "0".repeat(32);
      return confirmLogin(key);
    }],
    ["鍵の設定を取れない", "", (key: string) => {
      server.failNext((_m, path) => path.endsWith("/account/master-kdf"), "network");
      return confirmLogin(key);
    }],
    ["Vault とアイテムを取れない", "", (key: string) => {
      server.failNext((_m, path) => path.endsWith("/sync"), "network");
      return confirmLogin(key);
    }],
  ])("%s なら、控えを 1 つも変えない", async (_name, message, attempt) => {
    const { secretKey } = await restoredAfterRotation();
    const before = stored();
    await expect(attempt(secretKey)).rejects.toThrow(message);
    expect(stored()).toEqual(before);
  });

  it("確かめているあいだにサーバの状態が変わったら、控えを変えない", async () => {
    const { secretKey, restoreNew } = await restoredAfterRotation();
    const before = stored();
    const release = server.hold((_m, path) => path.endsWith("/account/master-kdf"), true);
    const confirming = confirmLogin(secretKey);
    const failed = expect(confirming).rejects.toThrow(RESTORE_CONFLICT);
    await vi.waitFor(() => expect(server.requests.at(-1)!.path).toContain("/account/master-kdf"));
    restoreNew();
    release();
    await failed;
    expect(stored()).toEqual(before);
  });

  it("確かめたあとに別の状態に変わったら、確かめた状態を控え、変わった状態では止まる", async () => {
    const { secretKey, oldId, newId, restoreNew } = await restoredAfterRotation();
    // 確認の全件の取得のあと、ログインの続きが鍵の設定を聞く前に変わる。
    let answered = 0;
    const release = server.hold((_m, path) => path.endsWith("/sync") && ++answered > 0, true);
    const confirming = expect(confirmLogin(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    await vi.waitFor(() => expect(answered).toBe(1));
    restoreNew();
    release();
    await confirming;
    expect(keys()).toMatchObject({ current: oldId, retired: [newId] });
  });

  it("ほかのアカウントの控えと、保存した Secret Key を変えず、秘密の値を控えに書かない", async () => {
    const { secretKey } = await restoredAfterRotation();
    await saveDeviceAccount(EMAIL, secretKey, null);
    localStorage.setItem(webAccountKeysKey("other"), "x");
    localStorage.setItem(webRevisionsKey("other"), "y");
    const before = stored();
    await confirmLogin(secretKey);
    const after = stored();
    const changed = Object.keys({ ...before, ...after }).filter((k) => before[k] !== after[k]);
    expect(changed.sort()).toEqual([keysName(), revisionsName()].sort());
    expect(getDeviceAccount()?.email).toBe(EMAIL);
    const written = after[keysName()]! + after[revisionsName()]!;
    for (const secret of [PASSWORD, secretKey, user().wrappedAccountKey!, user().authKey]) {
      expect(written).not.toContain(secret);
    }
    expect(written).not.toMatch(/access-|refresh-/);
  });

  it("控えを書く途中で失敗したら、書いたものを前の値に戻し、また止まって、同じ操作をやり直せる", async () => {
    const { secretKey, title, oldId } = await restoredAfterRotation();
    const before = stored();
    const setItem = Storage.prototype.setItem;
    const [keysKey, revisionsKey] = [keysName(), revisionsName()];
    const written: string[] = [];
    const broken = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
      if (key === keysKey) throw new Error("quota");
      written.push(key);
      setItem.call(this, key, value);
    });
    await expect(confirmLogin(secretKey)).rejects.toThrow(RESTORE_NOT_SAVED);
    // 版の控えを書いたあとで失敗し、書き戻した。
    expect(written).toEqual([revisionsKey, revisionsKey]);
    expect(stored()).toEqual(before);
    broken.mockRestore();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(title(await confirmLogin(secretKey))).toBe("古い");
    expect(keys()).toMatchObject({ current: oldId, resets: 1 });
  });

  it("開いたままのセッションでも、書く途中で失敗したら、署名鍵の一覧を含めて前に戻り、ロックしない", async () => {
    const { secretKey, session, vaultId, title } = await account();
    await session.logout();
    const newer: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, newer);
    const restore = backupServer(server);
    server.creatorRegistries.set(EMAIL, newer[0]!);
    await login(secretKey);
    restore();
    const again = await login(secretKey);
    const before = stored();
    const setItem = Storage.prototype.setItem;
    const name = keysName();
    const broken = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
      if (key === name) throw new Error("quota");
      setItem.call(this, key, value);
    });
    await expect(again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow(RESTORE_NOT_SAVED);
    broken.mockRestore();
    expect(stored()).toEqual(before);
    await again.sync();
    expect(again.locked).toBe(false);
    expect(again.getSnapshot().rolledBack).toEqual({ vaults: 1, items: 0 });
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(again)).toBe("古い");
  });

  it("パスキーだけのログインでは確認できず、止まったアカウントのメールアドレスを添える", async () => {
    stubAuthenticator();
    const { secretKey, session } = await account();
    await session.enablePasskeyUnlock(1, secretKey, null);
    const restore = backupServer(server);
    await rotateAccountKey(session, secretKey);
    await session.logout();
    restore();
    const before = stored();
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey)).rejects.toMatchObject({
      name: "KeySettingsRolledBackError", email: EMAIL,
    });
    expect(stored()).toEqual(before);
  });
});

describe("Vault とアイテムだけが止まったとき", () => {
  it("開いたまま確認すると、アイテムを開ける。そのあと古い版に戻されたら、また止まる", async () => {
    const { secretKey, session, vaultId, itemId, title, itemKey } = await account();
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    await session.sync();
    expect(title(session)).toBeUndefined();
    expect(session.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });

    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(session.locked).toBe(false);
    expect(title(session)).toBe("古い");
    expect(session.getSnapshot()).toMatchObject({
      rolledBack: null, restored: { confirmed: true, accountKey: false, vaults: [] },
    });
    session.dismissRestoreNotice();
    expect(session.getSnapshot().restored).toBeNull();

    await session.updateItem(vaultId, itemId, payload("もう一度"));
    expect(revisions().items[itemKey]![0]).toBe(2);
    restore();
    await session.sync();
    expect(session.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
  });

  it("Vault の鍵の世代が戻ったとき", async () => {
    const { secretKey, session, vaultId, title } = await account();
    const restore = backupServer(server);
    await session.rotateVaultKey(vaultId);
    restore();
    await session.logout();
    const again = await login(secretKey);
    expect(title(again)).toBeUndefined();
    expect(again.getSnapshot().rolledBack).toEqual({ vaults: 1, items: 0 });
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(again)).toBe("古い");
    // 鍵の作り直しの案内は、開き直しても、その Vault をローテーションするまで残る。
    const reopened = await login(secretKey);
    expect(reopened.getSnapshot().restored).toEqual({ confirmed: false, accountKey: false, vaults: [vaultId] });
    await reopened.rotateVaultKey(vaultId);
    expect(reopened.getSnapshot().restored).toBeNull();
  });

  it("署名鍵の一覧が戻ったとき", async () => {
    const { secretKey, session, vaultId, title } = await account();
    await session.logout();
    const newer: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, newer);
    const pin = () => browserCreatorPin(user().accountId, user().accountKeyId!);
    const restore = backupServer(server);
    server.creatorRegistries.set(EMAIL, newer[0]!);
    await login(secretKey);
    expect(pin()?.version).toBe(2);
    restore();

    const again = await login(secretKey);
    expect(title(again)).toBeUndefined();
    expect(again.getSnapshot().rolledBack).toEqual({ vaults: 1, items: 0 });
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(again)).toBe("古い");
    expect(pin()?.version).toBe(1);
  });

  describe("版は新しいのに、前に確かめた失効が消えているとき（#401）", () => {
    const pin = () => browserCreatorPin(user().accountId, user().accountKeyId!);
    const copy = () => browserCreatorRegistry(user().accountId, user().accountKeyId!);
    /** 署名鍵の失効（版 2）まで確かめたブラウザ。 */
    async function revokedOnce() {
      const a = await account();
      await a.session.logout();
      const next: CreatorRegistry[] = [];
      await addPublicVaultWrap(server, "", EMAIL, PASSWORD, a.secretKey, a.vaultId, next);
      const [revoked, lost, progressed, restored, missing] = next as [CreatorRegistry, CreatorRegistry, CreatorRegistry, CreatorRegistry, CreatorRegistry];
      server.creatorRegistries.set(EMAIL, revoked);
      const session = await login(a.secretKey);
      expect(copy()).toEqual(revoked);
      return { ...a, session, revoked, lost, progressed, restored, missing };
    }
    const ROLLED_BACK = { vaults: 1, items: 0, lostRevocations: true };

    it("有効に戻っていても、一覧から消えていても、受け入れずに止まり、確認値も写しも進めない", async () => {
      const { secretKey, session, title, revoked, lost, missing } = await revokedOnce();
      for (const registry of [lost, missing]) {
        server.creatorRegistries.set(EMAIL, registry);
        await session.sync();
        expect(session.getSnapshot().rolledBack).toEqual(ROLLED_BACK);
        const again = await login(secretKey);
        expect(again.getSnapshot().rolledBack).toEqual(ROLLED_BACK);
        expect(title(again)).toBeUndefined();
        // CLI や常駐サービスに渡す確認値も出さず、取り込みもしない。
        await expect(again.verifiedCreatorCheckpoint()).rejects.toThrow(LOST_REVOCATIONS);
        await expect(again.importCreatorCheckpoint(JSON.stringify(checkpointOf(registry)))).rejects.toThrow(LOST_REVOCATIONS);
        expect(pin()?.version).toBe(2);
        expect(copy()).toEqual(revoked);
      }
    });

    it("CLI で一覧を戻せば、確認しなくても通る", async () => {
      const { secretKey, session, lost, restored } = await revokedOnce();
      server.creatorRegistries.set(EMAIL, lost);
      await session.sync();
      server.creatorRegistries.set(EMAIL, restored);
      await session.sync();
      expect(session.getSnapshot().rolledBack).toBeNull();
      expect(pin()?.version).toBe(4);
      expect(copy()).toEqual(restored);
      expect((await login(secretKey)).getSnapshot().rolledBack).toBeNull();
    });

    it("復元を確認すると使える状態に戻り、有効に戻った署名鍵の数を知らせる。失効し直すと消える", async () => {
      const { secretKey, session, title, lost, restored } = await revokedOnce();
      server.creatorRegistries.set(EMAIL, lost);
      await session.sync();
      // アイテムだけを見せて聞いたのなら、受け入れない。
      await expect(session.confirmServerRestore(PASSWORD, secretKey, { accountKey: false, vaults: 0, creators: false, items: 1 }))
        .rejects.toThrow(RESTORE_SCOPE_WIDER);
      expect(pin()?.version).toBe(2);
      await session.confirmServerRestore(PASSWORD, secretKey, { accountKey: false, vaults: 1, creators: true, items: 0 });
      expect(title(session)).toBe("古い");
      expect(session.getSnapshot()).toMatchObject({ rolledBack: null, restored: { confirmed: true, signers: 1 } });
      expect(copy()).toEqual(lost);
      expect((await login(secretKey)).getSnapshot().rolledBack).toBeNull();

      server.creatorRegistries.set(EMAIL, restored);
      await session.sync();
      expect(session.getSnapshot().restored).toEqual({ confirmed: true, accountKey: false, vaults: [] });
    });

    it("同じセッションでもう一度確認しても、まだ有効な署名鍵の知らせは残る", async () => {
      const { secretKey, session, lost, restored } = await revokedOnce();
      server.creatorRegistries.set(EMAIL, lost);
      await session.sync();
      const shown = { accountKey: false, vaults: 1, creators: true, items: 0 };
      await session.confirmServerRestore(PASSWORD, secretKey, shown);
      await session.confirmServerRestore(PASSWORD, secretKey, shown);
      expect(session.getSnapshot().restored).toMatchObject({ confirmed: true, signers: 1 });
      server.creatorRegistries.set(EMAIL, restored);
      await session.sync();
      expect(session.getSnapshot().restored).toEqual({ confirmed: true, accountKey: false, vaults: [] });
    });

    it("アカウントの鍵を作り直したら、署名鍵の知らせを出さない", async () => {
      const { secretKey, session, lost } = await revokedOnce();
      server.creatorRegistries.set(EMAIL, lost);
      await session.sync();
      await session.confirmServerRestore(PASSWORD, secretKey, { accountKey: false, vaults: 1, creators: true, items: 0 });
      expect(session.getSnapshot().restored).toMatchObject({ signers: 1 });
      await rotateAccountKey(session, secretKey);
      expect(session.getSnapshot().restored).toEqual({ confirmed: true, accountKey: false, vaults: [] });
    });

    it("比べているあいだにほかのタブが失効を写しに残したら、その写しと比べ直す", async () => {
      const { secretKey, revoked, lost } = await revokedOnce();
      const key = creatorRegistryKey(user().accountId, user().accountKeyId!);
      localStorage.setItem(key, JSON.stringify({ ...revoked, signers: revoked.signers.map((s) => ({ ...s, revoked: false })) }));
      const compare = RemoteKeyring.prototype.lostCreatorRevocations;
      vi.spyOn(RemoteKeyring.prototype, "lostCreatorRevocations").mockImplementationOnce(async function (this: RemoteKeyring, ...args) {
        const found = await compare.apply(this, args);
        localStorage.setItem(key, JSON.stringify(revoked));
        return found;
      });
      server.creatorRegistries.set(EMAIL, lost);
      expect((await login(secretKey)).getSnapshot().rolledBack).toEqual(ROLLED_BACK);
      expect(pin()?.version).toBe(2);
      expect(copy()).toEqual(revoked);
    });

    it("ふつうの登録と失効では止まらない", async () => {
      const { secretKey, session, progressed } = await revokedOnce();
      server.creatorRegistries.set(EMAIL, progressed);
      await session.sync();
      expect(session.getSnapshot().rolledBack).toBeNull();
      expect(copy()).toEqual(progressed);
      const again = await login(secretKey);
      expect(again.getSnapshot().rolledBack).toBeNull();
      expect((await again.verifiedCreatorCheckpoint()).version).toBe(3);
    });

    it("写しの MAC が合わなくても、検査から外さない", async () => {
      const { secretKey, revoked, lost } = await revokedOnce();
      localStorage.setItem(creatorRegistryKey(user().accountId, user().accountKeyId!), JSON.stringify({ ...revoked, mac: lost.mac }));
      server.creatorRegistries.set(EMAIL, lost);
      expect((await login(secretKey)).getSnapshot().rolledBack).toEqual(ROLLED_BACK);
      expect(pin()?.version).toBe(2);
    });

    it("写しの版が大きく書き換えられていても、検査から外さず、確かめた一覧で書き直す", async () => {
      const { secretKey, revoked, lost, progressed } = await revokedOnce();
      const key = creatorRegistryKey(user().accountId, user().accountKeyId!);
      localStorage.setItem(key, JSON.stringify({ ...revoked, version: 99 }));
      server.creatorRegistries.set(EMAIL, lost);
      expect((await login(secretKey)).getSnapshot().rolledBack).toEqual(ROLLED_BACK);
      server.creatorRegistries.set(EMAIL, progressed);
      expect((await login(secretKey)).getSnapshot().rolledBack).toBeNull();
      expect(copy()).toEqual(progressed);
    });

    it("写しの無いブラウザと、写しを読めないブラウザは、版とダイジェストだけで比べる", async () => {
      const { secretKey, title, lost } = await revokedOnce();
      const key = creatorRegistryKey(user().accountId, user().accountKeyId!);
      for (const broken of [null, "{"]) {
        localStorage.clear();
        saveBrowserCreatorPin(server.creatorCheckpoints.get(EMAIL)!);
        if (broken !== null) localStorage.setItem(key, broken);
        server.creatorRegistries.set(EMAIL, lost);
        const again = await login(secretKey);
        expect(again.getSnapshot().rolledBack).toBeNull();
        expect(title(again)).toBe("古い");
        expect(copy()).toEqual(lost);
      }
    });

    it("写しを保存できなくても、同期は止まらない", async () => {
      const { secretKey, progressed } = await revokedOnce();
      const set = Storage.prototype.setItem;
      const broken = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
        if (key.startsWith("serk/creator-registry/")) throw new Error("full");
        set.call(this, key, value);
      });
      server.creatorRegistries.set(EMAIL, progressed);
      const again = await login(secretKey);
      expect(again.getSnapshot()).toMatchObject({ rolledBack: null, syncFailed: false });
      expect(pin()?.version).toBe(3);
      broken.mockRestore();
    });
  });

  it("MAC の合わない一覧には、確認値を合わせない", async () => {
    const { secretKey, session, vaultId, title } = await account();
    await session.logout();
    const newer: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, newer);
    const old = server.creatorRegistries.get(EMAIL)!;
    server.creatorRegistries.set(EMAIL, newer[0]!);
    await login(secretKey);
    server.creatorRegistries.set(EMAIL, { ...old, mac: newer[0]!.mac });
    const again = await login(secretKey);
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(browserCreatorPin(user().accountId, user().accountKeyId!)?.version).toBe(2);
    expect(title(again)).toBeUndefined();
  });

  it("このブラウザで署名鍵の一覧を確かめたことが無ければ、確認しても信頼しない", async () => {
    const { secretKey, session, vaultId, itemId, title } = await account();
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    for (const key of Object.keys(stored())) if (key.startsWith("serk/creator-pin/")) localStorage.removeItem(key);
    const again = await login(secretKey);
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(browserCreatorPin(user().accountId, user().accountKeyId!)).toBeNull();
    expect(title(again)).toBeUndefined();
    expect(session.item(vaultId, itemId)).toBeDefined();
  });

  it("開けなかった Vault とアイテムの控えは残り、古い版のまま届いたら断る", async () => {
    const { secretKey, session, vaultId, itemId, itemKey } = await account();
    const otherVault = await session.createVault("個人");
    const otherItem = await session.createItem(otherVault, payload("個人の古い"));
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    await session.updateItem(otherVault, otherItem, payload("個人の新しい"));
    await session.rotateVaultKey(otherVault);
    restore();
    // 1 つの Vault のラップが壊れて届く。
    const good = server.vaults.get(otherVault)!.wrapped_key;
    server.vaults.get(otherVault)!.wrapped_key = server.vaults.get(vaultId)!.wrapped_key;
    await session.logout();
    const again = await login(secretKey);
    await again.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(revisions().items[itemKey]![0]).toBe(1);
    expect(revisions().items[`${otherVault}/${otherItem}`]![0]).toBe(2);
    expect(revisions().vaults[otherVault]![0]).toBe(2);
    server.vaults.get(otherVault)!.wrapped_key = good;
    const later = await login(secretKey);
    expect(later.item(otherVault, otherItem)?.payload).toBeNull();
    expect(later.getSnapshot().rolledBack).toEqual({ vaults: 1, items: 1 });
  });

  it("バックアップのあとに消した Vault も、確認のあとに控えた版が前の削除の記録で消えず、巻き戻しに気づける", async () => {
    const { secretKey, session, vaultId, itemId, itemKey } = await account();
    const older = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("2 つ目"));
    const restore = backupServer(server);
    await session.deleteVault(await session.vaultDeletionTarget(vaultId));
    await session.sync();
    expect(revisions().removed.vaults[vaultId]).toBeGreaterThan(0);
    restore();
    // 復元のあとの別の変更で、サーバの変更番号が前の削除の番号を追い越す（アイテムの変更番号は古いまま）。
    server.seq += 100;
    server.vaults.get(vaultId)!.sync_cursor = ++server.seq;
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("2 つ目");
    await session.logout();
    older();
    const again = await login(secretKey);
    expect(revisions().items[itemKey]![0]).toBe(2);
    expect(again.item(vaultId, itemId)?.payload).toBeNull();
    expect(again.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
  });

  it("違うパスワード・通信の失敗では、開いているセッションも控えも変わらない", async () => {
    const { secretKey, session, vaultId, itemId } = await account();
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    await session.sync();
    const before = stored();
    await expect(session.confirmServerRestore("wrong password", secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow(RESTORE_WRONG_PASSWORD);
    server.failNext((_m, path) => path.endsWith("/sync"), "network");
    await expect(session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow();
    expect(stored()).toEqual(before);
    expect(session.locked).toBe(false);
    expect(session.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
  });

  it("ほかのタブが新しい版を確かめただけなら、止まったことにしない", async () => {
    const { secretKey, session, vaultId, itemId, title } = await account();
    const other = await login(secretKey);
    const release = server.hold((_m, path) => path.endsWith("/sync"), true);
    // other の応答は、直す前の内容のまま遅れて届く。
    server.items.get(`${vaultId}/${itemId}`)!.version = ++server.seq;
    const seen: unknown[] = [];
    other.subscribe(() => seen.push(other.getSnapshot().rolledBack));
    const syncing = other.sync();
    await vi.waitFor(() => expect(server.requests.at(-1)!.path).toContain("/sync"));
    await session.sync();
    await session.updateItem(vaultId, itemId, payload("新しい"));
    release();
    await syncing;
    expect(title(other)).toBe("新しい");
    expect(seen.every((r) => r === null)).toBe(true);
  });
});

describe("画面に出した範囲より重い巻き戻し", () => {
  const items = { accountKey: false, vaults: 0, creators: false, items: 1 };

  it.each([
    ["前の Account Key", (s: VaultSession, key: string) => rotateAccountKey(s, key), { accountKey: true }],
    ["前の世代の Vault の鍵", (s: VaultSession, _key: string, v: string) => s.rotateVaultKey(v), { accountKey: false, vaults: 1 }],
  ])("確認の途中で%sに戻されたら、控えを書かずに止め、広い範囲を返す", async (_name, rekey, found) => {
    const { secretKey, session, vaultId, itemId, title } = await account();
    const older = backupServer(server);
    await rekey(session, secretKey, vaultId);
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    await session.sync();
    expect(session.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
    const before = stored();
    // 確認の画面を開いたあと、鍵の設定を聞かれてから、答えるまでに戻す。
    const release = server.hold((_m, path) => path.endsWith("/account/master-kdf"));
    const stopped = expect(session.confirmServerRestore(PASSWORD, secretKey, items)).rejects.toMatchObject({
      name: "RestoreScopeError", scope: { items: 1, ...found },
    });
    await vi.waitFor(() => expect(server.requests.at(-1)!.path).toContain("/account/master-kdf"));
    older();
    release();
    await stopped;
    expect(stored()).toEqual(before);
    await session.confirmServerRestore(PASSWORD, secretKey, { ...items, ...found });
    expect(title(session)).toBe("古い");
  });

  it.each([
    ["世代も下がる", false],
    ["サーバが世代の番号を偽る", true],
  ])("変える前のマスターパスワードに戻されたときも、アカウントの鍵の巻き戻しとして止める（%s）", async (_name, lie) => {
    const { secretKey, session, vaultId, itemId, title } = await account();
    const older = backupServer(server);
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    await session.sync();
    expect(session.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
    const before = stored();
    const { masterGeneration } = user();
    older();
    if (lie) user().masterGeneration = masterGeneration;
    await expect(session.confirmServerRestore(PASSWORD, secretKey, items)).rejects.toMatchObject({
      name: "RestoreScopeError", scope: { accountKey: true, vaults: 0, items: 1 },
    });
    expect(stored()).toEqual(before);
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(session)).toBe("古い");
  });

  it("控えに今の ID が無いブラウザ（パスキーだけのログイン）でも、作り直す前の Account Key に戻されたら止める", async () => {
    stubAuthenticator();
    const { secretKey, session, vaultId, itemId, title } = await account();
    const older = backupServer(server);
    const oldId = user().accountKeyId!;
    await rotateAccountKey(session, secretKey);
    await session.enablePasskeyUnlock(1, secretKey, null);
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    localStorage.clear();
    const byPasskey = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    expect(keys()?.current ?? null).toBeNull();
    restore();
    await byPasskey.sync();
    expect(byPasskey.getSnapshot().rolledBack).toEqual({ vaults: 0, items: 1 });
    const before = stored();
    const { masterGeneration } = user();
    older();
    user().masterGeneration = masterGeneration;
    await expect(byPasskey.confirmServerRestore(PASSWORD, secretKey, items)).rejects.toMatchObject({
      name: "RestoreScopeError", scope: { accountKey: true },
    });
    expect(stored()).toEqual(before);
    await byPasskey.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(byPasskey)).toBe("古い");
    expect(keys()).toMatchObject({ current: oldId });
    expect(byPasskey.getSnapshot().restored).toMatchObject({ accountKey: true });
  });

  it("署名鍵の一覧も同じ", async () => {
    const { secretKey, session, vaultId, title } = await account();
    await session.logout();
    const newer: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, newer);
    const restore = backupServer(server);
    server.creatorRegistries.set(EMAIL, newer[0]!);
    const again = await login(secretKey);
    restore();
    const before = stored();
    await expect(again.confirmServerRestore(PASSWORD, secretKey, items)).rejects.toMatchObject({
      scope: { accountKey: false, creators: true },
    });
    expect(stored()).toEqual(before);
    await again.confirmServerRestore(PASSWORD, secretKey, { ...items, vaults: 1 });
    expect(title(again)).toBe("古い");
  });
});

describe("ロック中", () => {
  it("復元した時点のマスターパスワードで確認でき、そのあとの本人の確かめもそのパスワードになる", async () => {
    const { secretKey, session, title } = await account();
    const restore = backupServer(server);
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    session.lock();
    restore();
    await expect(session.unlock(NEW_PASSWORD, secretKey)).rejects.toMatchObject({ name: "KeySettingsRolledBackError" });
    const before = stored();
    await expect(session.confirmServerRestore(NEW_PASSWORD, secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow(RESTORE_WRONG_PASSWORD);
    expect(stored()).toEqual(before);
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(session)).toBe("古い");
    await expect(session.verifyCredentials(NEW_PASSWORD, secretKey)).resolves.toBe(false);
    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(session.locked).toBe(false);
  });

  it("開いているセッションに前の世代が届いたら、ロックし、ロック解除で止まって、確認すると使える", async () => {
    const { secretKey, session, title } = await account();
    const restore = backupServer(server);
    await rotateAccountKey(session, secretKey);
    restore();
    await session.sync();
    expect(session.locked).toBe(true);
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toMatchObject({ name: "KeySettingsRolledBackError" });
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(session)).toBe("古い");
  });

  it("パスキーで開いたセッションに前の世代が届き続けたら、ロックして理由を出す", async () => {
    stubAuthenticator();
    const { secretKey, session, title } = await account();
    await session.enablePasskeyUnlock(1, secretKey, null);
    const restore = backupServer(server);
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    const byPasskey = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    restore();
    await byPasskey.sync();
    expect(byPasskey.getSnapshot()).toMatchObject({ locked: true, lockReason: KEY_SETTINGS_ROLLED_BACK });
    await expect(byPasskey.unlockWithPasskey(secretKey)).rejects.toMatchObject({ name: "KeySettingsRolledBackError" });
    await byPasskey.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(title(byPasskey)).toBe("古い");
    byPasskey.lock();
    await byPasskey.unlockWithPasskey(secretKey);
    expect(title(byPasskey)).toBe("古い");
  });

  it("確かめているあいだにロックされたら、控えを変えない", async () => {
    const { secretKey, session, vaultId, itemId } = await account();
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    const before = stored();
    const release = server.hold((_m, path) => path.endsWith("/sync"));
    const confirming = expect(session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow("キャンセル");
    await vi.waitFor(() => expect(server.requests.at(-1)!.path).toContain("/sync"));
    session.lock();
    release();
    await confirming;
    expect(stored()).toEqual(before);
  });
});

describe("ほかのタブ", () => {
  it("開いたままのタブは、大きい番号を読んだらロックし、保存しても確認の結果が残る", async () => {
    const { secretKey, session, vaultId, itemId, title } = await account();
    const restore = backupServer(server);
    const other = await login(secretKey);
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    for (const s of server.sessions.values()) s.revoked = false;
    other.lock();
    await expect(other.unlock(PASSWORD, secretKey)).rejects.toThrow();
    restore();
    const tab = await confirmLogin(secretKey);
    const confirmed = stored();
    session.lockIfRestoredElsewhere();
    expect(session.getSnapshot()).toMatchObject({ locked: true, lockReason: RESTORED_IN_OTHER_TAB });
    expect(stored()).toEqual(confirmed);
    // 前のパスワードの照合を持ったままのタブも、復元した時点のパスワードで開ける。
    await expect(session.unlock(NEW_PASSWORD, secretKey)).rejects.toThrow(RESTORE_WRONG_PASSWORD);
    await session.unlock(PASSWORD, secretKey);
    expect(title(session)).toBe("古い");
    await session.updateItem(vaultId, itemId, payload("続き"));
    await tab.sync();
    expect(title(tab)).toBe("続き");
    expect([keys().resets, revisions().resets]).toEqual([1, 1]);
  });

  it.each([
    ["同期", (s: VaultSession) => s.sync()],
    ["アイテムの保存", (s: VaultSession, v: string, i: string) => s.updateItem(v, i, payload("上書き"))],
    ["鍵の設定の読み直し", (s: VaultSession) => s.accountKeyRotationState()],
  ])("%s でも、控えを書き戻さずにロックする", async (_name, act) => {
    const { secretKey, session, vaultId, itemId } = await account();
    const restore = backupServer(server);
    await rotateAccountKey(session, secretKey);
    await session.updateItem(vaultId, itemId, payload("新しい"));
    restore();
    await confirmLogin(secretKey);
    const confirmed = stored();
    await act(session, vaultId, itemId).catch(() => undefined);
    expect(session.getSnapshot()).toMatchObject({ locked: true, lockReason: RESTORED_IN_OTHER_TAB });
    expect(stored()).toEqual(confirmed);
  });
});

describe("版 1 のころのバックアップに戻ったとき", () => {
  /** 版 1 で作ったアカウントを版 2 に切り替え、版 1 のころに戻す。 */
  async function backToV1() {
    server.keyHierarchyV2 = false;
    const a = await account();
    const restore = backupServer(server);
    server.keyHierarchyV2 = true;
    await a.session.logout();
    const session = await login(a.secretKey);
    const v2Id = user().accountKeyId!;
    server.keyHierarchyV2 = false;
    restore();
    return { ...a, session, restore, v2Id };
  }

  it("Vault を開けたら通し、印があるあいだ版 1 で使える。版 2 に切り替えたあとは、また止まる", async () => {
    const { secretKey, title, restore, v2Id } = await backToV1();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    expect(title(await confirmLogin(secretKey))).toBe("古い");
    expect(keys()).toMatchObject({ current: null, retired: [v2Id], v1Confirmed: true });
    expect(title(await login(secretKey))).toBe("古い");

    server.keyHierarchyV2 = true;
    expect(title(await login(secretKey))).toBe("古い");
    expect(user().keyHierarchy).toBe(2);
    expect(keys()).toMatchObject({ current: user().accountKeyId, retired: [v2Id] });
    expect(keys().v1Confirmed).toBeUndefined();
    restore();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
  });

  it.each([
    ["Vault を開けない", RESTORE_WRONG_PASSWORD, () => {
      for (const v of server.vaults.values()) v.wrapped_key = "v1:broken";
    }],
    ["Vault が隠された", RESTORE_VAULTS_MISSING, () => {
      server.vaults.clear();
      server.items.clear();
    }],
  ])("%s なら通さず、控えを変えない", async (_name, message, tamper) => {
    const { secretKey } = await backToV1();
    tamper();
    const before = stored();
    await expect(confirmLogin(secretKey)).rejects.toThrow(message);
    expect(stored()).toEqual(before);
  });

  it("控えにもサーバにも Vault が無ければ通す", async () => {
    server.keyHierarchyV2 = false;
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const restore = backupServer(server);
    server.keyHierarchyV2 = true;
    const session = await login(secretKey);
    expect(user().keyHierarchy).toBe(2);
    server.keyHierarchyV2 = false;
    restore();
    await expect(login(secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    // ロック中は、開いて確かめるものが無いので、前と同じパスワードのときだけ通す。
    session.lock();
    await expect(session.confirmServerRestore("wrong password", secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow(RESTORE_VAULTS_MISSING);
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect(session.locked).toBe(false);
    expect((await login(secretKey)).locked).toBe(false);
  });

  it("版 2 で開いていたセッションからも確認できる", async () => {
    const { secretKey, session, title } = await backToV1();
    session.lock();
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toMatchObject({ name: "KeySettingsRolledBackError" });
    await expect(session.confirmServerRestore("wrong password", secretKey, ACCOUNT_KEY_SCOPE)).rejects.toThrow(RESTORE_WRONG_PASSWORD);
    await session.confirmServerRestore(PASSWORD, secretKey, ACCOUNT_KEY_SCOPE);
    expect([title(session), session.keyHierarchy]).toEqual(["古い", 1]);
    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(title(session)).toBe("古い");
  });
});

describe("古い鍵に戻ったときの案内", () => {
  it("アカウントの鍵を作り直すまで、開き直しても残る", async () => {
    const { secretKey, vaultId } = await restoredAfterRotation();
    const session = await confirmLogin(secretKey);
    expect(session.getSnapshot().restored).toEqual({ confirmed: true, accountKey: true, vaults: [vaultId] });
    session.dismissRestoreNotice();
    expect(session.getSnapshot().restored).toEqual({ confirmed: false, accountKey: true, vaults: [vaultId] });
    const again = await login(secretKey);
    expect(again.getSnapshot().restored).toMatchObject({ accountKey: true });
    await rotateAccountKey(again, secretKey);
    expect(again.getSnapshot().restored).toBeNull();
    expect((await login(secretKey)).getSnapshot().restored).toBeNull();
  });
});
