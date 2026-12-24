/**
 * 公開鍵ラップの Vault（ADR 0020）を持つアカウントの、読み手の拒否・Account Key の作り直しの中断と再開・
 * 復旧キーでの復旧。アイテムは、復号した値が元の値と一致するところまで確かめる。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type CreatorRegistry } from "../api/client";
import { startRecovery } from "../api/recovery";
import { FakeServer } from "../test/fakeServer";
import { upgradeAccountToV2 } from "../test/keyHierarchy";
import { addPublicVaultWrap } from "../test/publicVault";
import { VaultSession, newSecretKey, openRecoveryKey, recoveryAuthKey, registerAccount } from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.install();
  server.accountApi = true;
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function payload(title: string, secret: string): ItemPayload {
  return {
    ...emptyPayload(),
    title,
    sections: [{ name: "", fields: [{ name: "password", value: secret, type: "hidden", protected: false }] }],
  };
}

const PUBLIC_ITEM = payload("公開鍵ラップのアイテム", "public-s3cret");
const SYMMETRIC_ITEM = payload("対称ラップのアイテム", "symmetric-s3cret");

const login = (secretKey: string, password = PASSWORD) => VaultSession.login(new ApiClient(), EMAIL, password, secretKey);

type Target = { id: string; itemId: string };
type Setup = { secretKey: string; pub: Target; sym: Target; symmetricWrap: string; revocations: CreatorRegistry[] };

/**
 * 公開鍵ラップの Vault（`pub`）と対称ラップの Vault（`sym`）を持つ、版 2 のアカウント。作り直しは Vault の ID の
 * 順に進むので、どちらが先かを `publicFirst` で選ぶ。
 */
async function setup(publicFirst = true): Promise<Setup> {
  server.kdfTarget = TARGET;
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await login(secretKey);
  const ids = [await session.createVault("開発"), await session.createVault("個人")].sort();
  const add = async (id: string, item: ItemPayload): Promise<Target> => ({ id, itemId: await session.createItem(id, item) });
  const pub = await add(ids[publicFirst ? 0 : 1]!, PUBLIC_ITEM);
  const sym = await add(ids[publicFirst ? 1 : 0]!, SYMMETRIC_ITEM);
  await session.logout();
  server.keyHierarchyV2 = true;
  await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
  const symmetricWrap = server.vaults.get(pub.id)!.wrapped_key;
  const revocations: CreatorRegistry[] = [];
  await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, pub.id, revocations);
  return { secretKey, pub, sym, symmetricWrap, revocations };
}

const read = (session: VaultSession, target: Target) => session.item(target.id, target.itemId)?.payload ?? null;
const trust = (session: VaultSession) =>
  session.importCreatorCheckpoint(JSON.stringify(server.creatorCheckpoints.get(EMAIL)!));

function expectAllReadable(session: VaultSession, { pub, sym }: Setup): void {
  expect(read(session, pub)).toMatchObject(PUBLIC_ITEM);
  expect(read(session, sym)).toMatchObject(SYMMETRIC_ITEM);
}

/** 別のブラウザでログインする（このブラウザに保存した確認値は無い）。 */
async function otherBrowser(s: Setup): Promise<VaultSession> {
  localStorage.clear();
  return login(s.secretKey);
}

/** Vault とアイテムを変える要求の数。 */
const writes = () => server.requests.filter((r) => r.method !== "GET" && r.path.startsWith("/api/v1/vaults")).length;

describe("公開鍵ラップの Vault の拒否", () => {
  it("確認値の無い新しいブラウザでは公開鍵ラップの Vault だけを開かず、取り込むと開く", async () => {
    const s = await setup();
    const session = await otherBrowser(s);
    expect(read(session, s.pub)).toBeNull();
    expect(session.getSnapshot().vaults.find((v) => v.id === s.pub.id)?.meta ?? null).toBeNull();
    expect(read(session, s.sym)).toMatchObject(SYMMETRIC_ITEM);
    // 同期し直しても、サーバの一覧を信頼の起点にしない。
    await session.sync();
    expect(read(session, s.pub)).toBeNull();

    await trust(session);
    expectAllReadable(session, s);
    await session.logout();
  });

  it("拒否した Vault には書き込めない", async () => {
    const s = await setup();
    const refuseWrites = async (session: VaultSession) => {
      expect(read(session, s.pub)).toBeNull();
      const before = writes();
      await expect(session.createItem(s.pub.id, payload("新規", "x"))).rejects.toThrow();
      await expect(session.updateItem(s.pub.id, s.pub.itemId, payload("更新", "x"))).rejects.toThrow();
      await expect(session.renameVault(s.pub.id, "変更")).rejects.toThrow();
      await expect(session.rotateVaultKey(s.pub.id)).rejects.toThrow();
      expect(writes()).toBe(before);
      // 対照：同じセッションで、ほかの Vault には書ける。
      await session.createItem(s.sym.id, payload("対照", "x"));
      expect(writes()).toBe(before + 1);
      await session.logout();
    };
    // 開いたあとに失効を知った。
    const opened = await login(s.secretKey);
    expectAllReadable(opened, s);
    const registry = server.creatorRegistries.get(EMAIL)!;
    server.creatorRegistries.set(EMAIL, s.revocations[0]!);
    await opened.verifiedCreatorCheckpoint();
    await refuseWrites(opened);
    server.creatorRegistries.set(EMAIL, registry);
    // 確認値が無い。
    await refuseWrites(await otherBrowser(s));
    // 署名が合わない。
    const vault = server.vaults.get(s.pub.id)!;
    const parts = vault.wrapped_key.split(":");
    parts[4] = "A".repeat(parts[4]!.length);
    vault.wrapped_key = parts.join(":");
    const tampered = await otherBrowser(s);
    await trust(tampered);
    await refuseWrites(tampered);
  });

  it("条件を満たさない公開鍵ラップを、対称ラップとして開かない", async () => {
    const s = await setup();
    const vault = server.vaults.get(s.pub.id)!;
    const original = { ...vault };
    // 今の Account Key で開ける対称ラップを、公開鍵ラップの欄を付けたまま返す。
    for (const change of [
      {},
      { key_wrap_kind: undefined },
      { key_wrap_kind: "symmetric" },
      { key_wrap_kind: "unknown" },
      { recipient_key_id: undefined },
      { recipient_key_generation: undefined },
    ]) {
      Object.assign(vault, original, { wrapped_key: s.symmetricWrap }, change);
      const session = await login(s.secretKey);
      expect(read(session, s.pub), JSON.stringify(change)).toBeNull();
      await session.logout();
    }
    // 公開鍵ラップを、対称ラップと偽って返す。
    const symmetric = { key_wrap_kind: "symmetric", recipient_key_id: undefined, recipient_key_generation: undefined };
    Object.assign(vault, original, symmetric);
    const relabeled = await login(s.secretKey);
    expect(read(relabeled, s.pub)).toBeNull();
    await relabeled.logout();
    // 対照：種別も対称なら、同じラップを開ける。
    Object.assign(vault, original, symmetric, { wrapped_key: s.symmetricWrap });
    const control = await login(s.secretKey);
    expectAllReadable(control, s);
    await control.logout();
  });
});

describe("公開鍵ラップの Vault を含む Account Key の作り直し", () => {
  /** `nth` 個目の Vault の切り替えで通信を切り、作り直しを途中で止める。 */
  async function interrupted(s: Setup, nth: number): Promise<{ session: VaultSession; pending: string }> {
    const session = await login(s.secretKey);
    await session.beginAccountKeyRotation(PASSWORD, s.secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    let commits = 0;
    server.failNext((m, p) => m === "POST" && p.endsWith("/rotation/commit") && ++commits === nth, "network");
    await expect(session.continueAccountKeyRotation()).rejects.toThrow();
    expect([...server.vaults.values()].filter((v) => v.account_key_id === pending)).toHaveLength(nth - 1);
    expect(server.user(EMAIL).pendingAccountKeyId).toBe(pending);
    expectAllReadable(session, s);
    return { session, pending };
  }

  /** 確定して対称ラップに移り、確認値の無いブラウザでも元の値を読める。 */
  async function expectFinished(session: VaultSession, s: Setup, pending: string): Promise<void> {
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });
    for (const { id } of [s.pub, s.sym]) {
      expect(server.vaults.get(id)).toMatchObject({ key_epoch: 2, account_key_id: pending });
    }
    expect(server.vaults.get(s.pub.id)!.key_wrap_kind ?? "symmetric").toBe("symmetric");
    expect(server.creatorRegistries.get(EMAIL)).toMatchObject({ account_key_id: pending, signers: [] });
    expectAllReadable(session, s);
    await session.logout();
    const fresh = await otherBrowser(s);
    expectAllReadable(fresh, s);
    await fresh.logout();
  }

  // 公開鍵ラップの Vault の切り替えで止まる・切り替えたあとに止まる・手を付ける前に止まる。
  const stops: [number, boolean][] = [[1, true], [2, true], [1, false], [2, false]];

  it.each(stops)("%i 個目の Vault で止まってロックしても、解除して続きから完了する（公開鍵ラップが先: %s）", async (nth, publicFirst) => {
    const s = await setup(publicFirst);
    const { session, pending } = await interrupted(s, nth);
    session.lock();
    expect(read(session, s.pub)).toBeNull();
    await session.unlock(PASSWORD, s.secretKey);
    expectAllReadable(session, s);
    await session.continueAccountKeyRotation();
    await expectFinished(session, s, pending);
  });

  it.each(stops)("%i 個目の Vault で止まっても、確認値を取り込んだ別のデバイスで続きから完了する（公開鍵ラップが先: %s）", async (nth, publicFirst) => {
    const s = await setup(publicFirst);
    const { pending } = await interrupted(s, nth);
    const other = await otherBrowser(s);
    await trust(other);
    expectAllReadable(other, s);
    await other.continueAccountKeyRotation();
    await expectFinished(other, s, pending);
  });

  it("確認値の無い別のデバイスでは公開鍵ラップの Vault を移さずに止まり、取り込むと続きから完了する", async () => {
    const s = await setup(false);
    const { pending } = await interrupted(s, 1);
    const other = await otherBrowser(s);
    await expect(other.continueAccountKeyRotation()).rejects.toThrow();
    expect(server.user(EMAIL).pendingAccountKeyId).toBe(pending);
    expect(server.vaults.get(s.pub.id)).toMatchObject({ key_wrap_kind: "hpke", key_epoch: 1 });

    await trust(other);
    expectAllReadable(other, s);
    await other.continueAccountKeyRotation();
    await expectFinished(other, s, pending);
  });
});

describe("公開鍵ラップの Vault を持つアカウントの復旧", () => {
  const NEW_PASSWORD = "a new test password";

  /** 復旧キーを作ってログアウトし、`beforeRecover` のあと復旧する。 */
  async function recover(s: Setup, beforeRecover: () => void): Promise<VaultSession> {
    const signal = new AbortController().signal;
    const owner = await login(s.secretKey);
    const { text } = await owner.prepareRecoveryKey(null, { password: PASSWORD, secretKey: s.secretKey }, signal);
    await owner.logout();
    beforeRecover();
    const keys = { recoveryKey: text, secretKey: s.secretKey };
    const api = new ApiClient();
    const started = await startRecovery(api, EMAIL, await recoveryAuthKey(keys), "test", signal);
    if (started.kind !== "verified") throw new Error("2 つ目の要素は無いはず");
    const { ref, material } = started;
    const opened = await openRecoveryKey(keys, material, signal, EMAIL);
    return VaultSession.recover(api, {
      email: EMAIL, password: NEW_PASSWORD, secretKey: s.secretKey, ref, material, opened, signal,
    });
  }

  it("確認値のあるブラウザでは、復旧のあとも元の値を読める", async () => {
    const s = await setup();
    const session = await recover(s, () => undefined);
    expectAllReadable(session, s);
    await session.logout();
    await expect(login(s.secretKey)).rejects.toThrow();
    const again = await login(s.secretKey, NEW_PASSWORD);
    expectAllReadable(again, s);
    await again.logout();
  });

  it("確認値の無いブラウザでは公開鍵ラップの Vault だけが止まり、取り込むと元の値を読める", async () => {
    const s = await setup();
    const session = await recover(s, () => localStorage.clear());
    expect(read(session, s.pub)).toBeNull();
    expect(read(session, s.sym)).toMatchObject(SYMMETRIC_ITEM);
    await expect(session.createItem(s.pub.id, payload("新規", "x"))).rejects.toThrow();

    await trust(session);
    expectAllReadable(session, s);
    await session.logout();
  });
});
