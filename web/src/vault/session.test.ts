import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { FakeServer } from "../test/fakeServer";
import { ConflictError, UserError, VaultSession, registerAccount } from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";

let server: FakeServer;

beforeEach(() => {
  server = new FakeServer();
  server.install();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function signUp(): Promise<{ session: VaultSession; secretKey: string; api: ApiClient }> {
  const api = new ApiClient();
  const secretKey = await registerAccount(api, EMAIL, PASSWORD);
  const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
  await session.sync();
  return { session, secretKey, api };
}

function payload(title: string, secret = "s3cret"): ItemPayload {
  return {
    ...emptyPayload(),
    title,
    sections: [{ name: "", fields: [{ name: "password", value: secret, type: "hidden", protected: false }] }],
  };
}

describe("VaultSession", () => {
  it("登録とログインでサーバへ送るのは Auth Key だけで、パスワードと Secret Key は送らない", async () => {
    const { secretKey } = await signUp();
    const sent = JSON.stringify(server.requests.map((r) => r.body));
    expect(sent).not.toContain(PASSWORD);
    expect(sent).not.toContain(secretKey);
    const register = server.requests.find((r) => r.path.endsWith("/auth/register"))!;
    expect(register.headers["Content-Type"]).toBe("application/json");
    const kdf = (register.body as { kdf: { salt: string } }).kdf;
    // ソルトは kdf-params のダミーではなく、新しく作った 16 バイト。
    expect(kdf.salt).not.toBe("AAAAAAAAAAAAAAAAAAAAAA");
    expect(kdf.salt).toHaveLength(22);
  });

  it("Secret Key が違えばログインできない", async () => {
    const api = new ApiClient();
    await registerAccount(api, EMAIL, PASSWORD);
    const other = await registerAccount(new ApiClient(), "other@example.com", PASSWORD);
    await expect(VaultSession.login(api, EMAIL, PASSWORD, other)).rejects.toMatchObject({ status: 401 });
    await expect(VaultSession.login(api, EMAIL, PASSWORD, "not-a-key")).rejects.toBeInstanceOf(UserError);
  });

  it("Vault とアイテムを暗号化して作成し、サーバには暗号文だけが届く", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("開発");
    const itemId = await session.createItem(vaultId, payload("GitHub トークン", "ghp_xxx"));

    const stored = server.items.get(`${vaultId}/${itemId}`)!;
    expect(stored.encrypted_payload).toMatch(/^v1:xchacha20poly1305:/);
    expect(stored.encrypted_payload).not.toContain("ghp_xxx");
    expect(server.vaults.get(vaultId)!.encrypted_metadata).not.toContain("開発");

    const snap = session.getSnapshot();
    expect(snap.vaults.map((v) => v.meta?.name)).toEqual(["開発"]);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub トークン");
    const create = server.requests.find((r) => r.method === "POST" && r.path.endsWith("/items"))!;
    expect((create.body as { vault_generation: number }).vault_generation).toBe(server.vaults.get(vaultId)!.generation);
  });

  it("差分同期を has_more が false になるまで続け、別の端末でも同じ内容を復号できる", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    for (const t of ["a", "b", "c"]) await session.createItem(vaultId, payload(t));

    server.pageSize = 1;
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.sync();
    const titles = other.getSnapshot().items.map((i) => i.payload?.title);
    expect(titles).toEqual(["a", "b", "c"]);
    const syncCalls = server.requests.filter((r) => r.path.startsWith("/api/v1/sync")).length;
    expect(syncCalls).toBeGreaterThan(3);
  });

  it("編集で更新前の中身を履歴に残し、履歴を復号して復元できる", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1"));
    const before = session.item(vaultId, itemId)!.server.version;

    await session.updateItem(vaultId, itemId, payload("v2"));
    const put = server.requests.find((r) => r.method === "PUT")!;
    expect(put.headers["If-Match"]).toBe(`"${before}"`);

    const revisions = await session.revisions(vaultId, itemId);
    expect(revisions).toHaveLength(1);
    expect(revisions[0]!.revisionNumber).toBe(before);
    expect(revisions[0]!.payload?.title).toBe("v1");

    await session.updateItem(vaultId, itemId, revisions[0]!.payload!);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("v1");
    const after = await session.revisions(vaultId, itemId);
    expect(after.map((r) => r.payload?.title)).toEqual(["v2", "v1"]);
  });

  it("ほかの端末で変更されていたら 409 を受けて最新を取り直し、ConflictError にする", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1"));
    server.bumpItem(vaultId, itemId);

    await expect(session.updateItem(vaultId, itemId, payload("mine"))).rejects.toBeInstanceOf(ConflictError);
    expect(session.item(vaultId, itemId)!.server.version).toBe(server.items.get(`${vaultId}/${itemId}`)!.version);
  });

  it("ゴミ箱に入れたアイテムを復元でき、完全削除は削除の記録で消える", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("t"));

    await session.trashItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.server.deleted_at).not.toBeNull();
    await session.restoreItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.server.deleted_at).toBeNull();

    await session.trashItem(vaultId, itemId);
    await session.purgeItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)).toBeUndefined();
  });

  it("アクセストークンが切れたら、リフレッシュトークンで取り替えてやり直す", async () => {
    const { session } = await signUp();
    server.expireAccessTokens();
    await session.createVault("v");
    const refreshes = server.requests.filter((r) => r.path.endsWith("/auth/refresh"));
    expect(refreshes).toHaveLength(1);
    expect([...server.refresh.values()].filter((unused) => unused)).toHaveLength(1);
  });

  it("ロックで鍵と内容を捨て、正しい入力でだけロック解除できる", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("t"));

    session.lock();
    expect(session.getSnapshot()).toMatchObject({ locked: true, vaults: [], items: [] });
    await expect(session.createVault("x")).rejects.toBeInstanceOf(UserError);

    await expect(session.unlock("wrong password", secretKey)).rejects.toBeInstanceOf(UserError);
    expect(session.locked).toBe(true);

    await session.unlock(PASSWORD, secretKey);
    expect(session.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["t"]);
  });

  it("サーバのカーソルより先にいたら（410）、全件を取り直す", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("t"));
    // サーバを巻き戻したことにする。
    server.seq = 0;
    for (const v of server.vaults.values()) Object.assign(v, { generation: 0, sync_cursor: 0 });
    for (const i of server.items.values()) i.version = 0;
    server.bumpItem(vaultId, [...server.items.values()][0]!.id);
    await session.sync();
    expect(session.getSnapshot().items).toHaveLength(1);
  });

  it("ログアウトでサーバのセッションを失効させ、鍵を捨てる", async () => {
    const { session, api } = await signUp();
    await session.logout();
    expect(session.locked).toBe(true);
    expect(api.signedIn).toBe(false);
    expect(server.requests.some((r) => r.path.endsWith("/auth/logout"))).toBe(true);
  });
});
