import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, CONTINUATION_HEADER } from "../api/client";
import { FakeServer } from "../test/fakeServer";
import { KeyringClient, inProcessTransport } from "../wasm/remoteKeyring";
import { KnownRevisions, storageKey } from "./knownRevisions";
import {
  ConflictError,
  MAX_FULL_RESYNCS,
  ROTATION_REVISIONS_PAGE,
  UserError,
  VaultSession,
  checkSignupsOpen,
  describeAuthError,
  newSecretKey,
  quotaMessage,
  registerAccount,
} from "./session";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.install();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function signUp(): Promise<{ session: VaultSession; secretKey: string; api: ApiClient }> {
  const api = new ApiClient();
  const secretKey = newSecretKey();
  await registerAccount(api, EMAIL, PASSWORD, secretKey);
  const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
  return { session, secretKey, api };
}

/** 確認の件数を取ってから Vault を削除する（画面と同じ順）。 */
async function deleteVault(session: VaultSession, vaultId: string): Promise<void> {
  await session.deleteVault(await session.vaultDeletionTarget(vaultId));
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
    await registerAccount(api, EMAIL, PASSWORD, newSecretKey());
    const other = newSecretKey();
    await registerAccount(new ApiClient(), "other@example.com", PASSWORD, other);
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

  it("アカウントのアイテム数の上限で断られたら、完全に削除すれば空くことを伝える", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("開発");
    server.itemLimit = 1;
    await session.createItem(vaultId, payload("1 件目", "a"));
    const err = await session.createItem(vaultId, payload("2 件目", "b")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UserError);
    expect(err).not.toBeInstanceOf(ConflictError);
    expect((err as Error).message).toBe(
      "アイテム数が上限に達しています。不要なアイテムを完全に削除してください（ゴミ箱のアイテムも数えます）。",
    );
  });

  it("保存容量の上限で断られたときの文言", () => {
    expect(quotaMessage(new ApiError(409, { error: "storage_limit_exceeded", limit: 1 }))).toBe(
      "保存容量が上限に達しています。不要なアイテムを完全に削除してください（ゴミ箱のアイテムと履歴も数えます）。",
    );
    expect(quotaMessage(new ApiError(409, { error: "staging_limit_exceeded", limit: 1 }))).toBe(
      "鍵のローテーションの一時保存が上限に達しています。途中のローテーションを完了するか、キャンセルしてください（今のローテーションのキャンセルでも空きます）。",
    );
    expect(quotaMessage(new ApiError(409, { error: "version_conflict" }))).toBeNull();
    expect(quotaMessage(new Error("x"))).toBeNull();
  });

  it("差分同期を has_more が false になるまで続け、別の端末でも同じ内容を復号できる", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    for (const t of ["a", "b", "c"]) await session.createItem(vaultId, payload(t));

    server.pageSize = 1;
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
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

    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);

    await session.updateItem(vaultId, itemId, payload("v2"));
    const put = server.requests.find((r) => r.method === "PUT")!;
    expect(put.headers["If-Match"]).toBe(`"${before}"`);
    // 新しい中身は次の版番号（2）で暗号化して送る。
    expect((put.body as { revision: number }).revision).toBe(2);
    expect(session.item(vaultId, itemId)!.server.revision).toBe(2);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");

    const revisions = await session.revisions(vaultId, itemId);
    expect(revisions).toHaveLength(1);
    // 履歴の番号は、更新前の版番号。
    expect(revisions[0]!.revisionNumber).toBe(1);
    expect(revisions[0]!.payload?.title).toBe("v1");

    await session.updateItem(vaultId, itemId, revisions[0]!.payload!);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("v1");
    const after = await session.revisions(vaultId, itemId);
    expect(after.map((r) => r.payload?.title)).toEqual(["v2", "v1"]);
  });

  it("サーバが古い版の暗号文を新しい版番号で返したら、復号できない扱いにする", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1", "old-secret"));
    const key = `${vaultId}/${itemId}`;
    const v1Envelope = server.items.get(key)!.encrypted_payload;
    await session.updateItem(vaultId, itemId, payload("v2", "new-secret"));

    // サーバが版番号 2 のまま、版番号 1 の暗号文を現行として返す。
    server.items.get(key)!.encrypted_payload = v1Envelope;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.server.revision).toBe(2);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    // 初めて同期する端末でも、AAD が合わないので読まない。
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(other.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("手元で見た版番号より古い版を返されたら、復号できない扱いにする", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1", "old-secret"));
    const key = `${vaultId}/${itemId}`;
    const v1 = { ...server.items.get(key)! };
    await session.updateItem(vaultId, itemId, payload("v2", "new-secret"));
    expect(session.item(vaultId, itemId)!.server.revision).toBe(2);

    // サーバが版番号 1 の中身を、版番号 1 のまま（暗号文としては正しく）返す。
    const stored = server.items.get(key)!;
    stored.encrypted_payload = v1.encrypted_payload;
    stored.revision = 1;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("巻き戻しを一度拒否したあとも基準を下げず、次の同期と変更の API の応答でも拒否する", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1"));
    const key = `${vaultId}/${itemId}`;
    const v1 = { ...server.items.get(key)! };
    await session.updateItem(vaultId, itemId, payload("v2"));

    const stored = server.items.get(key)!;
    stored.encrypted_payload = v1.encrypted_payload;
    stored.revision = 1;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    // 同じ版番号 1 をもう一度返されても、確認済みの版番号 2 と比べて拒否する。
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    // 変更の API（ゴミ箱へ移す）の応答に入った版番号 1 も拒否する（そのあとの同期は失敗させ、
    // 応答だけを当てた状態を見る）。
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await session.trashItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.server.deleted_at).not.toBeNull();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("410 の全件再同期でも、確認済みの版番号より古い版を受け入れない", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1"));
    const key = `${vaultId}/${itemId}`;
    const v1 = { ...server.items.get(key)! };
    await session.updateItem(vaultId, itemId, payload("v2"));

    const fullSyncs = () => server.requests.filter((r) => r.path === "/api/v1/sync?since=0").length;
    const before = fullSyncs();
    // サーバの DB を版番号 1 のころのバックアップに戻したことにする（カーソルが先に行き 410 になる）。
    server.seq = 0;
    for (const v of server.vaults.values()) Object.assign(v, { generation: 0, sync_cursor: 0 });
    const stored = server.items.get(key)!;
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1, version: 0 });
    server.bumpItem(vaultId, itemId);
    await session.sync();
    // 410 のあと、カーソル 0 から取り直した。
    expect(fullSyncs()).toBe(before + 1);
    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  /** 版番号 1・2 の 2 つの版を作り、版番号 1 のころのサーバのアイテムの写しを返す。 */
  async function twoRevisions(session: VaultSession) {
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("v1", "old-secret"));
    const key = `${vaultId}/${itemId}`;
    const v1 = { ...server.items.get(key)! };
    await session.updateItem(vaultId, itemId, payload("v2", "new-secret"));
    return { vaultId, itemId, key, v1, stored: server.items.get(key)! };
  }

  it("巻き戻しとして拒否したアイテムは、Vault Key を開き直しても復号しない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId, v1, stored } = await twoRevisions(session);
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1 });
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    // Vault Key をいったん開けなくし、元に戻して開き直させる（アイテムは同期のページに入らない）。
    const vault = server.vaults.get(vaultId)!;
    const wrapped = vault.wrapped_key;
    vault.wrapped_key = "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA";
    vault.sync_cursor = ++server.seq;
    await session.sync();
    vault.wrapped_key = wrapped;
    vault.sync_cursor = ++server.seq;
    await session.sync();
    expect(session.getSnapshot().vaults[0]?.meta?.name).toBe("v");
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("復号できなかった版番号では基準を進めない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId, stored } = await twoRevisions(session);
    // 版番号 2 の暗号文を版番号 9 と申告する（AAD が合わず復号できない）。
    stored.revision = 9;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    // 正しい応答に戻れば読める（9 を基準にしていない）。
    stored.revision = 2;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("変更の API の応答でも、復号できなかった版番号では基準を進めない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId, stored } = await twoRevisions(session);
    // ゴミ箱へ移す API の応答だけが、版番号 2 の暗号文を版番号 9 と申告する。
    stored.revision = 9;
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await session.trashItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();

    stored.revision = 2;
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("確認したより前の削除の記録では、確認済みの版番号を消さない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId, v1, stored } = await twoRevisions(session);
    // バックアップに戻したサーバが、全件再同期（410）で、確認より前の削除の記録と版番号 1 を返す。
    server.seq = 0;
    for (const v of server.vaults.values()) Object.assign(v, { generation: 0, sync_cursor: 0 });
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1, version: 0 });
    server.tombstones.push({ vault_id: vaultId, item_id: itemId, change_seq: ++server.seq, deleted_at: Date.now() });
    server.bumpItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("確認済みの版番号をアカウントごとに保存し、ログインし直しても使う（平文や鍵は保存しない）", async () => {
    const { session, secretKey } = await signUp();
    const { vaultId, itemId, v1, stored } = await twoRevisions(session);
    const saved = localStorage.getItem(storageKey(EMAIL));
    expect(saved).not.toBeNull();
    for (const secret of ["old-secret", "new-secret", "v1:xchacha20poly1305", PASSWORD, secretKey]) {
      expect(saved).not.toContain(secret);
    }

    // ページを読み込み直してログインし直す前に、サーバが版番号 1 に戻る。
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1 });
    server.bumpItem(vaultId, itemId);
    const again = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(again.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("鍵をローテーションすると、アイテムと履歴が新しい鍵の暗号文になり、ほかの端末が追従する", async () => {
    const { session, secretKey } = await signUp();
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const { vaultId, itemId, key } = await twoRevisions(session);
    const second = await session.createItem(vaultId, payload("second"));
    await other.sync();
    const before = { ...server.vaults.get(vaultId)! };
    const oldPayload = server.items.get(key)!.encrypted_payload;
    const progress: [number, number][] = [];

    await session.rotateVaultKey(vaultId, (done, total) => progress.push([done, total]));
    const after = server.vaults.get(vaultId)!;
    expect(after.key_epoch).toBe(2);
    expect(after.wrapped_key).not.toBe(before.wrapped_key);
    expect(server.items.get(key)!.encrypted_payload).not.toBe(oldPayload);
    expect(server.rotations.has(vaultId)).toBe(false);
    expect(progress.at(-1)).toEqual([2, 2]);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
    expect(JSON.parse(localStorage.getItem(storageKey(EMAIL))!).vaults[vaultId][0]).toBe(2);

    // ローテーションの前の状態を持つ端末が、差分同期で新しい鍵に切り替わる。履歴も読める。
    await other.sync();
    expect(other.item(vaultId, itemId)!.payload?.title).toBe("v2");
    expect(other.item(vaultId, second)!.payload?.title).toBe("second");
    expect((await other.revisions(vaultId, itemId)).map((r) => r.payload?.title)).toEqual(["v1"]);
    // 古い鍵の世代で暗号化した書き込みは、ほかの端末でも断られる前に同期で鍵を替えている。
    await other.updateItem(vaultId, itemId, payload("v3"));
    expect(server.items.get(key)!.revision).toBe(3);
  });

  it("途中で止まった鍵のローテーションを、保留中の鍵で続きから行う", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    server.failNext((_m, p) => p.endsWith("/rotation/items"), "network");
    await expect(session.rotateVaultKey(vaultId)).rejects.toThrow();
    const pending = server.rotations.get(vaultId)!;
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(1);

    await session.rotateVaultKey(vaultId);
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    expect(server.vaults.get(vaultId)!.wrapped_key).toBe(pending.wrapped_key);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("巻き戻しとして拒否したアイテムがあれば、鍵をローテーションしない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId, v1, stored } = await twoRevisions(session);
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1 });
    server.bumpItem(vaultId, itemId);
    await session.sync();
    await expect(session.rotateVaultKey(vaultId)).rejects.toThrow("復号できないアイテム");
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(1);
  });

  it("確認済みの世代より古いラップ済み鍵は、同期でも変更の API の応答でも開かない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    const before = { ...server.vaults.get(vaultId)! };
    await session.rotateVaultKey(vaultId);

    // 名前の変更の応答だけが、ローテーションの前のラップ済み鍵・メタデータ・世代を返す（prepareVault の経路）。
    const handle = server.handle.bind(server);
    server.handle = async (input: string, init?: RequestInit) => {
      const res = await handle(input, init);
      if (init?.method !== "PATCH") return res;
      const body = (await res.json()) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          ...body,
          wrapped_key: before.wrapped_key,
          encrypted_metadata: before.encrypted_metadata,
          key_epoch: 1,
        }),
        { status: res.status, headers: { "Content-Type": "application/json" } },
      );
    };
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await session.renameVault(vaultId, "renamed");
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
    server.handle = handle;

    // 同期でサーバが古い鍵に戻しても開かない。
    const vault = server.vaults.get(vaultId)!;
    Object.assign(vault, {
      wrapped_key: before.wrapped_key,
      encrypted_metadata: before.encrypted_metadata,
      key_epoch: 1,
      sync_cursor: ++server.seq,
    });
    await session.sync();
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
  });

  /** `server.handle` を差し替え、テストの終わりに戻す。 */
  function hook(wrap: (orig: FakeServer["handle"]) => FakeServer["handle"]): () => void {
    const orig = server.handle.bind(server);
    server.handle = wrap(orig);
    return () => {
      server.handle = orig;
    };
  }

  it("ほかの端末がローテーションを始め直したら、こちらの暗号文では切り替えない", async () => {
    const { session } = await signUp();
    const { vaultId } = await twoRevisions(session);
    // 始めた直後に、ほかの端末が始め直したことにする（保留中のものが別の ID になる）。
    const unhook = hook((orig) => async (input, init) => {
      const res = await orig(input, init);
      if (init?.method === "POST" && String(input).endsWith("/rotation")) {
        server.rotations.get(vaultId)!.rotation_id = "rot_other";
      }
      return res;
    });
    await expect(session.rotateVaultKey(vaultId)).rejects.toBeInstanceOf(ConflictError);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(1);
    expect(server.rotations.get(vaultId)!.items.size).toBe(0);
  });

  it("鍵の世代だけが変わったら、ラップ済み鍵を確かめ直し、確かめられない世代は残さない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    const vault = server.vaults.get(vaultId)!;
    Object.assign(vault, { key_epoch: 5, sync_cursor: ++server.seq });
    await session.sync();
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
    expect(JSON.parse(localStorage.getItem(storageKey(EMAIL))!).vaults[vaultId][0]).toBe(1);

    // 正しい世代に戻れば開ける（確かめられなかった 5 を基準にしていない）。
    Object.assign(vault, { key_epoch: 1, sync_cursor: ++server.seq });
    await session.sync();
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta?.name).toBe("v");
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("ローテーションのあいだに完全削除されたアイテムは飛ばして、残りで切り替える", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    const gone = await session.createItem(vaultId, payload("gone"));
    // 同期のあとで、ほかの端末が完全削除した（履歴の取得が 404 になる）。
    const unhook = hook((orig) => async (input, init) => {
      if (String(input).includes(`/items/${gone}/revisions`)) server.purgeItem(vaultId, gone);
      return orig(input, init);
    });
    await session.rotateVaultKey(vaultId);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("巻き戻しとして拒否したアイテムは、変更の API の応答で Vault Key を開き直しても復号しない", async () => {
    const { session, secretKey } = await signUp();
    const { vaultId, itemId, v1, stored } = await twoRevisions(session);
    // サーバが版番号 1 に戻す。版番号 2 を知らない端末がローテーションし、版番号 1 の中身を
    // 新しい鍵で暗号化し直す。
    Object.assign(stored, { encrypted_payload: v1.encrypted_payload, revision: 1 });
    server.bumpItem(vaultId, itemId);
    const saved = localStorage.getItem(storageKey(EMAIL))!;
    localStorage.clear();
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.rotateVaultKey(vaultId);
    localStorage.setItem(storageKey(EMAIL), saved);
    const rotated = { ...server.vaults.get(vaultId)! };

    // こちらの端末は、暗号化し直したアイテムのページまで受け取り、新しいラップ済み鍵の
    // ページの前で同期が止まる。
    server.pageSize = 1;
    let syncs = 0;
    const unhook = hook((orig) => async (input, init) => {
      const url = String(input);
      if (url.includes("/sync") && ++syncs === 2) throw new TypeError("network");
      // 名前の変更の応答に、新しいラップ済み鍵の Vault が入る（prepareVault の経路で開き直す）。
      if (init?.method === "PATCH") {
        return new Response(JSON.stringify(rotated), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return orig(input, init);
    });
    await session.sync().catch(() => undefined);
    expect(session.item(vaultId, itemId)!.server.revision).toBe(1);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
    await session.renameVault(vaultId, "renamed");
    unhook();
    expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).not.toBeNull();
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("同じ Vault の鍵のローテーションは、セッションで 1 つずつにする", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    const first = session.rotateVaultKey(vaultId);
    await expect(session.rotateVaultKey(vaultId)).rejects.toThrow("ローテーション中");
    await first;
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
    // 終われば、また始められる。
    await session.rotateVaultKey(vaultId);
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(3);
  });

  it("切り替えの応答が頼んだ Vault・世代・鍵と合わなければ成功にせず、合えば同期とは別に世代を残す", async () => {
    const { session } = await signUp();
    const { vaultId } = await twoRevisions(session);
    const before = { ...server.vaults.get(vaultId)! };
    // 切り替えの応答だけが、前のラップ済み鍵を次の世代として返す。
    let unhook = hook((orig) => async (input, init) => {
      const res = await orig(input, init);
      if (!String(input).endsWith("/rotation/commit") || res.status !== 200) return res;
      const body = (await res.json()) as Record<string, unknown>;
      return new Response(JSON.stringify({ ...body, wrapped_key: before.wrapped_key }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });
    await expect(session.rotateVaultKey(vaultId)).rejects.toThrow("鍵のローテーションに失敗しました。");
    unhook();
    expect(JSON.parse(localStorage.getItem(storageKey(EMAIL))!).vaults[vaultId][0]).toBe(1);

    // サーバでは切り替わっている。次は正しい応答で、切り替えのあとの同期が失敗しても世代を残す。
    let committed = false;
    unhook = hook((orig) => async (input, init) => {
      const url = String(input);
      if (committed && url.includes("/sync")) throw new TypeError("network");
      const res = await orig(input, init);
      if (url.endsWith("/rotation/commit")) committed = true;
      return res;
    });
    await session.rotateVaultKey(vaultId);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(3);
    expect(JSON.parse(localStorage.getItem(storageKey(EMAIL))!).vaults[vaultId][0]).toBe(3);
  });

  it("ほかのタブが確かめた鍵の世代とも照らし、開いてある鍵の使い回しでもロック解除でも古い鍵を使わない", async () => {
    const { session: tabA, secretKey } = await signUp();
    const { vaultId, itemId } = await twoRevisions(tabA);
    const before = { ...server.vaults.get(vaultId)! };
    // 同じアカウントの別のタブ（localStorage を共有する）が鍵をローテーションし、世代 2 を残す。
    const tabB = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await tabB.rotateVaultKey(vaultId);
    expect(JSON.parse(localStorage.getItem(storageKey(EMAIL))!).vaults[vaultId][0]).toBe(2);

    // サーバがタブ A に、A が開いたままの前の鍵（世代 1、同じラップ済み鍵）を返す。
    const vault = server.vaults.get(vaultId)!;
    Object.assign(vault, {
      wrapped_key: before.wrapped_key,
      encrypted_metadata: before.encrypted_metadata,
      key_epoch: 1,
      sync_cursor: ++server.seq,
      version: server.seq,
    });
    // 鍵が前回と同じでも照らし、開いてある古い鍵で書き込まない。
    await tabA.sync();
    expect(tabA.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
    expect(tabA.item(vaultId, itemId)!.payload).toBeNull();
    await expect(tabA.createItem(vaultId, payload("漏れた鍵で"))).rejects.toThrow("復号できません");

    // ロック解除で開き直すときも、ほかのタブが残した世代と照らす。
    tabA.lock();
    await tabA.unlock(PASSWORD, secretKey);
    expect(tabA.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
  });

  it("同期を挟まない書き込みでも、ほかのタブが進めた鍵の世代より古い開いてある鍵を使わない", async () => {
    const { session: tabA } = await signUp();
    const { vaultId, itemId } = await twoRevisions(tabA);
    // ほかのタブが世代 2 を確かめた（サーバはまだ A に知らせていない）。
    const other = new KnownRevisions(storageKey(EMAIL));
    other.noteVault(vaultId, 2, server.seq + 1);
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await expect(tabA.updateItem(vaultId, itemId, payload("v3"))).rejects.toThrow("復号できません");
    expect(server.items.get(`${vaultId}/${itemId}`)!.revision).toBe(2);
    expect(tabA.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("切り替えの応答が届く前に同じセッションで同期しても、切り替えの応答を確かめられる", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    // サーバが切り替えたあと、応答を返す前に、この端末で同期が走る（新しいラップ済み鍵を開き直す）。
    const unhook = hook((orig) => async (input, init) => {
      const res = await orig(input, init);
      if (String(input).endsWith("/rotation/commit") && res.status === 200) await session.sync();
      return res;
    });
    await session.rotateVaultKey(vaultId);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    expect(session.item(vaultId, itemId)!.payload?.title).toBe("v2");
  });

  it("ローテーションでは履歴をページに分けて取り、ページごとに暗号化し直して送る", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("t0"));
    const edits = ROTATION_REVISIONS_PAGE + 3;
    for (let n = 1; n <= edits; n++) await session.updateItem(vaultId, itemId, payload(`t${n}`));
    server.requests.length = 0;

    await session.rotateVaultKey(vaultId);
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    const pages = server.requests.filter((r) => r.method === "GET" && r.path.includes(`/items/${itemId}/revisions`));
    expect(pages.map((r) => r.path.slice(r.path.indexOf("?")))).toEqual([
      `?limit=${ROTATION_REVISIONS_PAGE}`,
      `?limit=${ROTATION_REVISIONS_PAGE}&before=${edits - ROTATION_REVISIONS_PAGE + 1}`,
    ]);
    // 1 ページずつ Worker で暗号化し直したので、どの履歴もほかの端末で新しい鍵で読める。
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const history = await other.revisions(vaultId, itemId);
    expect(history).toHaveLength(edits);
    expect(history.every((r) => r.payload !== null)).toBe(true);
  });

  /** ほかのタブ（localStorage を共有する）が、Vault の鍵の世代を確かめたことにする。 */
  function otherTabVerifies(vaultId: string, keyEpoch: number): void {
    new KnownRevisions(storageKey(EMAIL)).noteVault(vaultId, keyEpoch, server.seq + 1000);
  }

  it("古い鍵を捨てても、ローテーション中の新しい鍵は残し、切り替えの応答を確かめられる", async () => {
    const { session } = await signUp();
    const { vaultId } = await twoRevisions(session);
    const elsewhere = await session.createVault("w");
    // サーバが切り替えたあと、応答が届く前に、ほかのタブが新しい世代を確かめ、このタブは
    // 別の Vault への保存の応答を当てるときに古い鍵を捨てる。
    const unhook = hook((orig) => async (input, init) => {
      const res = await orig(input, init);
      if (String(input).endsWith("/rotation/commit") && res.status === 200) {
        otherTabVerifies(vaultId, 2);
        server.failNext((_m, p) => p.endsWith("/sync"), "network");
        await session.createItem(elsewhere, payload("other"));
        expect(session.getSnapshot().vaults.find((v) => v.id === vaultId)!.meta).toBeNull();
      }
      return res;
    });
    await session.rotateVaultKey(vaultId);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
  });

  it("古い鍵を捨てた Vault のアイテムの平文を、操作の応答で前の平文から戻さない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    otherTabVerifies(vaultId, 2);
    // ゴミ箱への移動（暗号文は変わらない）の応答を当てる。そのあとの同期は失敗する。
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await session.trashItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("ローテーションで履歴のページを待つあいだに、ほかのタブが新しい世代を確かめたら、古い鍵で暗号化し直さない", async () => {
    const { session } = await signUp();
    const { vaultId, itemId } = await twoRevisions(session);
    const unhook = hook((orig) => async (input, init) => {
      if (String(input).includes(`/items/${itemId}/revisions`)) otherTabVerifies(vaultId, 2);
      return orig(input, init);
    });
    await expect(session.rotateVaultKey(vaultId)).rejects.toBeInstanceOf(ConflictError);
    unhook();
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(1);
    expect(server.rotations.get(vaultId)!.items.size).toBe(0);
    expect(session.item(vaultId, itemId)!.payload).toBeNull();
  });

  it("ローテーションのあとの同期では、確認済みの版番号の保存をまとめる", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    for (let n = 0; n < 12; n++) await session.createItem(vaultId, payload(`t${n}`));
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await session.rotateVaultKey(vaultId);
    // ローテーションした端末が残した版番号を、この端末が読み込んでいない状態にする（別の端末）。
    localStorage.removeItem(storageKey(EMAIL));
    // 保存のたびに、ほかのタブの分を読んで合わせる（`mergeStored`）。その回数を数える。
    const merges = vi.spyOn(KnownRevisions.prototype as unknown as { mergeStored: () => void }, "mergeStored");
    await other.sync();
    const saves = merges.mock.calls.length;
    merges.mockRestore();
    expect(other.getSnapshot().items.every((i) => i.payload !== null)).toBe(true);
    // 1 件ごとではなく、ページを当てるたびに 1 回（と鍵を開いたときなど数回）。
    expect(saves).toBeLessThanOrEqual(4);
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

  /** 掃除が走ったことにする：削除記録を消して下限を上げ、発行済みの継続トークンを無効にする。 */
  function purgeTombstones(): void {
    server.tombstoneFloor = Math.max(server.tombstoneFloor, ...server.tombstones.map((t) => t.change_seq));
    server.tombstones = [];
    server.continuations.clear();
  }

  /** 同期の問い合わせ（`since` と、ヘッダーで送った継続トークン）。URL には `since` しか入れない。 */
  function syncQueries(): { since: number; continuation: string | null }[] {
    return server.requests
      .filter((r) => r.method === "GET" && r.path.startsWith("/api/v1/sync"))
      .map((r) => {
        const q = new URL(r.path, "http://localhost").searchParams;
        expect([...q.keys()]).toEqual(["since"]);
        return { since: Number(q.get("since")), continuation: r.headers[CONTINUATION_HEADER] ?? null };
      });
  }

  /** ほかの端末で完全削除され、その削除記録が保持期間を過ぎて消えた状態にする。 */
  async function expireDeletion(): Promise<VaultSession> {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    for (const t of ["a", "b", "c"]) await session.createItem(vaultId, payload(t));
    const gone = await session.createItem(vaultId, payload("gone"));
    server.purgeItem(vaultId, gone);
    purgeTombstones();
    server.pageSize = 1;
    server.requests = [];
    return session;
  }

  it("全件の取り直しの途中で 410 が来ても、最初から取り直して 1 回の同期で終え、続きは継続トークンで取る", async () => {
    const session = await expireDeletion();
    let fullSyncs = 0;
    let purged = false;
    server.beforeSync = (since) => {
      if (since === 0) fullSyncs += 1;
      else if (fullSyncs === 1 && !purged) {
        // 取り直しの 2 ページ目の前に、また掃除が走った。
        purged = true;
        purgeTombstones();
      }
    };
    await session.sync();
    expect(session.getSnapshot().items.map((i) => i.payload?.title).sort()).toEqual(["a", "b", "c"]);
    expect(session.getSnapshot().syncFailed).toBe(false);
    const queries = syncQueries();
    expect(queries.filter((q) => q.since === 0)).toHaveLength(2);
    // 続きのページは、位置とともに継続トークンを送る。
    const continued = queries.filter((q) => q.since > 0 && q.continuation !== null);
    expect(continued.length).toBeGreaterThan(1);
  });

  it("410 が続くときは、全件の取り直しを上限の回数で止め、エラーにする", async () => {
    const session = await expireDeletion();
    server.beforeSync = (since) => {
      if (since > 0) purgeTombstones();
    };
    await expect(session.sync()).rejects.toBeInstanceOf(UserError);
    expect(session.getSnapshot().syncFailed).toBe(true);
    expect(syncQueries().filter((q) => q.since === 0)).toHaveLength(MAX_FULL_RESYNCS);
  });

  it("ログアウトでサーバのセッションを失効させ、鍵を捨てる", async () => {
    const { session, api } = await signUp();
    await session.logout();
    expect(session.locked).toBe(true);
    expect(api.signedIn).toBe(false);
    expect(server.requests.some((r) => r.path.endsWith("/auth/logout"))).toBe(true);
  });

  it("登録の応答が失われても、同じ Secret Key で登録をやり直し、ログインできる", async () => {
    const api = new ApiClient();
    const secretKey = newSecretKey();
    server.failNext((_m, p) => p.endsWith("/auth/register"), "after");
    await expect(registerAccount(api, EMAIL, PASSWORD, secretKey)).rejects.toBeInstanceOf(TypeError);
    // 再試行は登録済み（409）になるが、手元の Secret Key でログインできる。
    await expect(registerAccount(api, EMAIL, PASSWORD, secretKey)).rejects.toMatchObject({ status: 409 });
    const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    expect(session.locked).toBe(false);
  });

  it("ロック前に送った同期の応答を捨て、ロック解除ではカーソル 0 から同期する", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("t"));

    const release = server.hold((_m, p) => p.endsWith("/sync"), true);
    const pending = session.sync();
    await vi.waitFor(() => expect(server.requests.filter((r) => r.path.includes("/sync")).length).toBeGreaterThan(0));
    session.lock();
    const unlocking = session.unlock(PASSWORD, secretKey);
    // ロック解除が鍵束を戻したあとに、ロック前の応答が届く。
    await vi.waitFor(() => expect(session.locked).toBe(false));
    release();
    await pending.catch(() => undefined);
    await unlocking;
    expect(session.getSnapshot().vaults).toHaveLength(1);
    expect(session.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["t"]);
  });

  it("ロック解除の途中でログアウトしたら、ロック解除を取り消して鍵束を捨てる", async () => {
    const { session, secretKey } = await signUp();
    session.lock();
    const unlocking = session.unlock(PASSWORD, secretKey);
    const loggingOut = session.logout();
    await expect(unlocking).rejects.toBeInstanceOf(UserError);
    await loggingOut;
    expect(session.locked).toBe(true);
    expect(session.getSnapshot().locked).toBe(true);
  });

  it("保存に成功したら、後続の同期が失敗しても成功として結果を反映する", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    const itemId = await session.createItem(vaultId, payload("t"));
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("t");
    expect(session.getSnapshot().syncFailed).toBe(true);
    expect(server.items.size).toBe(1);
    await session.sync();
    expect(session.getSnapshot().syncFailed).toBe(false);
  });

  it("同期の途中で保存しても、保存した結果を表示し、保存より前に作られた同期の応答で戻さない", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("t"));
    // ゴミ箱に入れたあとの同期が失敗し、手元のカーソルは進んでいない。
    server.failNext((_m, p) => p.endsWith("/sync"), "network");
    await session.trashItem(vaultId, itemId);
    expect(session.item(vaultId, itemId)!.server.deleted_at).not.toBeNull();

    // 同期の応答（ゴミ箱に入った状態）がサーバで作られてから、復元する。
    const release = server.hold((_m, p) => p.endsWith("/sync"), true);
    const before = server.requests.length;
    const pending = session.sync();
    await vi.waitFor(() => expect(server.requests.slice(before).some((r) => r.path.includes("/sync"))).toBe(true));
    const restoring = session.restoreItem(vaultId, itemId);
    // 保存の結果は、同期を待たずに表示される。
    await vi.waitFor(() => expect(session.item(vaultId, itemId)!.server.deleted_at).toBeNull());
    release();
    await pending;
    expect(session.item(vaultId, itemId)!.server.deleted_at).toBeNull();
    await restoring;
    expect(session.item(vaultId, itemId)!.server.deleted_at).toBeNull();
  });

  it("ログイン直後の初回同期に失敗したら、セッションを失効させて鍵束を捨てる", async () => {
    const api = new ApiClient();
    const secretKey = newSecretKey();
    await registerAccount(api, EMAIL, PASSWORD, secretKey);
    server.failNext((_m, p) => p.endsWith("/sync"), "server");
    await expect(VaultSession.login(api, EMAIL, PASSWORD, secretKey)).rejects.toBeDefined();
    expect(api.signedIn).toBe(false);
    expect(server.requests.some((r) => r.path.endsWith("/auth/logout"))).toBe(true);
  });

  it("Vault Key が開けなくなったら、その Vault の復号済みの内容を捨てる", async () => {
    const { session } = await signUp();
    const a = await session.createVault("a");
    const b = await session.createVault("b");
    const itemId = await session.createItem(a, payload("secret item"));
    const touched = await session.createItem(a, payload("touched item"));
    // 別の端末が a の Vault Key を差し替えた（この端末の Master Key では開けない値にする）。
    const vault = server.vaults.get(a)!;
    vault.wrapped_key = server.vaults.get(b)!.wrapped_key;
    vault.sync_cursor = ++server.seq;
    // 同じ同期で、暗号文はそのままで版だけ進んだアイテムも届く。
    server.bumpItem(a, touched);
    await session.sync();
    for (const id of [itemId, touched]) {
      const item = session.item(a, id);
      expect(item?.payload ?? null).toBeNull();
      expect(item?.index ?? "").toBe("");
    }
    expect(session.getSnapshot().vaults.find((v) => v.id === a)?.meta ?? null).toBeNull();
  });

  it("保存の応答が遅れているあいだに完全削除が同期されたら、遅れて届いた結果でアイテムを戻さない", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const itemId = await session.createItem(vaultId, payload("t"));
    // 更新はサーバで処理されるが、応答が遅れる。
    const release = server.hold((m) => m === "PUT", true);
    const saving = session.updateItem(vaultId, itemId, payload("t2"));
    await vi.waitFor(() => expect(server.requests.some((r) => r.method === "PUT")).toBe(true));
    // そのあいだに別の端末が完全削除し、この端末が同期で削除の記録を当てる。
    server.purgeItem(vaultId, itemId);
    await session.sync();
    expect(session.item(vaultId, itemId)).toBeUndefined();

    release();
    await saving;
    expect(session.item(vaultId, itemId)).toBeUndefined();
    await session.sync();
    expect(session.item(vaultId, itemId)).toBeUndefined();
  });
  it("Vault の名前を変えると、メタデータを暗号化し直して If-Match つきで送り、ほかの端末にも届く", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("開発");
    const before = server.vaults.get(vaultId)!.version;

    await session.renameVault(vaultId, "本番");
    const patch = server.requests.find((r) => r.method === "PATCH")!;
    expect(patch.headers["If-Match"]).toBe(`"${before}"`);
    expect(JSON.stringify(patch.body)).not.toContain("本番");
    expect(session.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["本番"]);

    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(other.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["本番"]);
  });

  it("高機密の印は作成と編集で付け外しでき、名前の変更では残り、ほかの端末にも届く", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("本番", { sensitive: true });
    const plain = await session.createVault("開発");
    const sensitive = () => new Map(session.getSnapshot().vaults.map((v) => [v.id, v.meta?.sensitive === true]));
    expect(sensitive()).toEqual(new Map([[vaultId, true], [plain, false]]));

    // 名前だけを変えても、印は残る
    await session.renameVault(vaultId, "本番 DB");
    expect(sensitive().get(vaultId)).toBe(true);
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(other.getSnapshot().vaults.find((v) => v.id === vaultId)?.meta).toEqual({
      name: "本番 DB",
      description: "",
      sensitive: true,
    });

    // 鍵のローテーションでメタデータを暗号化し直しても、印は残る
    await session.rotateVaultKey(vaultId);
    await other.sync();
    expect(other.getSnapshot().vaults.find((v) => v.id === vaultId)?.meta?.sensitive).toBe(true);

    // 印を外すと、メタデータに印を書かない（印を足す前の Vault と同じ形）
    await session.updateVault(vaultId, { sensitive: false });
    await other.sync();
    expect(other.getSnapshot().vaults.find((v) => v.id === vaultId)?.meta).toEqual({ name: "本番 DB", description: "" });
    // 印はサーバへの要求に平文で出ない
    expect(server.requests.some((r) => JSON.stringify(r.body ?? null).includes("sensitive"))).toBe(false);
  });

  it("名前の変更を始めたあとにほかの端末で Vault が変わっていたら、送らずに ConflictError にする", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("開発");
    const base = session.getSnapshot().vaults[0]!.server.version;
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.renameVault(vaultId, "ほかの端末");
    await session.sync();

    await expect(session.renameVault(vaultId, "本番", base)).rejects.toBeInstanceOf(ConflictError);
    expect(server.requests.filter((r) => r.method === "PATCH")).toHaveLength(1);
    expect(session.getSnapshot().vaults[0]!.meta?.name).toBe("ほかの端末");
  });

  it("名前の変更が 409 になったら、最新の内容を取り直して ConflictError にする", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("開発");
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.renameVault(vaultId, "ほかの端末");

    await expect(session.renameVault(vaultId, "本番")).rejects.toBeInstanceOf(ConflictError);
    expect(session.getSnapshot().vaults[0]!.meta?.name).toBe("ほかの端末");
  });

  it("Vault を削除すると、中のアイテムと Vault Key も手元から消え、ほかの端末にも削除が届く", async () => {
    const { session, secretKey } = await signUp();
    const keep = await session.createVault("残す");
    const vaultId = await session.createVault("消す");
    await session.createItem(vaultId, payload("a"));
    const trashed = await session.createItem(vaultId, payload("b"));
    await session.trashItem(vaultId, trashed);
    await session.createItem(keep, payload("c"));
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const vault = server.vaults.get(vaultId)!;

    await deleteVault(session, vaultId);
    const del = server.requests.find((r) => r.method === "DELETE" && !r.path.includes("/items"))!;
    expect(del.path).toBe(`/api/v1/vaults/${vaultId}?sync_cursor=${vault.sync_cursor}`);
    expect(del.headers["If-Match"]).toBe(`"${vault.version}"`);
    expect(session.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["残す"]);
    expect(session.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["c"]);
    expect(server.vaults.has(vaultId)).toBe(false);

    await other.sync();
    expect(other.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["残す"]);
    expect(other.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["c"]);
  });

  it("まだ同期していないアイテムがほかの端末で足されていたら、Vault を消さずに取り直して ConflictError にする", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.createItem(vaultId, payload("ほかの端末で足した"));

    await expect(deleteVault(session, vaultId)).rejects.toBeInstanceOf(ConflictError);
    expect(server.vaults.has(vaultId)).toBe(true);
    expect(session.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["ほかの端末で足した"]);

    // 取り直したあとなら消せる。
    await deleteVault(session, vaultId);
    expect(server.vaults.has(vaultId)).toBe(false);
  });

  it("ほかの端末ですでに消されていた Vault の削除は、同期で削除を取り込んで終える", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    server.removeVault(vaultId);

    await deleteVault(session, vaultId);
    expect(session.getSnapshot().vaults).toEqual([]);
  });
  it("Vault の削除に成功したら、後続の同期が失敗しても手元から消す", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("a"));
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");

    await deleteVault(session, vaultId);
    expect(session.getSnapshot().vaults).toEqual([]);
    expect(session.getSnapshot().items).toEqual([]);
    expect(session.getSnapshot().syncFailed).toBe(true);
  });
  it("Worker での復号を待つあいだにロックしたら、復号の結果を当てない", async () => {
    const { secretKey } = await signUp();
    // 復号の応答を止められる Worker のかわり（Worker は復号を終えているが、応答が届かない）。
    const inner = inProcessTransport();
    let gate: Promise<void> | null = null;
    const held = new Set<number>();
    let decryptRequested = () => undefined as void;
    const requested = new Promise<void>((r) => (decryptRequested = r));
    const client = new KeyringClient({
      post: (req, transfer) => {
        if (req.op === "decrypt_items" && gate) {
          held.add(req.id);
          decryptRequested();
        }
        inner.post(req, transfer);
      },
      onResponse: (h) =>
        inner.onResponse((res) => {
          if (held.has(res.id) && gate) void gate.then(() => h(res));
          else h(res);
        }),
      onFailure: () => undefined,
    });
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    const vaultId = await session.createVault("v");
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.sync();
    await other.createItem(vaultId, payload("ほかの端末"));

    let release = () => undefined as void;
    gate = new Promise<void>((r) => (release = r));
    const syncing = session.sync();
    await requested;
    session.lock();
    release();
    await syncing;
    expect(session.getSnapshot()).toMatchObject({ locked: true, vaults: [], items: [] });

    gate = null;
    await session.unlock(PASSWORD, secretKey);
    expect(session.getSnapshot().items.map((i) => i.payload?.title)).toEqual(["ほかの端末"]);
  });
  it("ほかの端末で Vault が削除されたら、Worker の鍵束からも Vault Key を捨てる", async () => {
    const { secretKey } = await signUp();
    const inner = inProcessTransport();
    const ops: string[] = [];
    const client = new KeyringClient({
      post: (req, transfer) => {
        ops.push(`${req.op}:${String(req.args[0])}`);
        inner.post(req, transfer);
      },
      onResponse: (h) => inner.onResponse(h),
      onFailure: () => undefined,
    });
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, "WebUI", client);
    const vaultId = await session.createVault("v");
    server.removeVault(vaultId);
    await session.sync();
    expect(session.getSnapshot().vaults).toEqual([]);
    expect(ops).toContain(`forget_vault:${vaultId}`);
  });
  it("名前の変更の結果で Vault のカーソルだけが進み、後続の同期が失敗しても、同期が追いついてから件数を出して削除する", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    await session.createItem(vaultId, payload("見ていたアイテム"));
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.createItem(vaultId, payload("まだ取り込んでいないアイテム"));
    // 名前の変更は通るが、その後の同期が失敗する。
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");
    await session.renameVault(vaultId, "新しい名前");
    expect(session.getSnapshot().items).toHaveLength(1);

    const target = await session.vaultDeletionTarget(vaultId);
    expect(target.itemCount).toBe(2);
    expect(target.syncCursor).toBe(server.vaults.get(vaultId)!.sync_cursor);
    await session.deleteVault(target);
    expect(server.vaults.has(vaultId)).toBe(false);
  });

  it("同期が追いつかなければ、削除の確認に進ませず、削除を送らない", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("v");
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.createItem(vaultId, payload("まだ取り込んでいないアイテム"));
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");
    await session.renameVault(vaultId, "新しい名前");
    for (let i = 0; i < 3; i++) server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");

    await expect(session.vaultDeletionTarget(vaultId)).rejects.toBeInstanceOf(UserError);
    expect(server.requests.some((r) => r.method === "DELETE")).toBe(false);
  });

  it("確認したあとにカーソルが巻き戻っていたら（ロック解除の途中など）、削除を送らない", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const target = await session.vaultDeletionTarget(vaultId);
    await expect(session.deleteVault({ ...target, syncCursor: target.syncCursor + 100 })).rejects.toBeInstanceOf(
      UserError,
    );
    expect(server.requests.some((r) => r.method === "DELETE")).toBe(false);
  });

  it("削除の応答を待つあいだに同じ ID の Vault が作り直されて同期されたら、新しい Vault と鍵を消さない", async () => {
    const { session } = await signUp();
    const vaultId = await session.createVault("v");
    const original = { ...server.vaults.get(vaultId)! };
    const target = await session.vaultDeletionTarget(vaultId);
    // サーバは削除するが、応答が遅れる。
    const release = server.hold((m, p) => m === "DELETE" && !p.includes("/items"), true);
    const deleting = session.deleteVault(target);
    await vi.waitFor(() => expect(server.vaults.has(vaultId)).toBe(false));
    // ほかの端末が同じ ID で作り直した（新しい世代）。この端末が先に同期する。
    const seq = ++server.seq;
    server.vaults.set(vaultId, { ...original, generation: seq, version: seq, sync_cursor: seq });
    await session.sync();
    expect(session.getSnapshot().vaults[0]?.server.generation).toBe(seq);

    release();
    await deleting;
    const vault = session.getSnapshot().vaults.find((v) => v.id === vaultId);
    expect(vault?.server.generation).toBe(seq);
    expect(vault?.meta?.name).toBe("v");
    // 鍵も残っているので、新しい Vault にアイテムを作れる。
    const itemId = await session.createItem(vaultId, payload("新しい Vault"));
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("新しい Vault");
  });
  it("削除の確認に出す名前は、同期が追いついたあとの、件数・版と同じ時点の名前にする", async () => {
    const { session, secretKey } = await signUp();
    const vaultId = await session.createVault("古い名前");
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");
    await session.renameVault(vaultId, "この端末の名前");
    // 同期が止まっているあいだに、ほかの端末が名前を変えた。
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.renameVault(vaultId, "ほかの端末の名前");

    const target = await session.vaultDeletionTarget(vaultId);
    expect(target.name).toBe("ほかの端末の名前");
    expect(target.version).toBe(server.vaults.get(vaultId)!.version);
  });
});

describe("describeAuthError", () => {
  it("登録を閉じたサーバの 403 を、登録を受け付けていないと伝える", () => {
    const err = new ApiError(403, { error: "registration_closed" });
    expect(describeAuthError(err)).toBe("このサーバはアカウントの登録を受け付けていません。");
  });
});

describe("checkSignupsOpen", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("応答が返らなければ、時間で切ってエラーにする", async () => {
    vi.useFakeTimers();
    let sent: AbortSignal | undefined;
    const api = {
      registrationParams: (signal?: AbortSignal) =>
        new Promise<never>((_, reject) => {
          sent = signal;
          signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        }),
    } as unknown as ApiClient;
    const check = checkSignupsOpen(api, { timeoutMs: 1000 });
    const assertion = expect(check).rejects.toThrow(UserError);
    await vi.advanceTimersByTimeAsync(1000);
    await assertion;
    expect(sent?.aborted).toBe(true);
    expect(describeAuthError(await check.catch((e: unknown) => e))).toContain("応答がありません");
  });

  it("古いサーバ（404）は登録できるものとして扱い、閉じたサーバ（403）は投げる", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(JSON.stringify({ error: "not_found" }), { status: 404 })));
    const api = new ApiClient();
    await expect(checkSignupsOpen(api)).resolves.toBeNull();
    // 登録も、古いサーバでは第 2 段なしで進める（事前の確かめと同じ扱い）。
    await expect(api.registrationParams()).resolves.toBeNull();
    vi.unstubAllGlobals();
    const closed = {
      registrationParams: () => Promise.reject(new ApiError(403, { error: "registration_closed" })),
    } as unknown as ApiClient;
    await expect(checkSignupsOpen(closed)).rejects.toMatchObject({ status: 403, code: "registration_closed" });
  });
});

describe("registrationParams の応答の形", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("200 でも目標が入っていなければ、登録できると確かめられたとみなさない", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response("<html>maintenance</html>", { status: 200 })));
    const err = await checkSignupsOpen(new ApiClient()).catch((e: unknown) => e);
    expect(describeAuthError(err)).toContain("想定しない応答");
  });

  it("明示の null は第 2 段なし", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(JSON.stringify({ master_kdf_target: null }), { status: 200 })));
    await expect(new ApiClient().registrationParams()).resolves.toBeNull();
  });
});
