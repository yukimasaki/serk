-- serk-server の初期スキーマ（ADR 0007 / 0008 / 0009）。
--
-- サーバは暗号文と同期メタデータだけを持つ。平文・Master Key・Auth Key の生値は保存しない。
-- 時刻はすべて UNIX エポックからのミリ秒（INTEGER）。
--
-- Vault とアイテムの `version`（ETag）には、変更したときのユーザー単位の同期カウンタ
-- （`users.sync_seq`）の値を入れる。カウンタは減らないので、同じ ID で作り直しても
-- 以前の ETag と重ならない。

-- サーバ固有の設定（存在しないアカウント向けのダミー KDF ソルトを作る秘密など）。
CREATE TABLE server_settings (
    key   TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
);

CREATE TABLE users (
    id                   INTEGER PRIMARY KEY,
    email                TEXT NOT NULL UNIQUE,
    -- クライアント側の Argon2id パラメータ（ログイン前に返す。秘密ではない）
    kdf_memory_kib       INTEGER NOT NULL,
    kdf_iterations       INTEGER NOT NULL,
    kdf_parallelism      INTEGER NOT NULL,
    kdf_salt             BLOB NOT NULL,
    -- Auth Key にサーバ側 Argon2id（固有ソルト）を適用した検証子
    verifier             BLOB NOT NULL,
    verifier_salt        BLOB NOT NULL,
    verifier_memory_kib  INTEGER NOT NULL,
    verifier_iterations  INTEGER NOT NULL,
    verifier_parallelism INTEGER NOT NULL,
    -- 差分同期の単調増加カウンタ（ユーザー単位）
    sync_seq             INTEGER NOT NULL DEFAULT 0,
    created_at           INTEGER NOT NULL
);

-- 端末ごとのセッション。トークンは SHA-256 のハッシュだけを持つ。
CREATE TABLE sessions (
    id                      TEXT PRIMARY KEY NOT NULL,
    user_id                 INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_name             TEXT NOT NULL DEFAULT '',
    access_token_hash       BLOB NOT NULL UNIQUE,
    access_expires_at       INTEGER NOT NULL,
    refresh_token_hash      BLOB NOT NULL UNIQUE,
    refresh_expires_at      INTEGER NOT NULL,
    created_at              INTEGER NOT NULL,
    last_used_at            INTEGER NOT NULL,
    revoked_at              INTEGER
);
CREATE INDEX sessions_user_id ON sessions (user_id);

-- ローテーション済みのリフレッシュトークン。有効期限までのあいだに再提示されたら、
-- 盗用とみなしてセッションを失効させる。
CREATE TABLE used_refresh_tokens (
    token_hash BLOB PRIMARY KEY NOT NULL,
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE INDEX used_refresh_tokens_expires ON used_refresh_tokens (expires_at);

-- Vault の ID はクライアントが決める（AAD に含めるため）。ユーザーごとに一意。
CREATE TABLE vaults (
    pk                 INTEGER PRIMARY KEY,
    user_id            INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    id                 TEXT NOT NULL,
    encrypted_metadata TEXT NOT NULL,
    wrapped_key        TEXT NOT NULL,
    -- 作成したときの sync_seq。変わらない。同じ ID で作り直した Vault（別の Vault Key）と
    -- 見分けるため、アイテムの作成で照合する
    generation         INTEGER NOT NULL,
    -- Vault 自身（メタデータ・ラップ済み鍵）の最終変更の sync_seq
    version            INTEGER NOT NULL,
    -- Vault とその中のアイテムの最終変更の sync_seq（Vault の削除はこの値で照合する）
    sync_cursor        INTEGER NOT NULL,
    -- encrypted_metadata と wrapped_key のバイト数の合計（差分同期のページ分けに使う）
    data_bytes         INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (user_id, id)
);
-- 差分同期のページ境界を、表を引かずに索引だけで決めるため、大きさも索引に含める。
CREATE INDEX vaults_user_cursor ON vaults (user_id, sync_cursor, data_bytes);
CREATE INDEX vaults_user_generation ON vaults (user_id, generation, data_bytes);

CREATE TABLE items (
    pk                INTEGER PRIMARY KEY,
    vault_pk          INTEGER NOT NULL REFERENCES vaults (pk) ON DELETE CASCADE,
    -- Vault の持ち主（vaults.user_id と同じ）。差分同期でユーザー単位に変更番号順で読むため
    user_id           INTEGER NOT NULL,
    id                TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    -- encrypted_payload のバイト数（ページ分けに使う）
    payload_bytes     INTEGER NOT NULL,
    -- 最終変更の sync_seq
    version           INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    deleted_at        INTEGER,
    UNIQUE (vault_pk, id)
);
-- 一覧（Vault 単位）と差分同期（ユーザー単位）のページ境界を、索引だけで決めるための索引。
CREATE INDEX items_vault_version ON items (vault_pk, version, deleted_at, payload_bytes);
CREATE INDEX items_user_version ON items (user_id, version, payload_bytes);
CREATE INDEX items_deleted_at ON items (deleted_at) WHERE deleted_at IS NOT NULL;

-- 更新前の中身のスナップショット（ADR 0008）。revision_number は更新前の version。
-- 暗号文はクライアントが record_kind = item_revision と revision_number を AAD に含めて作る。
CREATE TABLE item_revisions (
    pk                INTEGER PRIMARY KEY,
    item_pk           INTEGER NOT NULL REFERENCES items (pk) ON DELETE CASCADE,
    revision_number   INTEGER NOT NULL,
    encrypted_payload TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    UNIQUE (item_pk, revision_number)
);

-- 完全削除した Vault / Item の記録。差分同期でクライアントに消したことを伝える。
CREATE TABLE tombstones (
    pk         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    vault_id   TEXT NOT NULL,
    -- NULL なら Vault ごと消した
    item_id    TEXT,
    change_seq INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL
);
CREATE INDEX tombstones_user_change ON tombstones (user_id, change_seq);
