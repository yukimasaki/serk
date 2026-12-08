-- serk-server の初期スキーマ（ADR 0007 / 0008 / 0009）。
--
-- サーバは暗号文と同期メタデータだけを持つ。平文・Master Key・Auth Key の生値は保存しない。
-- 時刻はすべて UNIX エポックからのミリ秒（INTEGER）。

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
    -- ローテーション済みのリフレッシュトークン。再提示されたら盗用とみなしてセッションを失効させる
    prev_refresh_token_hash BLOB UNIQUE,
    refresh_expires_at      INTEGER NOT NULL,
    created_at              INTEGER NOT NULL,
    last_used_at            INTEGER NOT NULL,
    revoked_at              INTEGER
);
CREATE INDEX sessions_user_id ON sessions (user_id);

-- Vault の ID はクライアントが決める（AAD に含めるため）。ユーザーごとに一意。
CREATE TABLE vaults (
    pk                 INTEGER PRIMARY KEY,
    user_id            INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    id                 TEXT NOT NULL,
    encrypted_metadata TEXT NOT NULL,
    wrapped_key        TEXT NOT NULL,
    version            INTEGER NOT NULL,
    -- Vault 自身の最終変更の sync_seq
    change_seq         INTEGER NOT NULL,
    -- Vault とその中のアイテムの最終変更の sync_seq
    sync_cursor        INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (user_id, id)
);
CREATE INDEX vaults_user_change ON vaults (user_id, change_seq);

CREATE TABLE items (
    pk                INTEGER PRIMARY KEY,
    vault_pk          INTEGER NOT NULL REFERENCES vaults (pk) ON DELETE CASCADE,
    id                TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    version           INTEGER NOT NULL,
    change_seq        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    deleted_at        INTEGER,
    UNIQUE (vault_pk, id)
);
CREATE INDEX items_vault_change ON items (vault_pk, change_seq);

-- 更新前の暗号文のスナップショット（ADR 0008）。revision_number は更新前の version。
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
