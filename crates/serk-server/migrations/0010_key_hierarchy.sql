-- 鍵の階層の版 2（ADR 0017 の 1、#168）。
--
-- - `users.key_hierarchy`：鍵の階層の版。1 は Master Key が Vault Key を直接ラップする今の形、2 は
--   Account Key を挟む形。既存の行は 1
-- - `users.account_key_id`：Account Key の ID（クライアントが作る 16 バイトの乱数の小文字の 16 進）。
--   Master Key のラップの AAD の `item_id` に入る。版 1 なら NULL
-- - `users.wrapped_account_key`：Master Key で包んだ Account Key（エンベロープ）。版 1 なら NULL
-- - `vault_rotations.account_key_id`：版 2 で始めたローテーションの、新しい Vault Key のラップに使った
--   Account Key の ID。確定のとき、今の Account Key と照らす（版 2 では Master Key の世代では照らさない）。
--   版 1 で始めたものは NULL
-- - `master_kdf_staged_vaults`：用途に `key_hierarchy`（版 2 への切り替え）を足し、`attempt_id` を主キーに
--   入れる。版 2 への切り替えは端末ごとに別の Account Key を作るので、用途と世代だけでは預けたラップを
--   見分けられない（ADR 0017 の 1）。第 2 段の切り替えとパスワードの変更では空文字列

ALTER TABLE users ADD COLUMN key_hierarchy INTEGER NOT NULL DEFAULT 1
    CHECK (key_hierarchy IN (1, 2));
ALTER TABLE users ADD COLUMN account_key_id TEXT;
ALTER TABLE users ADD COLUMN wrapped_account_key TEXT;

ALTER TABLE vault_rotations ADD COLUMN account_key_id TEXT;

-- SQLite は主キーと CHECK を変えられないので、作り直して写す。
CREATE TABLE master_kdf_staged_vaults_new (
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose         TEXT NOT NULL CHECK (purpose IN ('kdf', 'password', 'key_hierarchy')),
    attempt_id      TEXT NOT NULL DEFAULT '',
    vault_id        TEXT NOT NULL,
    master_kdf_salt BLOB NOT NULL,
    master_kdf_memory_kib  INTEGER NOT NULL,
    master_kdf_iterations  INTEGER NOT NULL,
    master_kdf_parallelism INTEGER NOT NULL,
    key_epoch       INTEGER NOT NULL,
    generation      INTEGER NOT NULL,
    version         INTEGER NOT NULL,
    wrapped_key     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, purpose, attempt_id, vault_id),
    FOREIGN KEY (user_id, vault_id) REFERENCES vaults (user_id, id) ON DELETE CASCADE
);
INSERT INTO master_kdf_staged_vaults_new
    (user_id, purpose, attempt_id, vault_id, master_kdf_salt, master_kdf_memory_kib,
     master_kdf_iterations, master_kdf_parallelism, key_epoch, generation, version, wrapped_key,
     created_at)
SELECT user_id, purpose, '', vault_id, master_kdf_salt, master_kdf_memory_kib,
       master_kdf_iterations, master_kdf_parallelism, key_epoch, generation, version, wrapped_key,
       created_at
FROM master_kdf_staged_vaults;
DROP TABLE master_kdf_staged_vaults;
ALTER TABLE master_kdf_staged_vaults_new RENAME TO master_kdf_staged_vaults;
CREATE INDEX master_kdf_staged_vaults_created_at ON master_kdf_staged_vaults (created_at);
