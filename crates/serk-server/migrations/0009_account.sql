-- アカウントの基本機能の土台（ADR 0016 の 2・3-3、#155）。
--
-- - `users.public_id`：アカウントを外に示す 16 バイトの ID（`GET /account` の `account_id`）。登録で
--   乱数を入れ、変えない。整数の `users.id` は外に出さない。この migration の前からある行には、
--   起動のときにサーバの秘密と行の `id`・`created_at`・`kdf_salt` から HMAC-SHA256 で決まる値を
--   入れる（`db::backfill_public_ids`）。この migration の前のバックアップを戻してかけ直しても、
--   同じアカウントに同じ値が付く。SQL では HMAC を計算できないので、ここでは列だけを足す
-- - `users.auth_epoch`：認証の鍵の世代。パスワードを変えるたびに 1 増やす。Auth Key を照らしたあとの
--   書き込み（セッションの発行、保留中のログインの作成と受け取り、最初のパスキーの登録の確定、
--   パスワードの変更）で、照らしたときの値のままかを確かめる（ADR 0016 の 2-3）
-- - `pending_logins.auth_epoch`：保留中のログインを作ったときの `users.auth_epoch`
-- - `master_kdf_staged_vaults.purpose`：預けたラップの用途（`kdf` は第 2 段の切り替え、`password` は
--   パスワードの変更。ADR 0016 の 2-4）。主キーを (`user_id`, `purpose`, `vault_id`) にする
--
-- 登録で使った最大の `users.id` は `server_settings` に記録する（消したアカウントの `id` を使い
-- 直さない。ADR 0016 の 2-3）。記録が無ければ、今ある行の最大の `id` から始める（`auth::register`）。

ALTER TABLE users ADD COLUMN public_id BLOB;
CREATE UNIQUE INDEX users_public_id ON users (public_id) WHERE public_id IS NOT NULL;

ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;

ALTER TABLE pending_logins ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;

-- SQLite は主キーを変えられないので、作り直して写す。今ある行は第 2 段の切り替えのもの。
CREATE TABLE master_kdf_staged_vaults_new (
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose         TEXT NOT NULL CHECK (purpose IN ('kdf', 'password')),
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
    PRIMARY KEY (user_id, purpose, vault_id),
    FOREIGN KEY (user_id, vault_id) REFERENCES vaults (user_id, id) ON DELETE CASCADE
);
INSERT INTO master_kdf_staged_vaults_new
    (user_id, purpose, vault_id, master_kdf_salt, master_kdf_memory_kib, master_kdf_iterations,
     master_kdf_parallelism, key_epoch, generation, version, wrapped_key, created_at)
SELECT user_id, 'kdf', vault_id, master_kdf_salt, master_kdf_memory_kib, master_kdf_iterations,
       master_kdf_parallelism, key_epoch, generation, version, wrapped_key, created_at
FROM master_kdf_staged_vaults;
DROP TABLE master_kdf_staged_vaults;
ALTER TABLE master_kdf_staged_vaults_new RENAME TO master_kdf_staged_vaults;
CREATE INDEX master_kdf_staged_vaults_created_at ON master_kdf_staged_vaults (created_at);
