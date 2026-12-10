-- パスキーの PRF で開く（ADR 0017 の 2・4・6、#168 の段取り 6）。
--
-- - `webauthn_credentials.prf_wrapped_account_key`：PRF Wrap Key で Account Key を包んだエンベロープ。
--   NULL なら、そのパスキーでの PRF の解錠は無効
-- - `webauthn_credentials.prf_account_key_id`：包んだ Account Key の ID（作り直したあとの古いラップを
--   見分ける）。`prf_enabled_at` は有効にした時刻。3 つはそろって NULL か、そろって値がある
-- - `sessions.login_method`：`auth_key`（Auth Key で始めた）か `passkey_prf`（PRF のパスキーだけで
--   始めた）。パスキーだけで始めたセッションでは、認証の設定を変える操作に Auth Key も求める
-- - `sessions.login_credential_id`：そのセッションを始めるときに確かめたパスキー（`webauthn_credentials.id`）。
--   パスキーを消したら、そのパスキーで始めたセッションを失効させる。外部キーにしないのは、行を消す前に
--   同じトランザクションで失効させるため（`ON DELETE SET NULL` だと、失効させる前に手がかりが消える）
-- - `pending_logins.approved_credential_id`：承認の画面で確かめたパスキー。ポーリングでトークンを出す
--   ときに、まだあるかを照らし直す（ADR 0017 の 6）

ALTER TABLE webauthn_credentials ADD COLUMN prf_wrapped_account_key TEXT;
ALTER TABLE webauthn_credentials ADD COLUMN prf_account_key_id TEXT;
ALTER TABLE webauthn_credentials ADD COLUMN prf_enabled_at INTEGER
    CHECK (
        (prf_wrapped_account_key IS NULL AND prf_account_key_id IS NULL AND prf_enabled_at IS NULL)
        OR (prf_wrapped_account_key IS NOT NULL AND prf_account_key_id IS NOT NULL
            AND prf_enabled_at IS NOT NULL)
    );

ALTER TABLE sessions ADD COLUMN login_method TEXT NOT NULL DEFAULT 'auth_key'
    CHECK (login_method IN ('auth_key', 'passkey_prf'));
ALTER TABLE sessions ADD COLUMN login_credential_id INTEGER;
CREATE INDEX sessions_login_credential ON sessions (login_credential_id)
    WHERE login_credential_id IS NOT NULL;

ALTER TABLE pending_logins ADD COLUMN approved_credential_id INTEGER;

-- PRF を有効にする操作の challenge（`purpose = prf_enable`）を置けるよう、用途の CHECK を広げる。
-- SQLite は列の CHECK を変えられないので、作り直す（ほかのテーブルから参照されていない）。
CREATE TABLE webauthn_challenges_new (
    id         TEXT PRIMARY KEY NOT NULL,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('register', 'step_up', 'prf_enable')),
    state      TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
INSERT INTO webauthn_challenges_new (id, user_id, session_id, purpose, state, expires_at)
    SELECT id, user_id, session_id, purpose, state, expires_at FROM webauthn_challenges;
DROP TABLE webauthn_challenges;
ALTER TABLE webauthn_challenges_new RENAME TO webauthn_challenges;
CREATE INDEX webauthn_challenges_expires ON webauthn_challenges (expires_at);

-- PRF の解錠のログインの challenge（ADR 0017 の 4）。認証の前に作るので、アカウントにもセッションにも
-- 結び付かない。1 回使ったら、トークンを出すのと同じトランザクションで消す。切れたものは定期処理で消す。
CREATE TABLE passkey_unlock_challenges (
    id         TEXT PRIMARY KEY NOT NULL,
    state      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX passkey_unlock_challenges_expires ON passkey_unlock_challenges (expires_at);
