-- 拡張へのログインと範囲の変更を、パスキーの承認で行う（ADR 0014 の 9-4）。旧版のサーバは新しい kind を認証に使わない。
-- login_method の CHECK を広げるために親テーブルを作り直す。外部キーを有効にしたまま
-- 実行するので、DROP の cascade の前に子テーブルの行を退避し、同じトランザクションで戻す。
-- sessions を REFERENCES するテーブルは、0017 と同じ 4 つ（used_refresh_tokens・
-- sync_continuations・session_vault_scopes・webauthn_challenges。0018〜0020 では増えていない）。
CREATE TEMP TABLE extension_approval_migration_refresh AS SELECT * FROM used_refresh_tokens;
CREATE TEMP TABLE extension_approval_migration_sync AS SELECT * FROM sync_continuations;
CREATE TEMP TABLE extension_approval_migration_scopes AS SELECT * FROM session_vault_scopes;
CREATE TEMP TABLE extension_approval_migration_challenges AS SELECT * FROM webauthn_challenges;

CREATE TABLE sessions_new (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_name TEXT NOT NULL DEFAULT '',
    access_token_hash BLOB NOT NULL UNIQUE,
    access_expires_at INTEGER NOT NULL,
    refresh_token_hash BLOB NOT NULL UNIQUE,
    refresh_expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    revoked_at INTEGER,
    kind TEXT NOT NULL DEFAULT 'full' CHECK (kind IN ('full', 'extension', 'cli_approval')),
    second_factor_at INTEGER,
    login_method TEXT NOT NULL DEFAULT 'auth_key'
        CHECK (login_method IN ('auth_key', 'passkey_prf', 'recovery_key', 'cli_approval', 'extension_approval')),
    login_credential_id INTEGER,
    revoked_reason TEXT CHECK (revoked_reason IN ('recovery', 'password_changed')),
    CHECK ((kind = 'cli_approval') = (login_method = 'cli_approval')),
    CHECK (kind <> 'cli_approval' OR login_credential_id IS NOT NULL),
    CHECK (login_method <> 'extension_approval' OR (kind = 'extension' AND login_credential_id IS NOT NULL))
);
INSERT INTO sessions_new
    (id, user_id, device_name, access_token_hash, access_expires_at, refresh_token_hash,
     refresh_expires_at, created_at, last_used_at, revoked_at, kind, second_factor_at,
     login_method, login_credential_id, revoked_reason)
SELECT id, user_id, device_name, access_token_hash, access_expires_at, refresh_token_hash,
       refresh_expires_at, created_at, last_used_at, revoked_at, kind, second_factor_at,
       login_method, login_credential_id, revoked_reason
FROM sessions;
DROP TABLE sessions;
ALTER TABLE sessions_new RENAME TO sessions;
CREATE INDEX sessions_user_id ON sessions (user_id);
CREATE INDEX sessions_login_credential ON sessions (login_credential_id)
    WHERE login_credential_id IS NOT NULL;
CREATE TRIGGER sessions_require_second_factor
BEFORE INSERT ON sessions
WHEN NEW.kind = 'full' AND NEW.second_factor_at IS NULL
     AND EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = NEW.user_id)
BEGIN
    SELECT RAISE(ABORT, 'second_factor_required');
END;

INSERT INTO used_refresh_tokens SELECT * FROM extension_approval_migration_refresh;
INSERT INTO sync_continuations SELECT * FROM extension_approval_migration_sync;
INSERT INTO session_vault_scopes SELECT * FROM extension_approval_migration_scopes;
INSERT INTO webauthn_challenges SELECT * FROM extension_approval_migration_challenges;
DROP TABLE extension_approval_migration_refresh;
DROP TABLE extension_approval_migration_sync;
DROP TABLE extension_approval_migration_scopes;
DROP TABLE extension_approval_migration_challenges;

-- 拡張のログイン・範囲変更の承認の要求。承認前はアカウントを持たない。コード・問い合わせ用の
-- 秘密・承認用トークンはハッシュだけを保存する。承認のあとのパスキーは（user_id, credential_id）で、
-- 発行したセッションは issued_session_id で覚え、パスキーを消したらセッションも失効させる（ADR 0017 の 4）。
-- 発行した時刻は issued_at に別に残す（セッションが消えて issued_session_id が NULL になっても、
-- 1 回限りの発行を崩さないため）。
CREATE TABLE extension_approval_requests (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('login', 'scope_change')),
    poll_secret_hash BLOB NOT NULL,
    user_code_hash BLOB NOT NULL UNIQUE,
    expected_email_hash BLOB,
    device_name TEXT NOT NULL,
    extension_id TEXT NOT NULL,
    requested_vault_ids TEXT NOT NULL,
    source_session_id TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    source_credential_id INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_poll_at INTEGER,
    approval_token_hash BLOB UNIQUE,
    challenge_state TEXT,
    challenge_expires_at INTEGER,
    user_id INTEGER REFERENCES users (id) ON DELETE CASCADE,
    credential_id INTEGER,
    auth_epoch INTEGER,
    issued_session_id TEXT REFERENCES sessions (id) ON DELETE SET NULL,
    issued_at INTEGER,
    missing_vault_ids TEXT,
    CHECK (kind <> 'login' OR (expected_email_hash IS NOT NULL AND source_session_id IS NULL)),
    CHECK (kind <> 'scope_change' OR (source_session_id IS NOT NULL AND expected_email_hash IS NULL)),
    CHECK ((user_id IS NULL) = (credential_id IS NULL)),
    CHECK ((user_id IS NULL) = (auth_epoch IS NULL))
);
CREATE INDEX extension_approval_requests_expires ON extension_approval_requests (expires_at);
CREATE INDEX extension_approval_requests_user ON extension_approval_requests (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX extension_approval_requests_issued ON extension_approval_requests (issued_session_id) WHERE issued_session_id IS NOT NULL;
