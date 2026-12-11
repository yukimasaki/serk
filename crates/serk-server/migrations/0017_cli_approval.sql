-- CLI のブラウザ承認で発行したセッション（ADR 0021）。旧版のサーバは新しい kind を認証に使わない。
CREATE TEMP TABLE cli_approval_migration_refresh AS SELECT * FROM used_refresh_tokens;
CREATE TEMP TABLE cli_approval_migration_sync AS SELECT * FROM sync_continuations;
CREATE TEMP TABLE cli_approval_migration_scopes AS SELECT * FROM session_vault_scopes;
CREATE TEMP TABLE cli_approval_migration_challenges AS SELECT * FROM webauthn_challenges;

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
        CHECK (login_method IN ('auth_key', 'passkey_prf', 'recovery_key', 'cli_approval')),
    login_credential_id INTEGER,
    revoked_reason TEXT CHECK (revoked_reason IN ('recovery', 'password_changed')),
    CHECK ((kind = 'cli_approval') = (login_method = 'cli_approval')),
    CHECK (kind <> 'cli_approval' OR login_credential_id IS NOT NULL)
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

INSERT INTO used_refresh_tokens SELECT * FROM cli_approval_migration_refresh;
INSERT INTO sync_continuations SELECT * FROM cli_approval_migration_sync;
INSERT INTO session_vault_scopes SELECT * FROM cli_approval_migration_scopes;
INSERT INTO webauthn_challenges SELECT * FROM cli_approval_migration_challenges;
DROP TABLE cli_approval_migration_refresh;
DROP TABLE cli_approval_migration_sync;
DROP TABLE cli_approval_migration_scopes;
DROP TABLE cli_approval_migration_challenges;

-- 承認前はアカウントを持たない。コード・問い合わせ用の秘密・承認用トークンはハッシュだけを保存する。
CREATE TABLE cli_approval_requests (
    id TEXT PRIMARY KEY NOT NULL,
    poll_secret_hash BLOB NOT NULL,
    user_code_hash BLOB NOT NULL UNIQUE,
    expected_email_hash BLOB NOT NULL,
    device_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_poll_at INTEGER,
    approval_token_hash BLOB UNIQUE,
    challenge_state TEXT,
    challenge_expires_at INTEGER,
    user_id INTEGER REFERENCES users (id) ON DELETE CASCADE,
    credential_id INTEGER,
    auth_epoch INTEGER,
    CHECK ((user_id IS NULL) = (credential_id IS NULL)),
    CHECK ((user_id IS NULL) = (auth_epoch IS NULL))
);
CREATE INDEX cli_approval_requests_expires ON cli_approval_requests (expires_at);
CREATE INDEX cli_approval_requests_user ON cli_approval_requests (user_id) WHERE user_id IS NOT NULL;
