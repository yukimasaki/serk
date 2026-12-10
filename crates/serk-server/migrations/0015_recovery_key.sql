-- 復旧キー（ADR 0018）。秘密の値は検証子と試みのシークレットのハッシュだけを持つ。
ALTER TABLE users ADD COLUMN recovery_wrapped_account_key TEXT;
ALTER TABLE users ADD COLUMN recovery_key_id TEXT;
ALTER TABLE users ADD COLUMN recovery_account_key_id TEXT;
ALTER TABLE users ADD COLUMN recovery_verifier BLOB;
ALTER TABLE users ADD COLUMN recovery_created_at INTEGER;
ALTER TABLE users ADD COLUMN recovery_used_at INTEGER;
ALTER TABLE users ADD COLUMN recovery_used_device TEXT;
ALTER TABLE users ADD COLUMN recovery_pending_wrapped_account_key TEXT;
ALTER TABLE users ADD COLUMN recovery_pending_key_id TEXT;
ALTER TABLE users ADD COLUMN recovery_pending_account_key_id TEXT;
ALTER TABLE users ADD COLUMN recovery_pending_verifier BLOB;
ALTER TABLE users ADD COLUMN recovery_pending_expires_at INTEGER;

CREATE TABLE recovery_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,
    secret_hash BLOB NOT NULL,
    recovery_key_id TEXT NOT NULL,
    account_key_id TEXT NOT NULL,
    auth_epoch INTEGER NOT NULL,
    second_factor_required INTEGER NOT NULL CHECK (second_factor_required IN (0, 1)),
    second_factor_passed_at INTEGER,
    used_recovery_code_hash BLOB,
    credential_id INTEGER,
    inline_state TEXT,
    device_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX recovery_attempts_expires_at ON recovery_attempts (expires_at);

CREATE TRIGGER recovery_on_first_passkey AFTER INSERT ON webauthn_credentials
WHEN (SELECT count(*) FROM webauthn_credentials WHERE user_id = NEW.user_id) = 1
BEGIN
    DELETE FROM recovery_attempts WHERE user_id = NEW.user_id;
END;

CREATE TRIGGER recovery_on_passkey_removal AFTER DELETE ON webauthn_credentials
BEGIN
    DELETE FROM recovery_attempts
    WHERE user_id = OLD.user_id
      AND (credential_id = OLD.id
           OR NOT EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = OLD.user_id));
END;

-- login_method の CHECK を広げるために親テーブルを作り直す。外部キーを有効にしたまま
-- 実行するので、DROP の cascade の前に子テーブルの行を退避し、同じトランザクションで戻す。
CREATE TEMP TABLE recovery_migration_refresh AS SELECT * FROM used_refresh_tokens;
CREATE TEMP TABLE recovery_migration_sync AS SELECT * FROM sync_continuations;
CREATE TEMP TABLE recovery_migration_scopes AS SELECT * FROM session_vault_scopes;
CREATE TEMP TABLE recovery_migration_challenges AS SELECT * FROM webauthn_challenges;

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
    kind TEXT NOT NULL DEFAULT 'full' CHECK (kind IN ('full', 'extension')),
    second_factor_at INTEGER,
    login_method TEXT NOT NULL DEFAULT 'auth_key'
        CHECK (login_method IN ('auth_key', 'passkey_prf', 'recovery_key')),
    login_credential_id INTEGER,
    revoked_reason TEXT CHECK (revoked_reason IN ('recovery', 'password_changed'))
);
INSERT INTO sessions_new
    (id, user_id, device_name, access_token_hash, access_expires_at, refresh_token_hash,
     refresh_expires_at, created_at, last_used_at, revoked_at, kind, second_factor_at,
     login_method, login_credential_id)
SELECT id, user_id, device_name, access_token_hash, access_expires_at, refresh_token_hash,
       refresh_expires_at, created_at, last_used_at, revoked_at, kind, second_factor_at,
       login_method, login_credential_id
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

INSERT INTO used_refresh_tokens SELECT * FROM recovery_migration_refresh;
INSERT INTO sync_continuations SELECT * FROM recovery_migration_sync;
INSERT INTO session_vault_scopes SELECT * FROM recovery_migration_scopes;
INSERT INTO webauthn_challenges SELECT * FROM recovery_migration_challenges;
DROP TABLE recovery_migration_refresh;
DROP TABLE recovery_migration_sync;
DROP TABLE recovery_migration_scopes;
DROP TABLE recovery_migration_challenges;
