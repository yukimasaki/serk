-- パスキー（WebAuthn）による 2 つ目の要素（ADR 0015、#154）。
--
-- パスキーを 1 つ以上登録したアカウントだけに、ログインで 2 つ目の要素を求める。パスキーは認証だけに
-- 使い、鍵の導出には関わらない（ゼロ知識の境界は変えない）。

-- WebAuthn のユーザーハンドル（認証器に入る、アカウントを指す値）。メールアドレスや行の ID を
-- 認証器に入れないよう、アカウントごとに乱数で作る。最初のパスキーの登録で入れる。
ALTER TABLE users ADD COLUMN webauthn_user_handle BLOB;
CREATE UNIQUE INDEX users_webauthn_user_handle ON users (webauthn_user_handle)
    WHERE webauthn_user_handle IS NOT NULL;

-- 登録したパスキー。`passkey` は webauthn-rs の記録（公開鍵、署名の回数、バックアップのフラグ）の
-- JSON。秘密の値は入らない。`name` は利用者が付けた名前で、平文で持つ（`sessions.device_name` と同じ）。
-- `id` は API に返す。消したパスキーの ID を新しいパスキーに使い回さないよう、AUTOINCREMENT にする
-- （古い一覧を開いたままのタブが、消したパスキーの ID で別のパスキーを変えないように）。
CREATE TABLE webauthn_credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    passkey       TEXT NOT NULL,
    name          TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (user_id);

-- 復旧コード（ADR 0015 の 5）。アカウントの ID を前に付けた SHA-256 だけを持つ。使ったら消す。
CREATE TABLE recovery_codes (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- 2 つ目の要素（パスキー・復旧コード）の失敗の回数（ADR 0015 の 4）。同じ DB を複数のプロセスで
-- 使っても、起動し直しても、アカウントごとの上限を保つため DB で持つ。
CREATE TABLE second_factor_failures (
    user_id         INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    failures        INTEGER NOT NULL,
    last_failure_at INTEGER NOT NULL,
    locked_until    INTEGER
);

-- 登録と step-up の challenge の状態（webauthn-rs の状態の JSON）。複数のプロセスで動かしても
-- どのプロセスでも検証できるよう、DB に置く。1 回使ったら消し、切れたものは定期処理で消す。
-- セッションと用途ごとに 1 件だけ持ち、新しく始めたら古いものを消す。
-- `session_id` は challenge を始めたセッションで、ほかのセッションからは使えない。
CREATE TABLE webauthn_challenges (
    id         TEXT PRIMARY KEY NOT NULL,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('register', 'step_up')),
    state      TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX webauthn_challenges_expires ON webauthn_challenges (expires_at);

-- 保留中のログイン（ADR 0015 の 2・3）。Auth Key が合ったパスキーのあるアカウントのログインで作り、
-- 2 つ目の要素を通ったらセッションを作って消す。`poll_secret_hash` はログインした端末だけが持つ秘密の
-- SHA-256、`user_code_hash` は承認の画面で入れるコードの SHA-256。`inline_state` は WebUI のその場の
-- 確かめの、`approval_state` は承認の画面の challenge の状態。`approval_token_hash` は、承認の画面の
-- 照会に通ったときに出す操作用のトークン（承認と拒否に使う）の SHA-256。`status` が `approved` に
-- なったら、端末のポーリングでセッションを作る。`attempts` は 2 つ目の要素の試行の数（確かめる前に
-- 数える）、`in_flight` はそのうち確かめている途中の数（上限に達しても、途中の試行が残るあいだは
-- 消さない）。
CREATE TABLE pending_logins (
    id               TEXT PRIMARY KEY NOT NULL,
    user_id          INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    poll_secret_hash BLOB NOT NULL,
    user_code_hash   BLOB NOT NULL UNIQUE,
    device_name      TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved')),
    inline_state     TEXT,
    approval_state   TEXT,
    approval_token_hash BLOB,
    attempts         INTEGER NOT NULL DEFAULT 0,
    in_flight        INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    last_poll_at     INTEGER,
    approved_at      INTEGER
);
CREATE INDEX pending_logins_user ON pending_logins (user_id, created_at);
CREATE INDEX pending_logins_expires ON pending_logins (expires_at);

-- サーバ全体の試行の枠（今は承認のコードの照会の失敗だけ、ADR 0015 の 4）。同じ DB を複数の
-- プロセスで使っても上限を保つため、DB で持つ。
CREATE TABLE rate_limits (
    key          TEXT PRIMARY KEY NOT NULL,
    window_start INTEGER NOT NULL,
    count        INTEGER NOT NULL
);

-- 最後に 2 つ目の要素（パスキー・復旧コード）を確かめた時刻。パスキーの追加・削除と復旧コードの
-- 作り直しは、この時刻から一定の時間のあいだだけ通す（step-up、ADR 0015 の 4）。
ALTER TABLE sessions ADD COLUMN second_factor_at INTEGER;

-- パスキーを登録したアカウントには、2 つ目の要素を確かめていない普通のセッションを作らせない。
-- 同じ DB を使う古い版のサーバ（パスキーを知らず、Auth Key だけでセッションを作る）が更新の途中に
-- 残っていても、2 つ目の要素を飛ばしたログインを DB で断る（ADR 0015 の 4）。拡張用のセッションは、
-- 普通のセッションから発行するので対象にしない。
CREATE TRIGGER sessions_require_second_factor
BEFORE INSERT ON sessions
WHEN NEW.kind = 'full' AND NEW.second_factor_at IS NULL
     AND EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = NEW.user_id)
BEGIN
    SELECT RAISE(ABORT, 'second_factor_required');
END;
