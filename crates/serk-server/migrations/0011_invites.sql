-- 招待のコード（ADR 0016 の 1-2）。`SERK_SIGNUPS_ALLOWED=invite` のサーバで、コードを持つ人だけを登録させる。
--
-- - コードは保存せず、SHA-256 だけを置く（`code_hash`）。発行のサブコマンドが一度だけ表示する
-- - `email` は、メールアドレスを付けた招待の宛先（正規化したもの）。使ったら消す（使用済みの行に
--   メールアドレスを残さない）。そのメールアドレスのアカウントを削除したとき・メールアドレスを変えたときは、
--   未使用の行ごと消す
-- - 使用済みの行は、同じコードを使い回させないために残し、期限が切れた行とあわせて定期処理で消す
-- - `users` を参照しない（アカウントを消しても連鎖で消えない）
CREATE TABLE invites (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    code_hash  BLOB    NOT NULL UNIQUE,
    email      TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
);

CREATE INDEX invites_email ON invites (email) WHERE email IS NOT NULL;
