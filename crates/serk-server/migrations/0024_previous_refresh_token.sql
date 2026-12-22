-- リフレッシュの応答が失われても、新しいトークンの組が初めて使われるまでは、1 つ前のリフレッシュ
-- トークンで取り直せるようにする（ADR 0007 の 2-1）。
--
-- `previous_refresh_token_hash`: 1 つ前のリフレッシュトークンの SHA-256。新しいアクセストークンの最初の
-- 要求で NULL に戻す。NULL なら、1 つ前は使えない。
-- `previous_refresh_expires_at`: そのトークンの、もとの期限。
--
-- 索引は、リフレッシュのたびに 1 つ前を引くため。今のトークン（`refresh_token_hash`）と同じく一意にする。
ALTER TABLE sessions ADD COLUMN previous_refresh_token_hash BLOB;
ALTER TABLE sessions ADD COLUMN previous_refresh_expires_at INTEGER;
CREATE UNIQUE INDEX sessions_previous_refresh_token ON sessions (previous_refresh_token_hash)
    WHERE previous_refresh_token_hash IS NOT NULL;
