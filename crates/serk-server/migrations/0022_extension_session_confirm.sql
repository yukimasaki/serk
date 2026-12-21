-- 範囲の変更で発行した拡張用のセッションを、最初の要求で確定する（ADR 0014 の 9-4）。
--
-- トークンを渡すのと同時に古いセッションを失効させると、応答が失われたときに使えるセッションが
-- 残らない。そこで、新しいセッションは最初の要求を受け取るまで「確認待ち」にし、その要求の
-- 書き込みトランザクションで古いセッションを失効させる。
--
-- `pending_confirm_expires_at`: 確認待ちの期限。過ぎたら新しいセッションは使えない（古いセッションは
-- そのまま残る）。確認が済んだら NULL に戻す。
-- `replaces_session_id`: 範囲の変更で置き換える古いセッション。新しい拡張のログインでは NULL。
-- 旧セッションが定期処理で削除されても NULL に戻さず失効済みとして断るため、外部キーは付けない。
ALTER TABLE sessions ADD COLUMN pending_confirm_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN replaces_session_id TEXT;
CREATE INDEX sessions_pending_confirm ON sessions (pending_confirm_expires_at)
    WHERE pending_confirm_expires_at IS NOT NULL;
