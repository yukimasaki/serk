-- 全件の取り直しの続きを、位置（カーソル）とは別の、推測できないトークンで受け付ける
-- （ADR 0009、#50）。
--
-- 0002 の継続トークンはカーソルの値そのものだったので、同じセッションの古いカーソルが、まだ
-- 使われていない継続トークンと同じ値のときに通ってしまった。トークンを乱数にし、ハッシュだけを
-- 残す。クライアントは続きのページで、トークンと位置の両方を送る。
--
-- 410 で断ったカーソルを覚えておく表（`sync_expired_cursors`）は、継続トークンが位置と別の値に
-- なったので要らない（送り直された古いカーソルは、トークンが無いので必ず 410 になる）。
DROP TABLE sync_expired_cursors;
DROP TABLE sync_continuations;

CREATE TABLE sync_continuations (
    -- 応答で渡したトークンの SHA-256。トークンそのものは残さない
    token_hash           BLOB PRIMARY KEY,
    session_id           TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    -- このトークンで続きを取る位置（応答の `cursor`）
    cursor               INTEGER NOT NULL,
    -- この取り直し（`since=0`）を始めた時刻。続きのトークンに引き継ぐ
    full_sync_started_at INTEGER NOT NULL,
    created_at           INTEGER NOT NULL
);
CREATE INDEX sync_continuations_session ON sync_continuations (session_id);
CREATE INDEX sync_continuations_created_at ON sync_continuations (created_at);
