-- 削除記録（tombstones）の保持期間（ADR 0009、#15）。
--
-- 保持期間を過ぎた削除記録は定期処理で消す。消した記録の `change_seq` の最大値を
-- `users.tombstone_floor` に、`deleted_at` の最大値を `users.tombstone_floor_at` に残す。
-- `tombstone_floor` より前のカーソルの差分同期には 410 を返し、全件を取り直させる
-- （消した削除記録を受け取れないため）。
ALTER TABLE users ADD COLUMN tombstone_floor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN tombstone_floor_at INTEGER NOT NULL DEFAULT 0;
-- 期限切れの行だけを抜き、ユーザーごとに最大値を集計するための索引。
CREATE INDEX tombstones_deleted_at ON tombstones (deleted_at, user_id, change_seq);

-- 全件の取り直しの続きのカーソル（継続トークン）。全件の取り直しは、ページに分かれると
-- `tombstone_floor` より前のカーソルで続きを取る。サーバがそのセッションに続きとして渡した
-- カーソルだけを、下限より前でも受け付ける。使ったら消し、次のページの分を作る。
CREATE TABLE sync_continuations (
    session_id           TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    cursor               INTEGER NOT NULL,
    -- この取り直し（`since=0`）を始めた時刻。続きのトークンに引き継ぐ
    full_sync_started_at INTEGER NOT NULL,
    created_at           INTEGER NOT NULL,
    PRIMARY KEY (session_id, cursor)
);
CREATE INDEX sync_continuations_created_at ON sync_continuations (created_at);

-- 410（`cursor_expired`）で断ったカーソル。クライアントは取り直しが途中で失敗すると、保存して
-- ある古いカーソルを送り直すことがある。この値は継続トークンとして渡さない。
CREATE TABLE sync_expired_cursors (
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    cursor     INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, cursor)
);
CREATE INDEX sync_expired_cursors_created_at ON sync_expired_cursors (created_at);
