-- 削除記録（tombstones）の保持期間（ADR 0009、#15）。
--
-- 保持期間を過ぎた削除記録は定期処理で消す。消した記録の `change_seq` の最大値を
-- `users.tombstone_floor` に残し、それより前のカーソルで差分同期してきたクライアントには
-- 410 を返して全件を取り直させる（消した削除記録を受け取れないため）。
ALTER TABLE users ADD COLUMN tombstone_floor INTEGER NOT NULL DEFAULT 0;
CREATE INDEX tombstones_deleted_at ON tombstones (deleted_at);
