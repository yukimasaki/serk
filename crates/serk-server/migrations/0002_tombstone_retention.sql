-- 削除記録（tombstones）の保持期間（ADR 0009、#15）。
--
-- 保持期間を過ぎた削除記録は定期処理で消す。消した記録の `change_seq` の最大値を
-- `users.tombstone_floor` に、`deleted_at` の最大値を `users.tombstone_floor_at` に残す。
-- `tombstone_floor` より前のカーソルの差分同期には 410 を返し、全件を取り直させる
-- （消した削除記録を受け取れないため）。
--
-- ただし全件の取り直しの途中のページのカーソルは、`tombstone_floor` より前でも受け付ける。
-- そのため、セッションごとに全件の取り直し（`since=0`）を始めた時刻と、410 で断った
-- カーソルを残す。
ALTER TABLE users ADD COLUMN tombstone_floor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN tombstone_floor_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN full_sync_started_at INTEGER;
ALTER TABLE sessions ADD COLUMN expired_cursor INTEGER;
CREATE INDEX tombstones_deleted_at ON tombstones (deleted_at);
