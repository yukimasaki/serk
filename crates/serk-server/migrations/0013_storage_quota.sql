-- アカウントごとの保存の上限（#192）。
--
-- 上限を照らすたびに全件を合計しないよう、アカウントごとの数をトリガーで持ち続ける。
-- 書き込みの API は、書いたあとに同じトランザクションの中で `users` の数を読み、上限を超えていれば
-- トランザクションを捨てる（`api::quota`）。
--
-- - `users.item_count`：アイテムの数（ゴミ箱のものを含む）
-- - `users.stored_bytes`：保存している暗号文のバイト数。Vault（`vaults.data_bytes`）、アイテム
--   （`items.payload_bytes`、ゴミ箱のものを含む）、履歴（`items.revision_bytes`）の合計
-- - `users.staged_bytes`：一時保存のバイト数。Vault Key のローテーションの一時保存（ADR 0013）と、
--   第 2 段の切り替え・パスワードの変更・版 2 への切り替えで預けたラップ（`master_kdf_staged_vaults`、
--   ADR 0012・0016・0017）。確定か取りやめか期限で消えるので、`stored_bytes` とは別に数える
-- - `users.tombstone_count`：差分同期の削除記録（`tombstones`）の数。完全削除で増えるので、上限を
--   超えたら古いものから消し、差分同期の下限（`tombstone_floor`）を上げる（`api::quota`）
-- - `items.revision_bytes`：そのアイテムの履歴（`item_revisions.encrypted_payload`）のバイト数の合計
-- - `items.staged_bytes`：そのアイテムの一時保存（`vault_rotation_items` と
--   `vault_rotation_revisions`）のバイト数の合計
-- - `vaults.staged_bytes`：保留中のローテーション（`vault_rotations` のラップ済み鍵とメタデータ）の
--   バイト数
--
-- 子の行（履歴・一時保存）は親の行の列に足し、親の行の変化を `users` に足す。親が消えるとき
-- （外部キーの連鎖）は、子の行のトリガーが親を見つけられずに何もしない。親の行のトリガーが、
-- 子の分を含めた親の列の値を `users` から引く。
--
-- ローテーションの一時保存は `INSERT ... ON CONFLICT DO UPDATE` で置き換える。`INSERT OR REPLACE`
-- は古い行を消すときに削除のトリガーを呼ばない（`recursive_triggers` が無効のとき）ため。

ALTER TABLE users ADD COLUMN item_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN stored_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN staged_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE items ADD COLUMN revision_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE items ADD COLUMN staged_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vaults ADD COLUMN staged_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN tombstone_count INTEGER NOT NULL DEFAULT 0;

-- 既存の行の数を入れる（トリガーを作る前に行い、二重に数えない）。履歴か一時保存のある行だけを
-- 書き直す（ほかの行は既定の 0 のままでよい。大きな DB で、全行を書き直して WAL を増やさない）。
UPDATE items SET
    revision_bytes = (SELECT coalesce(sum(length(CAST(r.encrypted_payload AS BLOB))), 0)
                      FROM item_revisions r WHERE r.item_pk = items.pk),
    staged_bytes = (SELECT coalesce(sum(length(CAST(s.encrypted_payload AS BLOB))), 0)
                    FROM vault_rotation_items s WHERE s.item_pk = items.pk)
                 + (SELECT coalesce(sum(length(CAST(s.encrypted_payload AS BLOB))), 0)
                    FROM vault_rotation_revisions s WHERE s.item_pk = items.pk)
WHERE pk IN (SELECT item_pk FROM item_revisions
             UNION SELECT item_pk FROM vault_rotation_items
             UNION SELECT item_pk FROM vault_rotation_revisions);
UPDATE vaults SET
    staged_bytes = (SELECT coalesce(sum(length(CAST(r.wrapped_key AS BLOB))
                                        + length(CAST(r.encrypted_metadata AS BLOB))), 0)
                    FROM vault_rotations r WHERE r.vault_pk = vaults.pk)
WHERE pk IN (SELECT vault_pk FROM vault_rotations);
UPDATE users SET
    item_count = (SELECT count(*) FROM items i WHERE i.user_id = users.id),
    stored_bytes = (SELECT coalesce(sum(v.data_bytes), 0) FROM vaults v WHERE v.user_id = users.id)
                 + (SELECT coalesce(sum(i.payload_bytes + i.revision_bytes), 0)
                    FROM items i WHERE i.user_id = users.id),
    staged_bytes = (SELECT coalesce(sum(v.staged_bytes), 0) FROM vaults v WHERE v.user_id = users.id)
                 + (SELECT coalesce(sum(i.staged_bytes), 0) FROM items i WHERE i.user_id = users.id)
                 + (SELECT coalesce(sum(length(CAST(m.wrapped_key AS BLOB))
                                        + length(CAST(m.vault_id AS BLOB))
                                        + length(CAST(m.attempt_id AS BLOB))
                                        + length(m.master_kdf_salt)), 0)
                    FROM master_kdf_staged_vaults m WHERE m.user_id = users.id),
    tombstone_count = (SELECT count(*) FROM tombstones t WHERE t.user_id = users.id);

-- ---- アイテム → アカウント ----

CREATE TRIGGER items_quota_insert AFTER INSERT ON items
BEGIN
    UPDATE users SET
        item_count = item_count + 1,
        stored_bytes = stored_bytes + NEW.payload_bytes + NEW.revision_bytes,
        staged_bytes = staged_bytes + NEW.staged_bytes
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER items_quota_update AFTER UPDATE OF payload_bytes, revision_bytes, staged_bytes ON items
BEGIN
    UPDATE users SET
        stored_bytes = stored_bytes + (NEW.payload_bytes + NEW.revision_bytes)
                                    - (OLD.payload_bytes + OLD.revision_bytes),
        staged_bytes = staged_bytes + NEW.staged_bytes - OLD.staged_bytes
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER items_quota_delete AFTER DELETE ON items
BEGIN
    UPDATE users SET
        item_count = item_count - 1,
        stored_bytes = stored_bytes - OLD.payload_bytes - OLD.revision_bytes,
        staged_bytes = staged_bytes - OLD.staged_bytes
    WHERE id = OLD.user_id;
END;

-- ---- 履歴 → アイテム ----

CREATE TRIGGER item_revisions_quota_insert AFTER INSERT ON item_revisions
BEGIN
    UPDATE items SET revision_bytes = revision_bytes + length(CAST(NEW.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER item_revisions_quota_update AFTER UPDATE OF encrypted_payload ON item_revisions
BEGIN
    UPDATE items SET revision_bytes = revision_bytes
                                    + length(CAST(NEW.encrypted_payload AS BLOB))
                                    - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER item_revisions_quota_delete AFTER DELETE ON item_revisions
BEGIN
    UPDATE items SET revision_bytes = revision_bytes - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = OLD.item_pk;
END;

-- ---- ローテーションの一時保存 → アイテム ----

CREATE TRIGGER vault_rotation_items_quota_insert AFTER INSERT ON vault_rotation_items
BEGIN
    UPDATE items SET staged_bytes = staged_bytes + length(CAST(NEW.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER vault_rotation_items_quota_update AFTER UPDATE OF encrypted_payload ON vault_rotation_items
BEGIN
    UPDATE items SET staged_bytes = staged_bytes
                                  + length(CAST(NEW.encrypted_payload AS BLOB))
                                  - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER vault_rotation_items_quota_delete AFTER DELETE ON vault_rotation_items
BEGIN
    UPDATE items SET staged_bytes = staged_bytes - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = OLD.item_pk;
END;

CREATE TRIGGER vault_rotation_revisions_quota_insert AFTER INSERT ON vault_rotation_revisions
BEGIN
    UPDATE items SET staged_bytes = staged_bytes + length(CAST(NEW.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER vault_rotation_revisions_quota_update AFTER UPDATE OF encrypted_payload ON vault_rotation_revisions
BEGIN
    UPDATE items SET staged_bytes = staged_bytes
                                  + length(CAST(NEW.encrypted_payload AS BLOB))
                                  - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = NEW.item_pk;
END;

CREATE TRIGGER vault_rotation_revisions_quota_delete AFTER DELETE ON vault_rotation_revisions
BEGIN
    UPDATE items SET staged_bytes = staged_bytes - length(CAST(OLD.encrypted_payload AS BLOB))
    WHERE pk = OLD.item_pk;
END;

-- ---- Vault → アカウント ----

CREATE TRIGGER vaults_quota_insert AFTER INSERT ON vaults
BEGIN
    UPDATE users SET
        stored_bytes = stored_bytes + NEW.data_bytes,
        staged_bytes = staged_bytes + NEW.staged_bytes
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER vaults_quota_update AFTER UPDATE OF data_bytes, staged_bytes ON vaults
BEGIN
    UPDATE users SET
        stored_bytes = stored_bytes + NEW.data_bytes - OLD.data_bytes,
        staged_bytes = staged_bytes + NEW.staged_bytes - OLD.staged_bytes
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER vaults_quota_delete AFTER DELETE ON vaults
BEGIN
    UPDATE users SET
        stored_bytes = stored_bytes - OLD.data_bytes,
        staged_bytes = staged_bytes - OLD.staged_bytes
    WHERE id = OLD.user_id;
END;

-- ---- 保留中のローテーション → Vault ----

CREATE TRIGGER vault_rotations_quota_insert AFTER INSERT ON vault_rotations
BEGIN
    UPDATE vaults SET staged_bytes = staged_bytes + length(CAST(NEW.wrapped_key AS BLOB))
                                   + length(CAST(NEW.encrypted_metadata AS BLOB))
    WHERE pk = NEW.vault_pk;
END;

CREATE TRIGGER vault_rotations_quota_update AFTER UPDATE OF wrapped_key, encrypted_metadata ON vault_rotations
BEGIN
    UPDATE vaults SET staged_bytes = staged_bytes
                                   + length(CAST(NEW.wrapped_key AS BLOB))
                                   + length(CAST(NEW.encrypted_metadata AS BLOB))
                                   - length(CAST(OLD.wrapped_key AS BLOB))
                                   - length(CAST(OLD.encrypted_metadata AS BLOB))
    WHERE pk = NEW.vault_pk;
END;

CREATE TRIGGER vault_rotations_quota_delete AFTER DELETE ON vault_rotations
BEGIN
    UPDATE vaults SET staged_bytes = staged_bytes - length(CAST(OLD.wrapped_key AS BLOB))
                                   - length(CAST(OLD.encrypted_metadata AS BLOB))
    WHERE pk = OLD.vault_pk;
END;

-- ---- 預けたラップ → アカウント ----
-- ラップ済み鍵のほか、行ごとに変わる長さの列（Vault の ID・試みの ID・ソルト）も数える。

CREATE TRIGGER master_kdf_staged_vaults_quota_insert AFTER INSERT ON master_kdf_staged_vaults
BEGIN
    UPDATE users SET staged_bytes = staged_bytes + length(CAST(NEW.wrapped_key AS BLOB))
                                  + length(CAST(NEW.vault_id AS BLOB))
                                  + length(CAST(NEW.attempt_id AS BLOB))
                                  + length(NEW.master_kdf_salt)
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER master_kdf_staged_vaults_quota_update
AFTER UPDATE OF wrapped_key, vault_id, attempt_id, master_kdf_salt ON master_kdf_staged_vaults
BEGIN
    UPDATE users SET staged_bytes = staged_bytes
                                  + length(CAST(NEW.wrapped_key AS BLOB))
                                  + length(CAST(NEW.vault_id AS BLOB))
                                  + length(CAST(NEW.attempt_id AS BLOB))
                                  + length(NEW.master_kdf_salt)
                                  - length(CAST(OLD.wrapped_key AS BLOB))
                                  - length(CAST(OLD.vault_id AS BLOB))
                                  - length(CAST(OLD.attempt_id AS BLOB))
                                  - length(OLD.master_kdf_salt)
    WHERE id = NEW.user_id;
END;

CREATE TRIGGER master_kdf_staged_vaults_quota_delete AFTER DELETE ON master_kdf_staged_vaults
BEGIN
    UPDATE users SET staged_bytes = staged_bytes - length(CAST(OLD.wrapped_key AS BLOB))
                                  - length(CAST(OLD.vault_id AS BLOB))
                                  - length(CAST(OLD.attempt_id AS BLOB))
                                  - length(OLD.master_kdf_salt)
    WHERE id = OLD.user_id;
END;

-- ---- 削除記録 → アカウント ----

CREATE TRIGGER tombstones_quota_insert AFTER INSERT ON tombstones
BEGIN
    UPDATE users SET tombstone_count = tombstone_count + 1 WHERE id = NEW.user_id;
END;

CREATE TRIGGER tombstones_quota_delete AFTER DELETE ON tombstones
BEGIN
    UPDATE users SET tombstone_count = tombstone_count - 1 WHERE id = OLD.user_id;
END;
