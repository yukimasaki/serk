-- Vault Key のローテーション（ADR 0013、#16）。
--
-- `key_epoch` は鍵の世代。作成で 1、ローテーションの切り替えのたびに 1 増える。クライアントは
-- ラップ済みの Vault Key の AAD に入れる（ADR 0006 の 2.1）。アイテムの作成・更新と、Vault の
-- メタデータ・ラップ済み鍵の変更は、暗号化に使った `key_epoch` が今の値と違えば断る。
ALTER TABLE vaults ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1;

-- 保留中のローテーション（Vault ごとに 1 つ）。切り替えるまで、今の鍵と暗号文が正のまま残る。
CREATE TABLE vault_rotations (
    vault_pk           INTEGER PRIMARY KEY REFERENCES vaults (pk) ON DELETE CASCADE,
    -- このローテーションを指す ID（始めるたびにサーバが乱数で作る）。暗号文の一時保存と
    -- 切り替えのリクエストで照合し、別の端末が始め直したローテーションの鍵と取り違えさせない
    rotation_id        TEXT NOT NULL,
    -- 切り替えたあとの鍵の世代（今の `key_epoch` + 1）
    key_epoch          INTEGER NOT NULL,
    -- 新しい Vault Key を Master Key でラップしたもの（AAD に `key_epoch`）
    wrapped_key        TEXT NOT NULL,
    -- 新しい Vault Key で暗号化し直したメタデータ
    encrypted_metadata TEXT NOT NULL,
    -- 始めたときの Vault の `version`。メタデータが変わったら切り替えさせない
    base_version       INTEGER NOT NULL,
    created_at         INTEGER NOT NULL
);

-- 新しい Vault Key で暗号化し直した現行のアイテム。`item_version` は暗号化し直したときの
-- アイテムの `version`。切り替えのときに今の `version` と合うものだけを使う。
CREATE TABLE vault_rotation_items (
    vault_pk          INTEGER NOT NULL REFERENCES vault_rotations (vault_pk) ON DELETE CASCADE,
    item_pk           INTEGER NOT NULL REFERENCES items (pk) ON DELETE CASCADE,
    item_version      INTEGER NOT NULL,
    encrypted_payload TEXT NOT NULL,
    PRIMARY KEY (vault_pk, item_pk)
);

-- 新しい Vault Key で暗号化し直した履歴。
CREATE TABLE vault_rotation_revisions (
    vault_pk          INTEGER NOT NULL REFERENCES vault_rotations (vault_pk) ON DELETE CASCADE,
    item_pk           INTEGER NOT NULL REFERENCES items (pk) ON DELETE CASCADE,
    revision_number   INTEGER NOT NULL,
    item_version      INTEGER NOT NULL,
    encrypted_payload TEXT NOT NULL,
    PRIMARY KEY (vault_pk, item_pk, revision_number)
);

-- アイテムの完全削除（外部キーの連鎖）と履歴の削除は `item_pk` で一時保存を探す。主キーの先頭は
-- `vault_pk` なので、`item_pk` を先頭にした索引が無いと、ほかの Vault の分まで全件を読む。
CREATE INDEX vault_rotation_items_item ON vault_rotation_items (item_pk);
CREATE INDEX vault_rotation_revisions_item ON vault_rotation_revisions (item_pk, revision_number);
