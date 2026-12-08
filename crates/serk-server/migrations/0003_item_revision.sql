-- 現行のアイテムの版番号（ADR 0006 / 0008）。
--
-- `revision` はアイテムの中身を保存するたびに 1 ずつ増える番号で、作成で 1 になる。
-- ゴミ箱への移動と復元では中身が変わらないので増やさない（`version` は増える）。
-- クライアントはこの番号を AAD に入れて暗号化するので、サーバが古い版の暗号文を
-- 現行として返すと、クライアントの復号が失敗する（巻き戻しの検知）。
--
-- `item_revisions.revision_number` は、これ以降、更新前のアイテムの `revision` を入れる。
-- 以前の形式（版番号の無い AAD）の暗号文は移行しない。
ALTER TABLE items ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
