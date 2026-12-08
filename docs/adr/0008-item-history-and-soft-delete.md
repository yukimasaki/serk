# 0008. アイテム履歴（暗号化スナップショット）とソフトデリート

- 状態: 決定
- 日付: 2026-12-08
- 関連: [ADR 0001](0001-project-scope-and-naming.md)、[ADR 0006](0006-aead-cipher-xchacha20-poly1305.md)、[#1](https://github.com/yukimasaki/serk/issues/1)、[#14](https://github.com/yukimasaki/serk/issues/14)

## 背景

シークレット運用では、API キーのローテーション失敗や誤った上書き・削除が本番障害や復旧不能につながる。ゼロ知識暗号化を保ちつつ、安全に過去の値へ切り戻せるデータモデルが必要である。

## 決定

### 1. アイテムの暗号化スナップショット履歴

- アイテムを更新するたび、更新前の暗号化ペイロードを `item_revisions` テーブルへスナップショットとして保存する
- 履歴レコードも現行アイテムと同じ Vault Key・XChaCha20-Poly1305 で暗号化された状態のままとし、AAD に `record_kind = "item_revision"` と `revision_number` を含める
- `revision_number` は、そのスナップショットが現行だったときのアイテムの版番号（`items.revision`）とする（2026-12-09 追記、#14）。履歴の `revision_number` N の中身は、版番号 N の現行のアイテムと同じになる。クライアントは更新のとき、更新前の中身を更新前の `revision` で履歴用に暗号化し直し、新しい中身を `revision` + 1 で暗号化して一緒に送る
- 現行のアイテムも AAD に版番号を含める（ADR 0006 の 2.1）。現行と履歴は `record_kind` が違うので、同じ版番号でも互いの暗号文として復号できない。サーバが履歴を現行として返すことも、現行を履歴として返すことも検知できる
- 保持世代数は既定でアイテムあたり直近 20 世代（設定で変更可能）とし、超過分は古いものから自動的に削除する
- CLI（`serk item history` / `serk item restore`）および WebUI から過去の世代を参照・復元できる

### 2. ソフトデリート（ゴミ箱）と完全削除

- アイテム削除の既定動作はソフトデリート（`deleted_at` タイムスタンプの付与）とし、通常の一覧・`serk read`・テンプレート展開の対象から除外する
- ゴミ箱内のアイテムは復元（`restore`）または明示的な完全削除（`purge`）ができる
- ゴミ箱の自動完全削除期間（例：既定 30 日、設定で無効化可）を持たせる

### 3. 汎用アイテムペイロードの基本構造

暗号化ペイロード（クライアント側で復号する JSON / MessagePack）は、開発用シークレットと将来の汎用パスワード管理の双方を収める以下の構造とする。

- `schema_version`：ペイロードのスキーマバージョン
- `kind`：アイテム種別（例：`secret_bundle`、`api_credential`、`ssh_key`、`recovery`、将来の `login`、`secure_note`）
- `title`、`tags`、`notes`
- `sections` / `fields`：名前・値・型（`hidden`、`text`、`url`、`totp`、`multiline`、`ssh_key` 等）・メタデータ（`protected` 上書き禁止フラグ等）

## 却下した案

- **最新版のみ保持＋即時物理削除**：テーブル構造は最小だが、誤上書きやローテーション失敗時に復旧不能となるリスクが高いため却下
