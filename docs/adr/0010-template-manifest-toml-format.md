# 0010. テンプレート（マニフェスト）定義の TOML 書式（`serk.toml`）

- 状態: 決定
- 日付: 2026-12-08
- 関連: [ADR 0005](0005-cli-design-and-template-engine.md)、[#1](https://github.com/yukimasaki/serk/issues/1)

## 背景

ADR 0005 で「テンプレートの解釈・検証・安全な出力エンジンは `serk` CLI 本体が提供し、プロジェクト固有のテンプレート定義は利用側リポジトリに同梱する」という責務分離を決定した。利用側リポジトリの人間と AI エージェントの双方が書きやすく、パース時の罠が少ない定義ファイル形式を決める必要がある。

## 決定

### 1. ファイル形式：TOML（既定ファイル名 `serk.toml`）

- テンプレート定義の形式は **TOML** とし、プロジェクトルートに `serk.toml` を配置する（`--config <path>` で別パス指定も可）
- 採用理由：コメントが書ける、型が明確で YAML 特有のインデント事故や暗黙型変換（`on` / `yes` / `no` が真偽値化する等）が起きない、Rust の `serde` + `toml` で追加ランタイムなしに高速・厳格にパースできる

### 2. 参照構文と主要セクション（基本設計）

シークレット参照 URI は `serk://<vault>/<item>/<field>` を基本とする。`serk.toml` は以下の要素を宣言的に記述できる構造とする。

```toml
schema = 1
default_vault = "myapp"

[targets.local]
format = "dotenv"
output = ".env.local"
mode = "0600"

[targets.local.vars]
DATABASE_URL = { ref = "serk://myapp/local/DATABASE_URL", required = true }
GEMINI_API_KEY = { ref = "serk://myapp/production/GEMINI_API_KEY", required = true }
OPTIONAL_FLAG = { ref = "serk://myapp/local/OPTIONAL_FLAG", required = false }

[targets.production]
format = "json"
# 外部コマンドへ標準入力で渡す例（コマンド引数や一時ファイルに値を出さない）
pipe_to = ["wrangler", "secret", "bulk"]

[targets.production.vars]
ACCOUNT_HASH_KEY = { ref = "serk://myapp/production/ACCOUNT_HASH_KEY", required = true, protect_overwrite = true }
```

### 3. エンジンが保証する安全性

- **`serk check`**：対象ターゲットの必須参照（`required = true`）がすべて Vault に存在するか、値を表示せずに検証する
- **`--dry-run`**：出力先・変数名・参照元・過不足状態のみを表示し、値は一切出力しない
- **`.env` 互換性チェック**：`format = "dotenv"` で改行・未対応の `$VAR` 展開リスクがある値を検知して警告または停止する
- **`--only A,B`**：ローテーション時に指定した変数のみを再配布できる
- **`protect_overwrite = true`**：上書き禁止キーを明示でき、配布先検証フックと組み合わせて誤上書きを防ぐ
- **既存ファイルの置き換え**：平文は名前の無い一時ファイルに書き、所有者だけが読める権限（`0600` / `0400` など、グループとその他にビットを与えないもの）でしか書き出さない。既存ファイルを照合したときの中身と属性（デバイス・inode・大きさ・更新時刻・状態変更時刻）を確定の直前にもう一度確かめ、出力先の親ディレクトリがロックを取ったものと同じかも確かめて、どれかが変わっていれば中止する。出力先がシンボリックリンクのときと、パスがファイル名で終わらない（末尾が `/` など）ときは書き出さない。ただし、同じ出力先のロックに従わないプロセス（エディターなど）とのあいだでは、次の窓が残る
  - 確定の直前の再確認から置き換えまでのあいだの変更は検知できない
  - 既存ファイルの置き換えでは、一時的な名前を付けてから置き換えるまでのあいだに強制終了すると、所有者だけが読める一時ファイルが出力先と同じディレクトリに残る。次に同じ出力先へ書き込むときに消す

## 却下した案

- **YAML（`serk.yaml`）**：インデントのずれや `yes` / `no` / `0123` 等の暗黙型変換による設定事故が起きやすいため却下
- **JSON（`serk.json`）**：コメントが書けず、各変数の用途やローテーション手順のメモを定義ファイルに残せないため却下
- **TypeScript 等のスクリプト形式**：Rust 単一バイナリ CLI だけでは評価できず、実行環境に Node.js / Bun を要求することになるため却下
