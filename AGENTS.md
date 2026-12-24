# AGENTS.md

`serk` リポジトリで作業するエージェントおよび開発者向けの規約。

serk を使う側の手順（利用者に頼まれてセットアップや移行を進める）は、この文書ではなく [docs/agents/setup.md](docs/agents/setup.md)、[docs/agents/import.md](docs/agents/import.md)、[docs/agents/account-key-rotation.md](docs/agents/account-key-rotation.md)、[docs/agents/creator-key-revocation.md](docs/agents/creator-key-revocation.md) にある。

## 最重要：公開前提の情報管理（厳守）

**このリポジトリは現在プライベートで開発しているが、将来的に OSS として公開する。公開されて問題ない情報しかコミット・記述してはならない。**

コミットするすべてのファイル（コード、ドキュメント、ADR、テスト、コメント、コミットメッセージ）と、GitHub への書き込み（Issue・PR・レビュー・release のタイトルと本文、コメント）、CI のログに、以下の情報を含めることを禁止する。

- 個人の実名、家族名、メールアドレス、電話番号などの個人情報
- 開発マシンの絶対パス（ホームディレクトリやユーザー名を含むパス）、ローカル環境の構成・ホスト名
- 実運用のシークレット、API キー、トークン、パスワード、秘密鍵、実ドメインや本番 URL（例示には `example.com` 等のダミーを使う）
- 他の非公開リポジトリ名、社内プロジェクト名、社名、個人用の内部ツール名やメモリ・セッション記録の参照

**書き込む前に、必ず検査する。** 見つかったら、直してから書き込む。

```sh
python3 scripts/check-public-info.py staged              # コミットの前（ステージした変更）
python3 scripts/check-public-info.py commits origin/main..HEAD   # push の前（差分とメッセージ）
python3 scripts/check-public-info.py text body.md        # Issue・PR・コメント・release の本文とタイトルを投稿する前
```

- 検査が見るのは、ホームディレクトリのパス、メールアドレス、内部のアドレス、マシン名、トークンや秘密鍵などの**形**だけ。実名、非公開リポジトリの名前、社名と、画像・UTF-16 のファイルの中身は見つけられないので、通ったあとも自分で読んで確かめる
- **あとから直しても消えない。** Issue・PR・コメントは、編集しても前の版が編集の履歴に残り、だれでも読める。コミットは、次のコミットで行を消しても履歴に残る。push の前なら、コミットを作り直す。投稿や push のあとに気づいたら、上書きだけで済ませず、利用者に知らせる
- **CI のログと成果物も公開される。** ワークフロー、テスト、スクリプトの出力に、環境変数の一覧、マシンの名前、利用者の設定を出さない
- CI も同じ検査をする（見つけられないものは [docs/ci.md](docs/ci.md)）。ただし、CI が見つけたときには、もう GitHub に届いている
- 公開してよいのに止まるときは、理由を付けて `scripts/public-info-exceptions.toml` に足す。検査を飛ばす指定（`--no-verify` など）を使わない

## アーキテクチャと設計の正本

アーキテクチャ上の決定事項は `docs/adr/` を正本とする。大きな設計変更・方針追加を行う場合は、実装前に該当 ADR を確認し、必要に応じて新しい ADR を追加する。

- [ADR 0001](docs/adr/0001-project-scope-and-naming.md)：プロジェクト名（`serk`）、管理対象の範囲（初期は開発用・モデルは汎用）、ライセンス（`Apache-2.0`）
- [ADR 0002](docs/adr/0002-architecture-and-tech-stack.md)：Rust 統一・React + Vite 純 SPA・SQLite 既定（PostgreSQL 拡張可）
- [ADR 0003](docs/adr/0003-zero-knowledge-crypto-and-key-derivation.md)：クライアント側復号（ゼロ知識 / E2EE）と二要素鍵導出（マスターパスワード + 128bit Secret Key）
- [ADR 0004](docs/adr/0004-windows-hello-wsl-ipc-and-approval.md)：Windows 常駐エージェント + WSL2 interop ブリッジによる IPC と Vault 単位の段階承認
- [ADR 0005](docs/adr/0005-cli-design-and-template-engine.md)：`op` 型汎用読み書き＋テンプレート配布エンジンの責務分離
- [ADR 0006](docs/adr/0006-aead-cipher-xchacha20-poly1305.md)：AEAD 暗号プリミティブ（XChaCha20-Poly1305）と暗号エンベロープ・AAD
- [ADR 0007](docs/adr/0007-server-auth-derived-auth-key.md)：サーバ認証方式（HKDF 派生 Auth Key 方式）
- [ADR 0008](docs/adr/0008-item-history-and-soft-delete.md)：アイテム履歴（暗号化スナップショット）とソフトデリート、アカウントごとの保存の上限（アイテムの数と暗号文のバイト数）
- [ADR 0009](docs/adr/0009-delta-sync-and-encrypted-local-cache.md)：差分同期プロトコル（revision / ETag）と暗号化ローカルキャッシュ
- [ADR 0010](docs/adr/0010-template-manifest-toml-format.md)：テンプレート（マニフェスト）定義の TOML 書式（`serk.toml`）
- [ADR 0011](docs/adr/0011-isolate-win-agent-from-same-user-code.md)：Windows 常駐エージェントを仮想アカウントの Windows サービスにし、同じユーザーの権限で動くコードから隔離する
- [ADR 0012](docs/adr/0012-kdf-cost-upgrade-on-login.md)：既存のアカウントの KDF のコストをログインのときに上げる（2 段の鍵導出）
- [ADR 0013](docs/adr/0013-vault-key-rotation.md)：Vault Key のローテーション（鍵の世代 `key_epoch` をラップの AAD に入れる、サーバで一時保存してから一度に切り替える）
- [ADR 0014](docs/adr/0014-browser-extension-scope-and-threat-model.md)：ブラウザ拡張（Chrome）の守る範囲（拡張の中で `serk-wasm` で復号し、選んだログイン情報の Vault の鍵だけを持つ、URL の照合、ネイティブメッセージングのなりすまし、Windows Hello で作った Vault と WebUI から預けた Vault の受け渡し、パスキーの承認でのログインと範囲の変更）
- [ADR 0015](docs/adr/0015-passkey-second-factor.md)：ログインの 2 つ目の要素にパスキー（WebAuthn）を足す（認証だけに使い鍵の導出には使わない、CLI と拡張は WebUI の承認の画面に回す、使い捨ての復旧コード 10 個）
- [ADR 0016](docs/adr/0016-account-lifecycle.md)：アカウントの基本機能。登録できるかを Secret Key を作る前に確かめる・招待コード、マスターパスワードの変更（Vault Key はそのまま全 Vault をラップし直す）、メールアドレスの変更（鍵の導出に関わらない）、忘れたときの道（緊急キットと、消して作り直す道）、アカウントの削除
- [ADR 0017](docs/adr/0017-passkey-prf-unlock-and-account-key.md)：パスキーの PRF 拡張で、マスターパスワードなしにデータを開く。#163 と共通の土台として Account Key を足し、PRF の値（と Secret Key）から作った鍵で Account Key を包む
- [ADR 0018](docs/adr/0018-recovery-key.md)：マスターパスワードを忘れたときの復旧キー。復旧キーと Secret Key から作った鍵で ADR 0017 の Account Key を包み、使ったら作り直す
- [ADR 0019](docs/adr/0019-account-key-rotation.md)：Account Key の作り直し。保留の Account Key を置き、Vault ごとのローテーション（ADR 0013）で新しい Vault Key を保留の Account Key でラップし、全 Vault がそろったら確定する
- [ADR 0020](docs/adr/0020-vault-creation-with-windows-agent.md)：Windows 常駐エージェントを使う環境での Vault の作成。アカウントの公開鍵で新しい Vault Key をラップし、作成者を常駐サービスの署名で確かめる。拡張への検証結果の引き渡し
- [ADR 0021](docs/adr/0021-cli-login-and-unlock-by-approval.md)：WebUI のパスキーの承認で CLI にログインし、Windows Hello で Vault を解錠する。WebUI からの Vault Key の預託
- [ADR 0022](docs/adr/0022-linux-unlock-keyring.md)：Linux の期限付きの解錠鍵を、アカウント専用の鍵束に置く

## セキュリティ・暗号実装の原則

1. **秘密の値を露出させない**：平文シークレットや復号鍵をコマンドライン引数、標準出力（明示的な取得コマンドを除く）、標準エラー、ログ、一時ファイル、エラーメッセージに出力しない。
2. **メモリ上のゼロ化**：Rust 側で鍵や復号済み平文を扱う型には `zeroize` / `secrecy` を適用し、不要になったメモリを確実に消去する。
3. **ゼロ知識の境界を守る**：`serk-server` は暗号文と同期メタデータのみを扱い、平文や復号鍵を受け取る API・ログ・キャッシュを一切作らない。
4. **暗号互換性のテスト**：`serk-core` の暗号化・復号・鍵導出は、ネイティブ（CLI / Win エージェント）と WASM（WebUI）で共通のテストベクタ（golden vector）を CI で検証する。
5. **ファイル権限**：`.env` 等の機密ファイルを書き出す場合は所有者のみ読み書き可能（Unix では `0600`）とする。
6. **Windows 11 / WSL2 の既知制約に配慮する**：
   - `KeyCredentialManager` の初期化は `OpenAsync` で既存確認してから作成する（Windows 11 24H2 / 25H2 の `0x80098044` 回避）
   - WSL2 からは Windows の `AF_UNIX` ソケットに直接接続しない（interop ブリッジ経由の Named Pipe を使う）

## コーディングと品質

- **Rust**：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test` を通す。`unwrap()` / `expect()` はテスト以外では原則避け、明示的なエラー型で返す。
- **TypeScript / React（WebUI）**：`tsc --noEmit`、ESLint、単体テストを通す。SSR フレームワークは導入せず、純 SPA として軽量性を維持する。
- **用語**：ドキュメント・コメント・テスト名の技術用語は現場の一般的な呼び方（route、テーブル、コンポーネント、API、IPC、モック等）を使う。

## Git 運用

- コミットメッセージは日本語の Conventional Commits 形式（例：`feat: ...`、`fix: ...`、`docs: ...`）で書く。
- コミットメッセージおよび PR 本文にエージェントの署名フッター（`Co-Authored-By` 等）を付けない。
- 変更の理由と背景が追える単位でコミットする。
