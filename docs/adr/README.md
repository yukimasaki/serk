# Architecture Decision Records (ADR)

`serk` のアーキテクチャおよびプロダクト設計に関する決定事項の記録。

| 番号 | タイトル | 状態 | 日付 |
|---|---|---|---|
| [0001](0001-project-scope-and-naming.md) | プロジェクト名（serk）、管理対象の範囲、ライセンスと収益化方針 | 決定（2026-12-09 改訂） | 2026-12-08 |
| [0002](0002-architecture-and-tech-stack.md) | 全体技術スタック（Rust 統一・React + Vite 純 SPA・SQLite 既定） | 決定 | 2026-12-08 |
| [0003](0003-zero-knowledge-crypto-and-key-derivation.md) | ゼロ知識暗号化モデルと二要素鍵導出（マスターパスワード + Secret Key） | 決定 | 2026-12-08 |
| [0004](0004-windows-hello-wsl-ipc-and-approval.md) | Windows Hello × WSL2 IPC 連携と段階承認ポリシー | 決定 | 2026-12-08 |
| [0005](0005-cli-design-and-template-engine.md) | CLI 体験とテンプレート配布エンジンの責務分離 | 決定 | 2026-12-08 |
| [0006](0006-aead-cipher-xchacha20-poly1305.md) | AEAD 暗号プリミティブ（XChaCha20-Poly1305）と暗号エンベロープ | 決定 | 2026-12-08 |
| [0007](0007-server-auth-derived-auth-key.md) | サーバ認証方式（派生 Auth Key 方式） | 決定 | 2026-12-08 |
| [0008](0008-item-history-and-soft-delete.md) | アイテム履歴（暗号化スナップショット）とソフトデリート | 決定 | 2026-12-08 |
| [0009](0009-delta-sync-and-encrypted-local-cache.md) | 差分同期プロトコルと暗号化ローカルキャッシュ | 決定 | 2026-12-08 |
| [0010](0010-template-manifest-toml-format.md) | テンプレート（マニフェスト）定義の TOML 書式（`serk.toml`） | 決定 | 2026-12-08 |
| [0011](0011-isolate-win-agent-from-same-user-code.md) | Windows 常駐エージェントを、同じユーザーの権限で動くコードから隔離する | 決定 | 2026-12-09 |
| [0012](0012-kdf-cost-upgrade-on-login.md) | 既存のアカウントの KDF のコストを、ログインのときに上げる（2 段の鍵導出） | 決定 | 2026-12-09 |
| [0013](0013-vault-key-rotation.md) | Vault Key のローテーション | 決定 | 2026-12-09 |
| [0014](0014-browser-extension-scope-and-threat-model.md) | ブラウザ拡張（Chrome）の守る範囲：拡張の中で復号し、ログイン情報の Vault だけを出す | 決定（2026-12-18 追記） | 2026-12-09 |
| [0015](0015-passkey-second-factor.md) | ログインの 2 つ目の要素にパスキー（WebAuthn）を足す | 決定 | 2026-12-10 |
| [0016](0016-account-lifecycle.md) | アカウントの基本機能（登録の事前の確認と招待、マスターパスワードとメールアドレスの変更、忘れたときの道、削除） | 決定 | 2026-12-10 |
| [0017](0017-passkey-prf-unlock-and-account-key.md) | パスキーの PRF 拡張で、マスターパスワードなしにデータを開く（Account Key を足す） | 決定 | 2026-12-10 |
| [0018](0018-recovery-key.md) | マスターパスワードを忘れたときの復旧キー（Account Key に復旧キーのラップを足す） | 決定 | 2026-12-10 |
| [0019](0019-account-key-rotation.md) | Account Key の作り直し（全 Vault のローテーションと合わせた段階式の切り替え） | 決定 | 2026-12-10 |
| [0020](0020-vault-creation-with-windows-agent.md) | Windows 常駐エージェントを使う環境での Vault の作成 | 決定（2026-12-18 追記） | 2026-12-11 |
| [0021](0021-cli-login-and-unlock-by-approval.md) | WebUI の承認で CLI にログインし、Windows Hello で Vault を解錠する | 決定 | 2026-12-11 |
| [0022](0022-linux-unlock-keyring.md) | 期限付きの解錠鍵をアカウント専用の鍵束に置く | 決定 | 2026-12-11 |
| [0023](0023-extension-passkey-prf-unlock.md) | ブラウザ拡張のロックを、パスキー（PRF）で解除する | 提案 | 2026-12-23 |
