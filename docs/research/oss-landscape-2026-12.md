# 調査報告：同思想のセルフホスト型シークレットマネージャー OSS（2026-12-08 時点）

## 1. 結論

**「セルフホスト × 高速バックエンド × 軽量 WebUI × ゼロ知識 × 強い CLI × Windows Hello / WSL の IPC 連携」をすべて満たす OSS は見つからなかった。最も近いのは Sotto（Rust 統一のコア＋WASM、Axum サーバ、React + Vite の SPA、ゼロ知識、`run` で注入する CLI）で、技術構成は今回の方針とほぼ同じだが、pre-1.0・27 スター・Windows Hello と WSL の連携は無い。**

Windows Hello と WSL の連携は、どのシークレットマネージャーも「Windows 側の exe を WSL interop で呼ぶ」か「named pipe を Unix socket に中継する」のどちらかで済ませており、シークレットの CLI 全体を Hello で守る作りの OSS は無い。自作する理由は、この連携と「1 バイナリで CLI と SPA とサーバを揃えた完成度」の 2 点に残る。

数値は GitHub API で 2026-12-08 に取得した（スター数、最終 push、言語、ライセンス）。機能は README と公式ドキュメントで確認し、確認できなかった点は「未確認」と記した。

---

## 2. 候補の比較表

凡例：◯ 対応 / △ 一部 / ✕ 非対応 / ？ 未確認。「最終 push」は GitHub の `pushed_at`。

### 2-1. 開発者向けシークレットマネージャー

| 名称 | 実装言語 / WebUI | セルフホスト | ゼロ知識 | CLI（読み書き・注入） | Windows Hello / WSL | 最終 push・★ |
|---|---|---|---|---|---|---|
| [Sotto](https://github.com/getsotto/sotto) | Rust（コア・CLI・Axum サーバ・WASM）/ React + Vite | ◯（Apache-2.0、制限なし） | ◯（XChaCha20-Poly1305、X25519、コアを WASM でブラウザと共有） | ◯ `set/get/import/export/run`、環境、マシントークン、MCP | ✕（記載なし） | 2026-12-07・27 |
| [Phase](https://github.com/phasehq/console) | Python + TypeScript / CLI は Go | ◯ | ◯（libsodium、X25519、XChaCha20-Poly1305、Argon2id） | ◯ `phase run`、同期（[phasehq/cli](https://github.com/phasehq/cli)） | ✕ | 2026-12-07・962 |
| [Infisical](https://github.com/Infisical/infisical) | TypeScript / React | ◯ | ✕（サーバ側 AES-256 暗号化、ルートキーは環境変数） | ◯ `infisical run`、多数の同期先 | ✕ | 2026-12-08・33,066 |
| [OpenBao](https://github.com/openbao/openbao) | Go / Ember（未確認） | ◯ | ✕（サーバ側暗号化） | ◯ | ✕ | 2026-12-04・9,511 |
| [HashiCorp Vault](https://github.com/hashicorp/vault) | Go | ◯ | ✕ | ◯ | ✕ | 2026-12-05・36,615 |
| [Dopbase](https://github.com/dophq/dopbase) | Rust（サービスと CLI）/ Vue（1 バイナリ同梱）、SQLite | ◯ | ✕（DB とマスターキーファイルの両方があると全復号可能） | ◯ 実行時注入、AI エージェント用トークン | ✕（macOS と Linux のみ） | 2026-12-07・271 |
| [EnvKey](https://github.com/envkey/envkey) | TypeScript | ◯ | ◯ | ◯ | ✕ | 2024-08-01・675（更新停止に近い） |
| [dotenvx](https://github.com/dotenvx/dotenvx) | Rust + JS | サーバ不要 | ◯（暗号化した `.env` をコミット） | ◯ `dotenvx run` | ✕ | 2026-12-07・5,903 |
| [fnox](https://github.com/jdx/fnox) | Rust | サーバ不要 | プロバイダ次第（age、1Password 等） | ◯ `fnox.toml` で注入 | ✕ | 2026-12-07・2,462 |
| [secretspec](https://github.com/cachix/secretspec) | Rust | サーバ不要 | プロバイダ次第 | ◯ 宣言的な注入 | ✕ | 2026-12-05・1,710 |
| [SOPS](https://github.com/getsops/sops) | Go | サーバ不要 | ◯（age / KMS） | ◯ | ✕ | 2026-12-07・23,992 |
| [dotsafe](https://github.com/starc007/dotsafe) | Rust コア + デスクトップアプリ | サーバ無し（iCloud・S3・WebDAV 同期） | ◯ | ◯ `run`、Vercel・Workers への push | Touch ID のみ（Windows 非対応）、有料 | 2026-12-04・28 |

### 2-2. パスワードマネージャー / Bitwarden 互換

| 名称 | 実装言語 / WebUI | セルフホスト | ゼロ知識 | CLI | Windows Hello / WSL | 最終 push・★ |
|---|---|---|---|---|---|---|
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | Rust / 公式 Bitwarden Web Vault（Angular）同梱 | ◯ | ◯（Bitwarden プロトコル） | 公式 `bw`（Node）か `rbw` | クライアント次第 | 2026-12-06・72,260 |
| [Bitwarden](https://github.com/bitwarden/server) | C# / Angular（[clients](https://github.com/bitwarden/clients)） | ◯ | ◯ | ◯ `bw`、Secrets Manager の `bws`（Rust） | デスクトップは Windows Hello 解錠。公式ヘルプに WSL の記載なし | 2026-12-08・20,803 |
| [nodewarden](https://github.com/shuaiplus/nodewarden) | TypeScript（Cloudflare Workers） | ◯（Workers） | ◯（Bitwarden 互換） | 公式クライアント | ✕ | 2026-12-07・4,463 |
| [rbw](https://github.com/doy/rbw) | Rust（CLI + `rbw-agent`） | Bitwarden / Vaultwarden に接続 | ◯ | ◯（agent が Unix socket で鍵を保持、SSH agent 内蔵） | ✕（Windows 対応記載なし） | 2025-12-31・1,629 |
| [Goldwarden](https://github.com/quexten/goldwarden) | Go | 接続側 | ◯ | ◯、SSH agent、Linux 生体認証 | ✕（Linux 以外は未テスト） | 2025-08-25・988 |
| [Keyguard](https://github.com/AChep/keyguard-app) | Kotlin Multiplatform | 接続側 | ◯ | ✕ | 未確認 | 2026-12-07・3,746 |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | C++ / Qt（Web UI なし） | ファイル | ◯ | ◯ `keepassxc-cli` | Windows Hello quick unlock あり。WSL 連携なし | 2026-12-07・30,454 |
| [Passbolt](https://github.com/passbolt/passbolt_api) | PHP / ブラウザ拡張 | ◯ | ◯（OpenPGP） | ◯（Go CLI、未確認） | ✕ | 2026-12-07・6,268 |
| [Padloc](https://github.com/padloc/padloc) | TypeScript | ◯ | ◯ | 未確認 | ✕ | 2026-12-07・2,948 |
| [Proton Pass CLI](https://github.com/protonpass/pass-cli) | Rust | ✕ | ◯ | ◯ | 未確認 | 2026-12-04・472 |
| [gopass](https://github.com/gopasspw/gopass) | Go | git | ◯（GPG / age） | ◯ | ✕ | 2026-12-07・7,358 |

### 2-3. 2024〜2026 年に出た Rust 製の新しいもの（★は少ない）

| 名称 | 概要 | 最終 push・★ |
|---|---|---|
| [Passback](https://github.com/rezmoss/Passback) | Rust 1 バイナリで CLI・ローカル Web UI・セルフホスト同期サーバ。ゼロ知識、Argon2id + 128bit Secret Key、署名つきハッシュチェーンで改ざん検知。まだ実運用不可と README に明記 | 2026-12-07・1 |
| [Zann](https://github.com/constXife/zann) | 個人・小規模チーム向けセルフホスト型。クライアント側暗号化、CI/CD 用 CLI、OIDC | 2026-11-26・7 |
| [lightbws](https://github.com/ca-x/lightbws) | Bitwarden Secrets Manager の Rust 製セルフホスト | 2026-11-06・8 |

---

## 3. 設計上参考になるプロジェクトの深掘り

- **Sotto**：Rust 暗号コアを 1 つ書き、CLI（ネイティブ）とブラウザ（`wasm-bindgen`）で共有。golden vector、fuzzing、Kani による検証まで導入。サーバは Axum で暗号文保管と ETag 付き versioned write に徹する。
- **Vaultwarden**：Rust + SQLite で軽量なセルフホスト運用の基準。ただし WebUI は Angular 版の同梱で重く、Bitwarden プロトコル制約を受ける。
- **rbw**：`rbw-agent` が Unix socket で解錠鍵を保持する設計が、Linux / macOS 向けエージェントの手本になる。
- **Passback**：1Password と同じ「マスターパスワード + 128bit Secret Key」の二要素鍵導出、署名付きハッシュチェーン、reproducible build / Sigstore / SLSA / SBOM が参考になる。
- **bwssh / touchenv**：
  - [bwssh](https://github.com/luoxiaoxin123/bwssh)（C#、★42）：鍵使用ごとに呼び出し元プロセス連鎖を表示して承認し、「15 分だけ同じプロセスに許可」が可能。ローカルデータは DPAPI 保護＋Windows Hello 解錠。
  - [touchenv](https://github.com/ptrinh/touch-env)（Swift、★16）：Windows Hello（TPM）鍵で暗号化し、AI エージェントには `--intent` を必須にして回数と期限つき grant を発行。

---

## 4. Windows Hello × WSL2 の IPC 連携と落とし穴

| 方式 | 仕組み | 実装例 |
|---|---|---|
| A. Windows exe を WSL interop で直接呼ぶ | WSL から `op.exe` や `ssh.exe` を呼ぶ | 1Password（公式ドキュメントで WSL Linux CLI からの生体認証連携は非対応とし、`op.exe` 呼び出しを推奨） |
| B. named pipe を Unix socket に中継 | `socat` + `npiperelay.exe` | [npiperelay](https://github.com/jstarks/npiperelay)（2023 年以降更新停止） |
| C. 常駐プロセス・ブリッジの stdin / stdout で中継 | WSL から Windows プロセスを起動し標準入出力で Named Pipe へ中継 | [wsl2-ssh-agent](https://github.com/mame/wsl2-ssh-agent)（Go、★295） |
| D. Windows の `AF_UNIX` socket | WSL1 のみ動作。WSL2 の VM からは interop 不可 | [wsl-ssh-agent](https://github.com/rupor-github/wsl-ssh-agent)（Go、★575） |
| E. 1 回ごとに Windows CLI を起動して Hello 署名 | PAM module から Windows 小型 exe を interop 呼び出し | [312-dev/wsl-hello-sudo](https://github.com/312-dev/wsl-hello-sudo)（Rust、2026-11-16） |

### 実装時の落とし穴

- **Windows 11 24H2 / 25H2 の不具合**：`KeyCredentialManager::RequestCreateAsync` に `FailIfExists` を渡すと `0x80098044` エラーになるため、先に `OpenAsync` で存在確認してから作成する回避が必要（`312-dev/wsl-hello-sudo` で確認）。
- **Smart App Control**：有効な Windows 11 環境では未署名の自前ビルド `.exe` が実行できないため、配布時はコード署名が前提になる。
- **WSL2 の `AF_UNIX` 制約**：WSL2 からは Windows の `AF_UNIX` ソケットに直接接続できないため、interop で薄い Windows ブリッジを起動して stdin/stdout 経由で Named Pipe へ中継する方式が最も依存が少ない。
- **`openssh-ssh-agent` パイプの競合**：Windows 標準の ssh-agent や Bitwarden と同じパイプ名は同時に 1 プロセスしか持てない。
