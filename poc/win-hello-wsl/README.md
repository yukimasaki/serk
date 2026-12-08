# win-hello-wsl PoC

Windows Hello × WSL2 IPC 連携（[ADR 0004](../../docs/adr/0004-windows-hello-wsl-ipc-and-approval.md)）の最小 PoC。
検証結果は [docs/research/win-hello-wsl-poc.md](../../docs/research/win-hello-wsl-poc.md) にある。

リポジトリのワークスペースからは独立した Cargo プロジェクトで、本番の `serk-win-agent` の実装ではない。

## 構成

| ファイル | 中身 |
|---|---|
| `src/bin/serk-poc-agent.rs` | Windows 側の常駐エージェント。現在ユーザーだけが開ける Named Pipe で NDJSON を受ける |
| `src/bin/serk-poc-bridge.rs` | WSL2 interop から起動するブリッジ。stdin の各行を Named Pipe に送り、応答を stdout に返す |
| `src/win.rs` | Win32 / WinRT の呼び出し（Named Pipe と DACL、Windows Hello） |
| `src/protocol.rs`・`src/pipe.rs`・`src/stats.rs` | プラットフォームに依存しないロジック（Linux ホストでテストできる） |
| `scripts/try-hello-verify.sh` | `hello_verify` を手元で 1 コマンドで試す |
| `scripts/spawn_bench.py` | WSL2 からブリッジを起動する往復時間を測る |

## ビルドと確認

```bash
rustup target add x86_64-pc-windows-gnu      # mingw-w64（x86_64-w64-mingw32-gcc）も要る
cargo build --release --target x86_64-pc-windows-gnu
cargo fmt --check
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
cargo test                                    # ホスト（Linux）でプロトコルと SDDL のロジックを検証
```

## コマンド

```bash
R=target/x86_64-pc-windows-gnu/release
$R/serk-poc-agent.exe &                                   # 待ち受け開始
echo '{"id":1,"cmd":"ping"}'        | $R/serk-poc-bridge.exe
echo '{"id":2,"cmd":"hello_check"}' | $R/serk-poc-bridge.exe
$R/serk-poc-bridge.exe --bench 1000                       # パイプ区間の往復時間
$R/serk-poc-bridge.exe --show-sddl                        # パイプの所有者と DACL
echo '{"cmd":"shutdown"}'           | $R/serk-poc-bridge.exe  # 終了
```

`hello_verify` は Windows の画面に Windows Hello のダイアログを出すので、人が応答する。

```bash
scripts/try-hello-verify.sh            # consent 方式（UserConsentVerifier）
scripts/try-hello-verify.sh key        # KeyCredentialManager 方式（鍵 serk-poc を作って署名）
scripts/try-hello-verify.sh key-delete # key 方式で作った鍵を消す
```

スクリプトは、実行ごとに専用のパイプ名でエージェントを起動し、そのパイプにだけ終了要求を送る。

| `cmd` | 中身 | ダイアログ |
|---|---|---|
| `ping` | エージェントの PID、パイプの相手の PID（`pipe_client_pid`。WSL から使うときはブリッジの PID で、WSL 側の要求元ではない）、時刻を返す | 出ない |
| `hello_check` | `KeyCredentialManager::IsSupportedAsync` と `UserConsentVerifier::CheckAvailabilityAsync` の結果 | 出ない |
| `hello_verify` | `mode` が `consent`（既定）か `key`。本人確認の結果を返す | 出る |
| `key_delete` | `key` 方式で作った鍵 `serk-poc` を消す | 出ない |
| `shutdown` | エージェントを終了させる | 出ない |
