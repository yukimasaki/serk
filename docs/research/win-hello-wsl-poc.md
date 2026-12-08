# Windows Hello × WSL2 IPC 連携の PoC 検証（2026-12）

**WSL2 → interop で起動したブリッジ `.exe` → Named Pipe → Windows 常駐エージェント、の経路は実機で動き、`hello_check`（Windows Hello の利用可否の確認）まで通った。往復時間はブリッジを 1 回ずつ起動すると中央値 86〜92 ms、ブリッジを 1 本起動したまま流すと中央値 0.23 ms で、時間のほとんどは WSL interop のプロセス起動にかかる。本番の `serk` CLI は、ブリッジを使い回す設計にする。**

`hello_verify`（Windows Hello のダイアログを出す本人確認）は人の応答が要るので、自動では流していない。手元で試す手順は「6. `hello_verify` を手元で試す」にある。

[ADR 0004](../adr/0004-windows-hello-wsl-ipc-and-approval.md) の決定 1（Windows 常駐エージェント + WSL2 interop ブリッジ）と決定 3（`0x80098044` の回避）を、最小の実装で確かめるのが目的。PoC のコードは [`poc/win-hello-wsl/`](../../poc/win-hello-wsl/) にある。

## 1. 検証環境

| 項目 | 値 |
|---|---|
| Windows | Windows 11 26H2（ビルド 10.0.26300） |
| WSL2 のカーネル | 6.18（microsoft-standard-WSL2） |
| Rust | 1.100.1、ターゲット `x86_64-pc-windows-gnu` |
| リンカ | mingw-w64 GCC 13（`x86_64-w64-mingw32-gcc`） |
| クレート | `windows` 0.101、`windows-future` 0.101、`serde_json` |
| Smart App Control | 無効（レジストリ `VerifiedAndReputablePolicyState` = 0） |
| Windows Hello | 設定済み（`hello_check` で `available`） |

検証した Windows は 26H2 で、ADR 0004 が挙げる不具合の版（24H2 / 25H2）ではない。

## 2. クロスビルド

WSL2（Linux）から Windows 向けの `.exe` を作る。MSVC は使わず、mingw-w64 の GNU ターゲットにした。

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64        # x86_64-w64-mingw32-gcc
cd poc/win-hello-wsl
cargo build --release --target x86_64-pc-windows-gnu
```

- 追加の設定（`.cargo/config.toml` のリンカ指定）は要らなかった。`windows` クレートは import ライブラリを自前で持つ（`windows-link` の raw-dylib）ので、Windows SDK も要らない
- `Cargo.toml` に空の `[workspace]` を置き、リポジトリのルートのワークスペースから独立させた
- release ビルド（`opt-level = "z"`、LTO、strip）の大きさは、エージェントが約 370 KB、ブリッジが約 310 KB
- `windows` クレートは Windows ターゲットのときだけ依存に入れ（`[target.'cfg(windows)'.dependencies]`）、プロトコルと SDDL の組み立てを Linux ホストの `cargo test` で検証できるようにした

| 検査 | 結果 |
|---|---|
| `cargo fmt --check` | 通過 |
| `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | 通過 |
| `cargo clippy --all-targets -- -D warnings`（Linux ホスト） | 通過 |
| `cargo test`（Linux ホスト） | 14 件通過 |

## 3. 構成とプロトコル

```text
WSL2 のシェル ──stdin/stdout──▶ serk-poc-bridge.exe ──Named Pipe──▶ serk-poc-agent.exe ──WinRT──▶ Windows Hello
                (WSL interop)      （Windows プロセス）                （常駐、Windows プロセス）
```

- パイプ名は `\\.\pipe\serk-poc-<現在ユーザーの SID>`。ユーザー名ではなく SID にしたのは、ユーザー名が空白や非 ASCII を含み得るうえ、改名やドメインの違いで同じ名前が別人を指すことがあるため
- やりとりは NDJSON（1 行 1 JSON）。ブリッジは stdin の 1 行を送り、応答の 1 行を stdout に返す。stdin が閉じたら終了するので、1 リクエストでも複数行のストリームでも使える
- 1 行の上限は 64 KiB で、エージェントとブリッジの両方が守る。上限を超えた行は改行まで読み捨て、その行に `bad_request` を 1 回だけ返す（途中で打ち切ると、行の残りが次のリクエストとして解釈され、ブリッジを使い回したときに応答の対応がずれるため）。ブリッジは、上限を超えた stdin の行をエージェントに送らず、自分で `bad_request` を返す。解釈できない行と UTF-8 でない行も `bad_request` で返す
- エラーの文には入力の中身を写さない（秘密が混ざってもログに残さないため）
- `pipe_client_pid` は、パイプの相手の PID。WSL から使うときは Windows 側のブリッジの PID で、WSL 側で要求を出したプロセスの PID ではない（8 章の 4）

| `cmd` | 中身 | Windows Hello のダイアログ |
|---|---|---|
| `ping` | エージェントの PID、パイプの相手の PID（`pipe_client_pid`、`GetNamedPipeClientProcessId`）、時刻 | 出ない |
| `hello_check` | `KeyCredentialManager::IsSupportedAsync` と `UserConsentVerifier::CheckAvailabilityAsync` | 出ない |
| `hello_verify` | `mode` が `consent`（既定）か `key` | 出る |
| `key_delete` | `key` 方式で作った鍵 `serk-poc` を消す | 出ない |
| `shutdown` | エージェントを終了させる（PoC の後片付け用） | 出ない |

## 4. 実測した往復時間

エージェントを起動したまま、`ping` の往復を 3 つの区間で測った（ウォームアップの数回を除く）。測り方は `scripts/spawn_bench.py` とブリッジの `--bench` にある。

| 区間 | 回数 | 最小 | 中央値 | 最大 |
|---|---|---|---|---|
| Named Pipe だけ（Windows 内、`--bench`、3 回測定） | 1000 × 3 | 6.8〜8.2 µs | 9.8〜10.5 µs | 55〜402 µs |
| WSL2 から 1 本のブリッジに stdin で流す | 1000 | 0.17 ms | 0.23 ms | 0.53 ms |
| WSL2 からリクエストごとにブリッジを起動（`.exe` が WSL のファイルシステム上、2 回測定） | 50 × 2 | 76〜80 ms | 86〜92 ms | 118〜119 ms |
| WSL2 からリクエストごとにブリッジを起動（`.exe` を NTFS 上に置いた場合） | 50 | 37 ms | 51 ms | 125 ms |
| 参考：WSL2 から `cmd.exe /c exit` を起動 | 20 | 38 ms | 43 ms | 53 ms |

- 往復時間のほとんどは、WSL interop で Windows のプロセスを起動する時間で、Named Pipe の往復は 10 µs 前後にとどまる
- `.exe` が WSL のファイルシステム（`\\wsl.localhost\...` として Windows から見える）にあると、NTFS 上に置いた場合より起動が 40 ms ほど遅い。Windows 側が 9P 経由で実行ファイルを読むためとみられる
- 1 本のブリッジを起動したまま流せば、1 往復は 0.2〜0.3 ms で、CLI の操作で体感できる遅れにはならない

### WSL2 のメモリ断片化による起動の失敗

最初の測定で、ブリッジの起動が `UtilAcceptVsock: accept4 failed 110` で失敗した。カーネルのログに `page allocation failure: order:7` が出ていて、WSL の VM で連続した 512 KB の空きメモリが無くなり、interop の vsock の接続を作れなかった。キャッシュを解放してメモリを詰め直す（`echo 3 > /proc/sys/vm/drop_caches`、`echo 1 > /proc/sys/vm/compact_memory`）と直った。

`serk` の CLI は、この失敗をブリッジの起動の失敗として、利用者が対処できる文で返す必要がある。ブリッジを使い回す設計なら、起動の回数が減り、この失敗に当たる機会も減る。

## 5. Named Pipe の ACL

### 設計

エージェントは、SDDL から作ったセキュリティ記述子でパイプを作る。

```text
O:<ユーザーSID>D:P(A;;GA;;;<ユーザーSID>)(A;;GA;;;SY)
```

| 要素 | 意味 |
|---|---|
| `O:<ユーザーSID>` | 所有者を現在ユーザーにする。ブリッジ側で所有者を照合する |
| `D:P` | 保護された DACL。親からの継承を受けない |
| `(A;;GA;;;<ユーザーSID>)` | 現在ユーザーだけにフルアクセス |
| `(A;;GA;;;SY)` | SYSTEM |

既定の DACL は Everyone に読み取りを与えるので、明示した。Everyone（`WD`）・Authenticated Users（`AU`）・Anonymous（`AN`）・Builtin Users（`BU`）が入っていないことは、ホストの単体テストで確かめている。SID 文字列は SDDL に埋め込む前に形を検査し、SDDL の注入を防ぐ。

パイプには、ほかに次の指定を付けた。

| 指定 | 側 | 目的 |
|---|---|---|
| `PIPE_REJECT_REMOTE_CLIENTS` | エージェント | ネットワーク越しの接続（SMB）を断る |
| `FILE_FLAG_FIRST_PIPE_INSTANCE`（最初のインスタンスだけ） | エージェント | 同名のパイプが既にあれば起動に失敗させ、別プロセスの先回り（パイプの乗っ取り）に気づく |
| `ERROR_NO_DATA` の扱い | エージェント | クライアントが接続してすぐ切断すると、`ConnectNamedPipe` が `ERROR_NO_DATA` を返す。そのインスタンスだけを閉じて次の接続を待つ。閉じる前に代わりのインスタンスを作り、パイプ名が一瞬でも消えないようにする（消えると別プロセスが同名のパイプを先に作れる） |
| 所有者 SID の照合（`GetSecurityInfo` + `EqualSid`） | ブリッジ | 接続したパイプの所有者が自分でなければ、何も送らずに終了する（終了コード 4） |
| `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | ブリッジ | サーバーにクライアントの識別だけを許し、なりすまし（impersonation）をさせない |

### 実機での確認

- ブリッジの `--show-sddl` で、作られたパイプの記述子を読み出すと `O:<ユーザーSID>D:P(A;;FA;;;<ユーザーSID>)(A;;FA;;;SY)` だった（`GA` は OS がパイプ向けの `FA` に写す）。PowerShell 5 の `Get-Acl` はパイプのパスを読めなかったので、診断用にブリッジへ足した
- エージェントを 2 つ起動すると、2 つ目は `CreateNamedPipeW: 0x80070005`（アクセス拒否）で終了した。`FILE_FLAG_FIRST_PIPE_INSTANCE` が効いている
- エージェントが動いていないときのブリッジは、`agent is not running` を出して終了コード 3 で終わる
- 不明なコマンドと JSON として読めない行は `bad_request` で返り、同じ接続の後続のリクエストはそのまま処理された
- 70000 バイトの行のあとに `ping` を送ると、ブリッジ経由でも、ブリッジを通さずパイプに直接書いても、`bad_request`（`line too long`）が 1 回だけ返り、続く `ping` に正しく応答した
- パイプに接続してすぐ切断するクライアントを 300 回続けても、エージェントは終了せず、続く `ping` に応答した。`ERROR_NO_DATA` は接続のタイミング次第で起きるので、この 300 回でその分岐を通ったかは確かめられていない
- 常駐のエージェントを動かしたまま `scripts/try-hello-verify.sh key-delete` を 2 本同時に流すと、どちらも自分専用のパイプのエージェントから応答を受け取り、常駐のエージェントは止まらなかった
- 別のユーザーから接続を断られることは、検証機にほかのユーザーがいないため確かめていない

## 6. Windows Hello の呼び出し

### `hello_check`（実機で確認）

```json
{"ok":true,"result":{"consent_availability":"available","consent_error":null,"key_credential_error":null,"key_credential_supported":true}}
```

WSL interop から起動したエージェントの中で、WinRT（`RoInitialize(RO_INIT_MULTITHREADED)` のうえで `IAsyncOperation::join()`）が問題なく動いた。

### `hello_verify` の 2 つの方式

| `mode` | 使う API | 用途 |
|---|---|---|
| `consent`（既定） | `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`（前面のウィンドウが取れないときは `UserConsentVerifier::RequestVerificationAsync`） | 鍵を作らない本人確認。「今回だけ許可」のような都度承認に向く |
| `key` | `KeyCredentialManager::OpenAsync` → 無ければ `RequestCreateAsync` → `KeyCredential::RequestSignAsync` | TPM に置いた鍵でチャレンジに署名させる。署名の時点でダイアログが出る。アンロック鍵の保護に向く |

`consent` で interop の ForWindow 版を使うのは、デスクトップアプリから素の `RequestVerificationAsync` を呼ぶと、ダイアログが前面に出ないことがあるため。親にするウィンドウは `GetForegroundWindow` で取る（呼び出した端末のウィンドウになることが多い）。

### Windows 11 24H2 / 25H2 の `0x80098044` の回避

`RequestCreateAsync` に `FailIfExists` を渡すと、24H2 / 25H2 で `0x80098044` になる。PoC の `key` 方式は次の順で回避する（`src/win.rs` の `key_verify`）。

1. `KeyCredentialManager::OpenAsync("serk-poc")` で既存の鍵を探す
2. `Success` なら、その鍵を使う（作らない）
3. `NotFound` のときだけ `RequestCreateAsync("serk-poc", ReplaceExisting)` で作る。`FailIfExists` は渡さない。直前に無いことを確かめているので、`ReplaceExisting` でも既存の鍵を消さない
   - 1 から 3 の作成の完了までは、名前付き mutex（`Local\serk-poc-key-provision-<ユーザーSID>`）で直列化する。直列化しないと、別々の接続（同じエージェントの別スレッドや、別プロセスのエージェント）がともに `NotFound` を受け取り、後から走った `ReplaceExisting` が先に作られた鍵を上書きする。`key_delete` も同じ mutex を取る
4. それ以外の状態（`SecurityDeviceLocked` など）は、作らずにエラーで返す
5. `CryptographicBuffer::GenerateRandom(32)` のチャレンジに `RequestSignAsync` で署名させ、状態と署名の長さを返す（署名そのものは返さない）

この回避は、実装したが、不具合の出る版（24H2 / 25H2）では動かしていない。検証機が 26H2 であることと、`hello_verify` を自動では流していないことによる。`key_delete`（`DeleteAsync`）は、鍵が無いときに `0x8009000D`（NTE_NO_KEY）を返すことを実機で確かめ、「元から無い」として扱うようにした。

### `hello_verify` を手元で試す

`cargo build --release --target x86_64-pc-windows-gnu` のあと、`poc/win-hello-wsl` で次を 1 つ流す。スクリプトは、この実行専用のパイプ名（`serk-poc-try-<PID>-<乱数>`）でエージェントを起動し、本人確認を 1 回頼み、そのパイプにだけ終了要求を送る。常駐のエージェントや、同時に動いている別のスクリプトのエージェントは止めない。Windows の画面に Windows Hello のダイアログが出るので、顔・指紋・PIN で応答する。

```bash
scripts/try-hello-verify.sh            # consent 方式
scripts/try-hello-verify.sh key        # key 方式（鍵 serk-poc を作って署名する）
scripts/try-hello-verify.sh key-delete # key 方式で作った鍵を消す
```

成功すれば `"verified":true` が返る。ダイアログを取り消すと、`consent` は `"result":"canceled"`、`key` は `"sign_status":"user_canceled"` が返る。

## 7. Smart App Control

検証機は Smart App Control が無効で、未署名の `.exe`（エージェントとブリッジ）は WSL のファイルシステム上からも NTFS 上からも、ブロックされずに起動した。Smart App Control が有効な環境でブロックされるかは、この PoC では確かめていない。ブロックされると、WSL 側からはブリッジの起動の失敗として見えるので、本番の CLI はその場合の案内を出す必要がある。ADR 0004 のとおり、配布するバイナリはコード署名を前提にする。

## 8. 本番の `serk-win-agent` への提言

1. **ブリッジは CLI の 1 回の実行で 1 本だけ起動し、複数のリクエストを流す。** 1 リクエストごとに起動すると 1 往復が 90 ms 前後になり、`serk run` のように複数のアイテムを読む操作で積み上がる。シェルを越えて使い回すなら、WSL 側に Unix Domain Socket を持つ軽い中継（`rbw-agent` 型）を置き、その裏でブリッジを 1 本だけ保つ形が考えられる
2. **ブリッジの `.exe` は NTFS 上（`%LOCALAPPDATA%\serk\bin` など）に置く。** WSL のファイルシステム上から起動すると 40 ms ほど遅い。インストーラか初回起動時に写す
3. **パイプの DACL は、ユーザー SID ではなくログオン SID（`S-1-5-5-X-Y`）で絞ることも検討する。** ユーザー SID だと、同じユーザーの別のログオンセッション（サービスとして動くプロセス、`runas /netonly` など）からも開ける
4. **エージェントは接続の相手を確かめる。ただし、パイプの相手（ブリッジ）と WSL 側の要求元を取り違えない。** PoC は `GetNamedPipeClientProcessId` で PID を取るだけ。本番は `ImpersonateNamedPipeClient` でクライアントのトークンを取り、ユーザー SID と整合性レベルを照合する。
   - WSL から中継する構成では、`GetNamedPipeClientProcessId` が返すのは Windows 側のブリッジの PID で、WSL 側で要求を出したプロセス（`serk` CLI やそれを呼んだ AI エージェント）の PID ではない。ブリッジを使い回すと、別々の要求元でも同じ PID になる。この PID を承認ダイアログ（ADR 0004 の決定 2）の呼び出し元として出してはいけない
   - WSL 側の要求元（PID、コマンド、`--intent`）は、CLI がリクエストに書いて送るしかない。エージェントからは確かめられない自己申告なので、承認画面では「申告」と明示して出し、書かれていないときは「不明」と出す。確かめられた情報として扱うのは、ブリッジの PID とトークン（Windows 側のユーザー）だけにする
5. **ブリッジはパイプの所有者を照合し続ける。** 照合しないと、先に同名のパイプを作ったプロセスに、承認の要求やアイテムの名前を送ってしまう
6. **プロトコルに版と要求の上限を入れる。** PoC の NDJSON に、版の番号、要求の大きさの上限（PoC は 64 KiB）、要求ごとのタイムアウトを足す。`hello_verify` のように人の応答を待つ要求は長く待つので、同じ接続の後続の要求を止めない作り（要求ごとのスレッドか非同期）にする
7. **`0x80098044` の回避は、24H2 / 25H2 の実機で確かめてから本番に入れる。** `OpenAsync` → `RequestCreateAsync(ReplaceExisting)` の順は、`OpenAsync` と作成のあいだに別の要求が同名の鍵を作ると上書きする。PoC は名前付き mutex で確認から作成までを直列化した。本番でも、接続ごとのスレッドとプロセスの両方をまたいで直列化する。鍵の名前は serk 専用の接頭辞にして、ほかのアプリと重ならないようにする
8. **ダイアログの親ウィンドウを決める。** `GetForegroundWindow` は、エージェントが常駐で前面のウィンドウが別のアプリのときに、そのアプリを親にしてしまう。本番は、エージェントが自分の非表示ウィンドウを持って親にするか、承認画面を自前で出してから Windows Hello を呼ぶ
9. **WSL2 のメモリ断片化による interop の失敗を、利用者が分かる文で返す。** `UtilAcceptVsock` の失敗はブリッジの起動の失敗として現れる。`serk` は起動に失敗したときに、原因の候補と再試行を案内する

## 9. 残っている確認

- `hello_verify` の両方式を、人が応答して通すこと（手順は 6 章）
- 24H2 / 25H2 の実機で、`key` 方式が `0x80098044` を出さずに鍵を作れること
- Smart App Control が有効な環境で、未署名の `.exe` がブロックされたときに WSL 側に何が返るか
- 別のユーザー・別のログオンセッションから、パイプへの接続が断られること
