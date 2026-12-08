# serk-win-agent

Windows の常駐エージェント（`serk-win-agent.exe`）と、WSL2 から使うブリッジ（`serk-wsl-bridge.exe`）。
設計は [ADR 0004](../../docs/adr/0004-windows-hello-wsl-ipc-and-approval.md)、PoC の検証は
[win-hello-wsl-poc.md](../../docs/research/win-hello-wsl-poc.md) にある。

```text
WSL2 の serk ──stdin/stdout──▶ serk-wsl-bridge.exe ──Named Pipe──▶ serk-win-agent.exe ──▶ Windows Hello / DPAPI
```

## 構成

| モジュール | 中身 | OS |
|---|---|---|
| `protocol` | 版付き NDJSON、1 行 64 KiB の上限つきの読み取り、値の検査 | 共通 |
| `policy` | Vault 単位の段階承認ポリシー（`policy.json`） | 共通 |
| `engine` | 解錠状態、タイムアウトでの自動ロックとゼロ化、グラント、承認ダイアログの文面 | 共通 |
| `sealed` | アンロック鍵と、それで封印した鍵のファイル（XChaCha20-Poly1305） | 共通 |
| `service` | 1 行のリクエストの処理。Windows Hello・DPAPI・ファイルは `Platform` トレイトの向こう | 共通 |
| `pipe` | パイプ名と DACL（SDDL） | 共通 |
| `win` | Named Pipe、Windows Hello、DPAPI、2 つの実行ファイルの本体（unsafe はここだけ） | Windows |

## プロトコル（v1）

1 行 1 つの JSON（NDJSON）。リクエストには必ず `"v":1` を入れ、`"id"`（任意の整数）は応答に写す。
1 行の上限は 64 KiB で、超えた行は改行まで読み捨てて `bad_request` を 1 回だけ返す。

| `cmd` | 引数 | ダイアログ |
|---|---|---|
| `ping` | なし | 出ない |
| `status` | なし | 出ない |
| `unlock` | なし | 出る（解錠） |
| `lock` | なし | 出ない |
| `authorize` | `vault_id`、`item_id`?、`operation`（`read`／`write`）、`declared_caller`?（`pid`?、`command`?）、`intent`?、`grant_secs`? | 高機密 Vault のときだけ出る |
| `store_key` | `key_id`、`vault_id`、`material`（base64、4096 バイトまで）、`persist`?、`declared_caller`?、`intent`?、`grant_secs`? | 高機密 Vault のときだけ出る（書き込みとして） |
| `get_key` | `key_id`、`item_id`?、`declared_caller`?、`intent`?、`grant_secs`? | 高機密 Vault のときだけ出る（読み取りとして） |
| `shutdown` | なし | 出ない |

応答は `{"v":1,"id":…,"ok":true,"result":{…}}` か `{"v":1,"id":…,"ok":false,"error":{"code":…,"message":…}}`。
`code` は `bad_request`・`unsupported_version`・`locked`・`denied`・`not_found`・`hello_unavailable`・
`unlock_key_unavailable`・`internal`。

- `declared_caller` と `intent` は WSL 側の**自己申告**で、エージェントは確かめられない。承認ダイアログには「申告・未確認」と書き、無ければ「不明」と出す
- エージェントが確かめるのは、パイプの相手（ブリッジ）の PID と、そのトークンのユーザーが自分と同じこと
- `grant_secs` を付けて承認されると、その Vault・操作に限って、その秒数（`max_grant_secs` で切り詰め、解錠の期限を越えない）だけダイアログを省く。省略か 0 なら今回のみ

## ポリシー（`%LOCALAPPDATA%\serk\agent\policy.json`）

```json
{
  "unlock_timeout_secs": 900,
  "max_grant_secs": 900,
  "unlock_method": "key_credential",
  "default_vault": { "require_prompt_every_time": false },
  "vaults": { "prod": { "require_prompt_every_time": true, "display_name": "本番" } }
}
```

- 起動時に 1 回だけ読む。IPC からは変えられない。解釈できなければ起動しない（緩いポリシーで動かさない）
- `unlock_method` が `key_credential`（既定）なら、`KeyCredentialManager` の鍵で固定のチャレンジに署名させ、署名から作った値を DPAPI のエントロピーにする。`consent` なら `UserConsentVerifier` で本人確認してから DPAPI だけで取り出す

## ビルドと確認

```bash
cargo test -p serk-win-agent
cargo clippy -p serk-win-agent --target x86_64-pc-windows-gnu --all-targets -- -D warnings
cargo build --release -p serk-win-agent --target x86_64-pc-windows-gnu
```

## 人が応答する確認（自動では流さない）

Windows の画面に Windows Hello のダイアログが出る。本番のデータを汚さないよう、専用のパイプ名と
データのフォルダで起動する。

```bash
R=target/x86_64-pc-windows-gnu/release
D=$(mktemp -d)
echo '{"vaults":{"prod":{"require_prompt_every_time":true,"display_name":"本番"}}}' > "$D/policy.json"
P='\\.\pipe\serk-agent-manual'
"$R/serk-win-agent.exe" --pipe "$P" --data-dir "$(wslpath -w "$D")" &

# 1. 解錠（key_credential では、初回は鍵の作成と署名で 2 回ダイアログが出る）
echo '{"v":1,"id":1,"cmd":"unlock"}' | "$R/serk-wsl-bridge.exe" --pipe "$P"
# 2. 通常の Vault はダイアログなし、高機密の Vault はダイアログ（文面に Vault・操作・申告・接続元が出る）
{
  echo '{"v":1,"id":2,"cmd":"store_key","key_id":"dev-key","vault_id":"dev","material":"AQID","persist":true}'
  echo '{"v":1,"id":3,"cmd":"get_key","key_id":"dev-key"}'
  echo '{"v":1,"id":4,"cmd":"store_key","key_id":"prod-key","vault_id":"prod","material":"BAUG","persist":true,"intent":"初期設定"}'
  echo '{"v":1,"id":5,"cmd":"get_key","key_id":"prod-key","declared_caller":{"pid":1,"command":"serk read"},"intent":"deploy","grant_secs":120}'
  echo '{"v":1,"id":6,"cmd":"get_key","key_id":"prod-key"}'
} | "$R/serk-wsl-bridge.exe" --pipe "$P"
# 3. ロックしてから解錠し直すと、persist した鍵が戻る
printf '%s\n' '{"v":1,"cmd":"lock"}' '{"v":1,"cmd":"unlock"}' '{"v":1,"cmd":"status"}' | "$R/serk-wsl-bridge.exe" --pipe "$P"
# 後片付け
echo '{"v":1,"cmd":"shutdown"}' | "$R/serk-wsl-bridge.exe" --pipe "$P"
rm -rf "$D"
```

期待する結果：

- 2 の id 5 は承認ダイアログが出て、承認すると `grant_expires_in_secs` が 120、id 6 はダイアログなしで `via` が `grant`
- ダイアログを取り消すと `denied`
- 3 の `unlock` で `restored_keys` が 2

`key_credential` で作った鍵 `serk-win-agent-unlock-v1` は、Windows の「設定」の Windows Hello からは消せない。
消すときは PoC の `key_delete` と同じく `KeyCredentialManager::DeleteAsync` を呼ぶ（いまはコマンドを用意していない）。
