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
| `protocol` | 版付き NDJSON のリクエストとレスポンス、値の検査 | 共通 |
| `framing` | 1 行 64 KiB の上限つきの読み取り、消費済みの領域をゼロ化する読み取りバッファ | 共通 |
| `policy` | Vault 単位の段階承認ポリシー（`policy.json`）と、安全側のポリシー | 共通 |
| `engine` | 解錠状態、自動ロックとゼロ化、グラント、Vault 鍵での暗号化・復号、承認ダイアログの文面 | 共通 |
| `sealed` | アンロック鍵、それで封印した鍵のファイル、ポリシーの MAC | 共通 |
| `service` | 1 行のリクエストの処理。Windows Hello・DPAPI・ファイルは `Platform` トレイトの向こう | 共通 |
| `pipe` | パイプ名と DACL（SDDL） | 共通 |
| `win` | Named Pipe、Windows Hello、DPAPI、親ウィンドウと選択画面、2 つの実行ファイルの本体（unsafe はここだけ） | Windows |

## プロトコル（v1）

1 行 1 つの JSON（NDJSON）。リクエストには必ず `"v":1` を入れ、`"id"`（任意の整数）は応答に写す。
1 行の上限は 64 KiB で、超えた行は改行まで読み捨てて `bad_request` を 1 回だけ返す。

| `cmd` | 引数 | ダイアログ |
|---|---|---|
| `ping` | なし | 出ない |
| `status` | なし | 出ない |
| `unlock` | なし | 出る（解錠） |
| `lock` | なし | 出ない（進行中の解錠も取りやめる） |
| `approve_policy` | なし | 出る（`policy.json` の要約） |
| `authorize` | `vault_id`、`item_id`?、`operation`（`read`／`write`）、共通の引数 | 高機密 Vault のときだけ出る |
| `store_key` | `key_id`、`vault_id`、`material`（Vault 鍵、base64 で 32 バイト）、`persist`?、共通の引数 | 高機密 Vault のときだけ出る（書き込みとして） |
| `decrypt` | `key_id`、`item_id`、`record_kind`?（`item`／`history`）、`revision`（`history` のときだけ必須。履歴の版番号）、`envelope`（`v1:xchacha20poly1305:…`）、共通の引数 | 高機密 Vault のときだけ出る（読み取りとして） |
| `encrypt` | `key_id`、`item_id`、`record_kind`?、`revision`（`history` のときだけ必須）、`plaintext`（base64、32 KiB まで）、共通の引数 | 高機密 Vault のときだけ出る（書き込みとして） |
| `shutdown` | なし | 出ない |

共通の引数は `declared_caller`?（`pid`?、`command`?）、`intent`?、`grant_secs`?。

応答は `{"v":1,"id":…,"ok":true,"result":{…}}` か `{"v":1,"id":…,"ok":false,"error":{"code":…,"message":…}}`。
`code` は `bad_request`・`unsupported_version`・`locked`・`denied`・`not_found`・`crypto_failed`・
`hello_unavailable`・`unlock_key_unavailable`・`internal`。

- **Vault 鍵はエージェントの外に出さない。** `store_key` で預けた鍵は、承認された 1 つのエンベロープの `decrypt`（平文を返す）と `encrypt`（エンベロープを返す）にだけ使う。AAD は `serk-core` と同じ（`vault_id`・`item_id`・`record_kind`、履歴は版番号も。ADR 0008）なので、承認画面に出たアイテム以外の暗号文は復号できない。Vault 鍵のラップ（`vault-key`）は受け付けない
- 鍵を使う操作は、鍵の所属を確かめた時点の解錠に結び付く。承認のあいだにロック・再解錠されたら `locked` を返し、前の判断で別の解錠の鍵を使わない
- `declared_caller` と `intent` は WSL 側の**自己申告**で、エージェントは確かめられない。承認ダイアログには「申告・未確認」と書き、無ければ「不明」と出す。改行に当たる文字（U+2028・U+2029 など）と書式文字は空白に置き換えて 1 行に収める
- エージェントが確かめるのは、パイプの相手（ブリッジ）の PID と、そのトークンのユーザーが自分と同じこと
- `grant_secs` を付けると、本人確認の前に選択画面（［はい］今回のみ／［いいえ］時間付き／［キャンセル］許可しない、既定は今回のみ）を出す。時間付きを選んだときだけ、その Vault・操作に限って、その秒数（`max_grant_secs` で切り詰め、解錠の期限を越えない）ダイアログを省く。時間付きの許可は、ほかの接続からの同じ Vault・操作の要求にも効く（画面にもそう書く）
- 承認ダイアログと選択画面の親は、エージェント自身の非表示ウィンドウにする（前面にある無関係のアプリを親にしない）
- 秘密のフィールド（`material`・`plaintext`）は、エスケープ（`\`）を含まない JSON の文字列で送る。エスケープを含む表記は `bad_request`（展開すると、ゼロ化できない内部バッファに値が書かれるため。base64 はエスケープを要しない）
- `item_id` は承認画面に省略せずに出す。見えない文字（制御文字、半角スペース以外の空白類、双方向・幅の無い書式文字）と前後の空白を含む `item_id` は `bad_request`
- `unlock` は、要求を受けた時点より後に `lock` が来たら、順番待ちのあいだでもダイアログの最中でも取りやめる
- ブリッジとエージェントの `--pipe` は、ローカルの Named Pipe の名前（`\\.\pipe\<英数字と - _ .>`）だけを受け付ける。ブリッジは開いたハンドルが Named Pipe のクライアント側であることも確かめ、違えば何も書かずに閉じる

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

- 起動時に 1 回だけ読む。IPC からは変えられない。解釈できなければ起動しない
- **ポリシーは、アンロック鍵で作った MAC（`policy.mac`）が合うときだけ使う。** MAC が無い・合わない（WSL 側から書き換えた、消した）ときは安全側で動く：全 Vault を都度承認、時間付き許可なし、解錠の有効時間は 15 分まで。`status` と `unlock` の `policy_trusted` で分かる
- ポリシーを書いたら、エージェントを起動し直し、解錠してから `approve_policy` を送る。承認ダイアログにポリシーの要約が出るので、中身を確かめて承認すると `policy.mac` が書かれる
- 要約には、解錠中は承認を省く Vault を ID を省略せずに全件並べる。20 件を超えるポリシーは全件を画面で確かめられないので、`approve_policy` は `bad_request` を返して承認させない（都度承認の Vault は 20 件を超えると「ほか N 件」と省略する）
- `unlock_method` が `key_credential`（既定）なら、`KeyCredentialManager` の鍵で固定のチャレンジに署名させ、署名から作った値を DPAPI のエントロピーにする。`consent` なら `UserConsentVerifier` で本人確認してから DPAPI だけで取り出す（同じユーザーの別プロセスが DPAPI を呼べると、アンロック鍵とポリシーの MAC を作れてしまうので、既定より弱い）

## データのフォルダ

| ファイル | 中身 |
|---|---|
| `policy.json` | ポリシー（人が書く） |
| `policy.mac` | ポリシーの MAC |
| `unlock-key.dpapi` | DPAPI で保護したアンロック鍵 |
| `keys.json` | アンロック鍵で封印した Vault 鍵（`persist: true`）。復号できない項目も消さずに残す |
| `agent.lock` | 同じフォルダで 2 つのエージェントを動かさないための排他 |

`keys.json` があるのに `unlock-key.dpapi` が無いときは、アンロック鍵を作り直さず `unlock_key_unavailable` を返す。

## ビルドと確認

```bash
cargo test -p serk-win-agent
cargo clippy -p serk-win-agent --target x86_64-pc-windows-gnu --all-targets -- -D warnings
cargo build --release -p serk-win-agent --target x86_64-pc-windows-gnu
```

## 人が応答する確認（自動では流さない）

Windows の画面に Windows Hello のダイアログと選択画面が出る。本番のデータを汚さないよう、専用の
パイプ名とデータのフォルダで起動する。

```bash
R=target/x86_64-pc-windows-gnu/release
D=$(mktemp -d)
echo '{"vaults":{"prod":{"require_prompt_every_time":true,"display_name":"本番"}}}' > "$D/policy.json"
P='\\.\pipe\serk-agent-manual'
"$R/serk-win-agent.exe" --pipe "$P" --data-dir "$(wslpath -w "$D")" &
send() { printf '%s\n' "$@" | "$R/serk-wsl-bridge.exe" --pipe "$P"; }

# 1. 解錠（key_credential では、初回は鍵の作成と署名で 2 回ダイアログが出る）。policy_trusted は false
send '{"v":1,"id":1,"cmd":"unlock"}'
# 2. ポリシーを承認する（要約のダイアログが出る）。以後 policy_trusted は true
send '{"v":1,"id":2,"cmd":"approve_policy"}' '{"v":1,"id":3,"cmd":"status"}'
# 3. Vault 鍵を預け、通常の Vault はダイアログなしで暗号化・復号できる
K=$(head -c 32 /dev/urandom | base64)
send "{\"v\":1,\"id\":4,\"cmd\":\"store_key\",\"key_id\":\"dev-key\",\"vault_id\":\"dev\",\"material\":\"$K\",\"persist\":true}" \
     '{"v":1,"id":5,"cmd":"encrypt","key_id":"dev-key","item_id":"db","plaintext":"aGVsbG8="}'
#    id 5 の envelope を ENV に入れて復号する
send "{\"v\":1,\"id\":6,\"cmd\":\"decrypt\",\"key_id\":\"dev-key\",\"item_id\":\"db\",\"envelope\":\"$ENV\"}"
# 4. 高機密の Vault は毎回ダイアログ。grant_secs を付けると、先に選択画面が出る
send "{\"v\":1,\"id\":7,\"cmd\":\"store_key\",\"key_id\":\"prod-key\",\"vault_id\":\"prod\",\"material\":\"$K\",\"intent\":\"初期設定\"}"
send '{"v":1,"id":8,"cmd":"encrypt","key_id":"prod-key","item_id":"db","plaintext":"aGk=","declared_caller":{"pid":1,"command":"serk write"},"intent":"deploy","grant_secs":120}' \
     '{"v":1,"id":9,"cmd":"status"}' \
     '{"v":1,"id":10,"cmd":"encrypt","key_id":"prod-key","item_id":"db","plaintext":"aGk="}'
# 5. ロックしてから解錠し直すと、persist した鍵が戻る
send '{"v":1,"cmd":"lock"}' '{"v":1,"cmd":"unlock"}' '{"v":1,"cmd":"status"}'
# 後片付け
send '{"v":1,"cmd":"shutdown"}'
rm -rf "$D"
```

期待する結果：

- 2 の `status` で `policy_trusted` が `true`。`policy.json` を書き換えて起動し直すと、解錠のあとの `policy_trusted` は `false` に戻り、通常の Vault でもダイアログが出る
- 3 の id 6 で `plaintext` が `aGVsbG8=`。`item_id` を変えて復号すると `crypto_failed`
- 4 の id 7・id 8 でダイアログが出る（文面に Vault・アイテム・操作・申告・接続元が出る）。id 8 では先に選択画面が出る
  - ［はい］（今回のみ）を選ぶと、id 9 の `status` の `grants` は空で、id 10 でもう一度ダイアログが出る
  - ［いいえ］（時間付き）を選ぶと、id 9 の `grants` に `prod` の `write` が載り、id 10 はダイアログなしで通り、応答の `via` が `grant` になる
  - ［キャンセル］かダイアログの取り消しで `denied`
- 5 の `unlock` で `restored_keys` が 1（persist したのは dev-key だけ）

`key_credential` で作った鍵 `serk-win-agent-unlock-v1` は、Windows の「設定」の Windows Hello からは消せない。
消すときは PoC の `key_delete` と同じく `KeyCredentialManager::DeleteAsync` を呼ぶ（いまはコマンドを用意していない）。
