# serk-win-agent

Windows の常駐エージェント（`serk-win-agent.exe`）と、WSL2 から使うブリッジ（`serk-wsl-bridge.exe`）、
サービスモードの承認ヘルパー（`serk-approver.exe`）。
設計は [ADR 0004](../../docs/adr/0004-windows-hello-wsl-ipc-and-approval.md)、PoC の検証は
[win-hello-wsl-poc.md](../../docs/research/win-hello-wsl-poc.md) にある。

```text
WSL2 の serk ──stdin/stdout──▶ serk-wsl-bridge.exe ──Named Pipe──▶ serk-win-agent.exe ──▶ Windows Hello / DPAPI
```

## 構成

| モジュール | 中身 | OS |
|---|---|---|
| `protocol` | 版付き NDJSON のリクエストとレスポンス、値の検査 | 共通 |
| `framing` | 1 行の上限つきの読み取り（伸ばすときに古い領域をゼロ化する）、消費済みの領域をゼロ化する読み取りバッファ | 共通 |
| `policy` | Vault 単位の段階承認ポリシー（`policy.json`）と、安全側のポリシー | 共通 |
| `engine` | 解錠状態、自動ロックとゼロ化、グラント、Vault 鍵での暗号化・復号、承認ダイアログの文面 | 共通 |
| `sealed` | アンロック鍵、それで封印した鍵のファイル、ポリシーの MAC | 共通 |
| `service` | 1 行のリクエストの処理。Windows Hello・DPAPI・ファイルは `Platform` トレイトの向こう | 共通 |
| `approval` | サービスモードの承認の要求・保留・署名の検証 | 共通 |
| `users` | サービスモードで、Windows の利用者（SID）ごとに状態を分ける表 | 共通 |
| `approver` | 承認ヘルパーとブリッジのあいだの受け渡し（承認の要求の確かめ、応答の差し替え） | 共通 |
| `pipe` | パイプ名と DACL（SDDL） | 共通 |
| `win` | Named Pipe、Windows Hello、DPAPI、確認のウィンドウ、3 つの実行ファイルの本体（unsafe はここだけ） | Windows |

## プロトコル（v1）

1 行 1 つの JSON（NDJSON）。リクエストには必ず `"v":1` を入れ、`"id"`（任意の整数）は応答に写す。
1 行の上限は 1.5 MiB + 16 KiB（下の「大きさの上限」）で、超えた行は改行まで読み捨てて `bad_request`
（`line too long`）を 1 回だけ返す。

| `cmd` | 引数 | ダイアログ |
|---|---|---|
| `ping` | なし | 出ない |
| `status` | なし | 出ない |
| `unlock` | なし | 出る（解錠） |
| `lock` | なし | 出ない（進行中の解錠も取りやめる） |
| `approve_policy` | `key_id`?、`envelope`?（どちらも付けるか、どちらも付けない。端末鍵で暗号化した Vault の名前の一覧） | 出る（`policy.json` の要約） |
| `authorize` | `vault_id`、`item_id`?、`operation`（`read`／`write`）、共通の引数 | 高機密 Vault のときだけ出る |
| `store_key` | `key_id`、`vault_id`、`material`（Vault 鍵、base64 で 32 バイト）、`persist`?、共通の引数 | 高機密 Vault のときだけ出る（書き込みとして） |
| `decrypt` | `key_id`、`item_id`、`record_kind`?（`item`／`history`）、`revision`（必須。AAD に入る版番号。`item` はサーバのアイテムの `revision`、`history` は履歴の `revision_number`）、`envelope`（`v1:xchacha20poly1305:…`）、共通の引数 | 高機密 Vault のときだけ出る（読み取りとして） |
| `encrypt` | `key_id`、`item_id`、`record_kind`?、`revision`（必須。`decrypt` と同じ）、`plaintext`（base64、平文で 1,179,591 バイトまで）、`current_metadata`（Vault の今のメタデータのエンベロープ。Vault の鍵では必須で、その鍵で開けなければ暗号化しない。端末鍵では要らない）、共通の引数 | 高機密 Vault のときだけ出る（書き込みとして） |
| `forget_keys` | `key_ids`（`key_id` の配列、1〜1024 件）か `key_prefix`（`:` で終わる 2 文字以上）のどちらか一方、共通の引数 | 解錠中に高機密 Vault の鍵を含むときだけ出る。時間付きの書き込みの許可があっても毎回出る（許可の範囲に鍵の削除は含まない）。ロック中は出ない |
| `shutdown` | なし | 出ない |
| `set_policy` | `policy`（`policy.json` の本文の文字列）、`policy_version`? | サービスモードだけ（user モードは `unsupported`） |
| `batch_begin` | `key_id`、`vault_id`、`batch_mode`（`find_by_title`／`list_metadata`）、`target_title`（`find_by_title` のとき必須、1,024 バイトまで）、`item_count`（1〜100,000 件）、共通の引数 | 出ない |
| `batch_manifest` | `batch_id`、`chunk_index`（0 から連番）、`entries`（`item_id`・`revision`・`sha256` の配列。1 チャンク 512 件、合計 16 MiB まで）。全件揃うと一覧を封印し、以降の要求は断る | 出ない |
| `batch_approve` | `batch_id`、共通の引数（v2 は `approval` の署名つき再送） | 高機密 Vault のときだけ出る（読み取りとして。署名はこの 1 回だけ） |
| `batch_chunks` | `batch_id`、`chunk_index`（0 から連番）、`entries`（`item_id`・`revision`・`envelope` の配列。1 チャンク 512 件、合計 1.5 MiB まで。封印済みの `sha256` と全件照合） | 出ない |
| `batch_result` | `batch_id`、`offset`（0 から連番。1 ページ 512 件まで。`done` が真のページを返したあとバッチを破棄） | 出ない |
| `batch_abort` | `batch_id` | 出ない |

6 つの `batch_*` コマンドは v1（user モード）と v2（サービスモード）のどちらでも使える。
事前ハッシュを送って承認を受けてから暗号文を送るため、タイトル検索とメタ情報一覧は承認 1 回で終わる。

共通の引数は `declared_caller`?（`pid`?、`command`?）、`intent`?、`grant_secs`?。

応答は `{"v":1,"id":…,"ok":true,"result":{…}}` か `{"v":1,"id":…,"ok":false,"error":{"code":…,"message":…}}`。
`code` は `bad_request`・`unsupported_version`・`locked`・`denied`・`not_found`・`crypto_failed`・`vault_key_mismatch`・
`hello_unavailable`・`unlock_key_unavailable`・`batch_not_found`・`batch_expired`・`batch_mismatch`・
`batch_too_large`・`batch_state`・`internal`。

`denied` には、承認されなかった理由の `reason` を添える（`message` はその理由を利用者向けに書いた文。エージェントの標準エラーにも 1 行出す）。

| `reason` | 起きたこと |
|---|---|
| `rejected` | 確認のウィンドウで［拒否］を押したか、ウィンドウを閉じた |
| `timeout` | 確認のウィンドウが 120 秒押されずに閉じた |
| `no_window` | 確認のウィンドウを表示できなかった（時間付き許可を提示する承認では、範囲を選べないので承認しない） |
| `hello_canceled` | Windows Hello の本人確認をキャンセルした |
| `hello_failed` | Windows Hello の本人確認に失敗した（試行の回数の上限） |

- **Vault 鍵はエージェントの外に出さない。** `store_key` で預けた鍵は、承認された 1 つのエンベロープの `decrypt`（平文を返す）と `encrypt`（エンベロープを返す）にだけ使う。AAD は `serk-core` と同じ（`vault_id`・`item_id`・`record_kind`、履歴は版番号も。ADR 0008）なので、承認画面に出たアイテム以外の暗号文は復号できない。Vault 鍵のラップ（`vault-key`）は受け付けない
- 鍵を使う操作は、鍵の所属を確かめた時点の解錠に結び付く。承認のあいだにロック・再解錠されたら `locked` を返し、前の判断で別の解錠の鍵を使わない
- `declared_caller` と `intent` は WSL 側の**自己申告**で、エージェントは確かめられない。承認ダイアログには「申告・未確認」と書き、無ければ「不明」と出す。改行に当たる文字（U+2028・U+2029 など）と書式文字は空白に置き換えて 1 行に収める
- エージェントが確かめるのは、パイプの相手（ブリッジ）の PID と、そのトークンのユーザーが自分と同じこと
- `grant_secs` を付けると、確認のウィンドウのボタンが［今回のみ承認］・［N 分間承認］・［拒否］の 3 つになる（既定のボタンは、どの確認のウィンドウでも［拒否］。フォーカスを取ったときの Enter で承認しないため）。時間付きを選んだときだけ、その Vault・操作に限って、その秒数（`max_grant_secs` で切り詰め、解錠の期限を越えない）ダイアログを省く。時間付きの許可は、ほかの接続からの同じ Vault・操作の要求にも効く（画面にもそう書く）
- 承認と解錠では、先に確認のウィンドウ（タイトル「serk の承認」。配る実行ファイルでは WebView2 の窓、feature `webview-ui` の無いビルドと、WebView2 を使えずに戻したときは TaskDialog。下の項目）を最前面に出し、何の承認か・対象・操作・申告・接続元を見せる。前面に出られなかったら、タスクバーのボタンを点滅させ、通知領域のアイコンから通知（Windows 10 以降はトースト。承認の中身は載せない）を出す。通知かアイコンをクリックすると、確認のウィンドウが前面に出る。出た直後と、キーボードや切り替えで前面になった直後の 0.7 秒は、ボタンを押しても受け付けない（ほかのアプリに打った Enter・Esc で承認や拒否にならないように。マウスのクリックで前面にしたときは、そのクリックで押せる）。ほかのアプリで押し続けていた Enter・Esc・スペースのリピートも、確認のウィンドウで押し直すまで受け付けない（TaskDialog では、そのスレッドだけのメッセージのフックで捨てる。WebView2 の窓では、画面の側で捨てる。下の項目）。`AttachThreadInput` やキー入力を送って前面の権利を取るやり方は、打っている最中のフォーカスを奪うので採らない。利用者が承認のボタンを押したら、そのウィンドウを親にして Windows Hello を開く（ボタンを押したことでエージェントが前面のプロセスになり、Windows Hello も前面に出る）。120 秒押されなければ `denied`（`reason` は `timeout`）
- 配る実行ファイル（cargo の feature `webview-ui`）では、確認のウィンドウの中身を WebView2 で描く（#67。設計は `docs/design/67-webview2-approval.md`、決めたことは ADR 0002 の 4 と ADR 0011 の 3・6）。窓（タイトル「serk の承認」）は serk が作り、前面に出す仕組み・通知・時間切れ・Windows Hello の親は上と同じくこの窓で持つ。画面は実行ファイルに埋め込んだもので、外の物を読まない。画面から受け取るのは押したボタンの種類だけで、承認・拒否・時間切れは Rust の側で決める。出た直後と前面になった直後の 0.7 秒のガードは Rust の側で持ち、世代つきで画面に知らせる。押し続けていたキーの扱いは画面の側で行う（物理キーで押下と離したときを対応させ、ガードのあいだに押し始めたキーと、押し始めたボタンからフォーカスが外れたキーでは押さない。Esc はどのボタンにフォーカスがあっても拒否）。WebView2 の実行環境が無い・本人確認を始める前に使えなくなったときは、TaskDialog に戻す（時間切れは数え直さない。戻したことは、標準エラーと `%LOCALAPPDATA%\serk\confirm-fallback.log` に 1 行書く。文面は書かない。64 KiB を超えたら `.old` にして書き直す）。窓を閉じたあとに、WebView2 のクラッシュダンプのフォルダの中身を消す（そのフォルダが `%LOCALAPPDATA%\serk\webview2` の下にあるときだけ。使用中などで消せないファイルがあっても確認は続けるので、消せなかったダンプには確認の文面が残り得る）。`dev-tools` のときだけ、環境変数 `SERK_CONFIRM_UI=taskdialog` で TaskDialog を選べる
- 配布物（Releases の MSI）は feature `webview-ui` でビルドし、`%ProgramFiles%\serk\` に実行ファイルと一緒に `WebView2Loader.dll`（WebView2 SDK のローダー）と `THIRD-PARTY-NOTICES.txt`（第三者ライセンスの一覧）を置く。MSI を使わずに、自分でビルドした `serk-win-agent.exe` を user モードで動かすときは、`serk-win-agent.exe` と同じフォルダに `WebView2Loader.dll` を置く。ビルドのときに `webview2-com-sys` が `target/<target>/<profile>/build/` の下の `webview2-com-sys` のフォルダの `out/x64/WebView2Loader.dll`（cargo の版によって `webview2-com-sys-<ハッシュ>/out/` か `webview2-com-sys/<ハッシュ>/out/`）に写すものを使う（Releases の MSI と同じファイル。SHA-256 は `.github/workflows/release.yml` の `WEBVIEW2_LOADER_SHA256`）。置かなければ、確認のウィンドウは TaskDialog に戻る（`confirm-fallback.log` に残る）。ローダーは実行ファイルと同じフォルダからだけ読み込むので、利用者が書けるフォルダに置くと、同じ Windows ユーザーで動くコードが差し替えられる。user モードは、同じユーザーのコードから鍵を守らない（ADR 0011）ので、守る範囲は変わらない
- 鍵の作成と署名は、Windows 11 24H2 以降なら親ウィンドウを指定する API（`RequestCreateForWindowAsync`・`RequestSignForWindowAsync`）で開く。あわせて、Windows Hello のダイアログ（ウィンドウクラス `Credential Dialog Xaml Host`）を探して前面に出す（親を指定できない、それより前の OS のため。指定できる OS でも、後ろに出たときの備え）
  - 前面に出すのは、呼び出しの前から開いていたダイアログを除いて新しく開いたものが 1 つだけで、見つけた時点で前面のウィンドウが確認のウィンドウかそのダイアログ自身のときだけ
  - 弱点：ウィンドウクラスでしか探せないので、そのダイアログが serk の要求のものかは確かめられない。確認のウィンドウを押した直後に、ほかのアプリがたまたま Windows Hello を開くと、そちらを前面に出しうる。そのとき serk の要求は応答されずに時間切れか取り消しになるだけで、serk の承認が通ることは無い。ウィンドウクラスの名前は公開の仕様ではないので、OS の更新で変わると前面に出さなくなる（その場合はタスクバーから前に出す）
- ブリッジは、自分が前面に出る権利を持っていれば、それをエージェントに分ける（`AllowSetForegroundWindow`）
- 実行ファイルには comctl32 v6 のマニフェスト（`res/serk-win-agent.manifest`）を埋め込む。GNU のターゲットでは `build.rs` が MinGW-w64 の `windres`（環境変数 `WINDRES` で変えられる）を使う
- 秘密のフィールド（`material`・`plaintext`）は、エスケープ（`\`）を含まない JSON の文字列で送る。エスケープを含む表記は `bad_request`（展開すると、ゼロ化できない内部バッファに値が書かれるため。base64 はエスケープを要しない）
- `item_id` は承認画面に省略せずに出す。見えない文字（制御文字、半角スペース以外の空白類、双方向・幅の無い書式文字）と前後の空白を含む `item_id` は `bad_request`
- `ping` の結果には、受け付ける平文と 1 行の上限（`max_plaintext_bytes`・`max_line_bytes`）が入る（古いエージェントには無い）。`encrypt_checks_current_metadata` は、`encrypt` の `current_metadata` を確かめるエージェントだけが `true` を返す。`scoped_key_ids` は、
  Vault の鍵の `key_id` にサーバの origin とアカウント ID を入れた形を使うエージェントだけが `true` を返す（CLI は、無ければ鍵を預けない）。
  `"batch_query": true` は、上の 6 つの `batch_*` コマンドを使えるエージェントだけが返す（CLI は、無ければ古いエージェントへの入れ替えを案内して止まる）
- `unlock` は、要求を受けた時点より後に `lock` が来たら、順番待ちのあいだでもダイアログの最中でも取りやめる
- ブリッジとエージェントの `--pipe` は、ローカルの Named Pipe の名前（`\\.\pipe\<英数字と - _ .>`）だけを受け付ける。ブリッジは開いたハンドルが Named Pipe のクライアント側であることも確かめ、違えば何も書かずに閉じる

## 預けた鍵の削除（`forget_keys`）

CLI の `serk logout` と `serk purge` は、ログアウトの印を保存してエージェントをロックしてから、アカウントの識別子で
始まる鍵（`key_prefix` に `<識別子>:`）を消させる。解錠中なら、ロックする前に消す。ロック中なら解錠も承認も求めず、
残った鍵（端末鍵など）があれば、残っていることと消し方を表示する。残ったかは、同じ要求をもう一度送り、`locked` で
断られるかで見分ける（断るときは何も変えない）。

残った鍵は、次の手順で消す。

- **user モードのエージェント**：`serk agent forget <識別子> --user-mode`。鍵が残っていれば Windows Hello で解錠して消し、
  ロックに戻す。サービスが登録された端末でも、`account.json` を消したあとでも使える（識別子を省くと、`account.json` の
  アカウント）。消せたら `account.json` の `agent.user_mode_keys` を `false` にする（サービスの無い端末では、ログアウトしたあとだけ）
- **サービス**：`serk logout` のあとは、`serk login` でログインし直して（サービスも解錠する）から `serk logout`。`serk purge` の
  あとは、`serk login --server <URL>`、`serk agent forget <識別子>` の順（アカウントを削除したあとは、別のアカウントでログインする）。`serk agent forget <識別子>` は解錠を求めないので、
  ロック中は端末鍵などを残して失敗で終わる

```text
→ {"v":1,"id":1,"cmd":"forget_keys","key_prefix":"0a1b2c3d4e5f:","declared_caller":{...}}
← {"v":1,"id":1,"ok":true,"result":{"forgotten":3,"forgotten_from_disk":3,"was_locked":true,"via":"locked"}}
```

- **解錠中**：メモリの鍵と、`keys.json` の封印（復元できなかったものも含む）を消す。消すのは、承認画面を作った時点で
  対象だった鍵だけ（承認のあいだに同じ前置きの鍵が預けられても、それは消さない）。消す鍵に高機密 Vault の鍵が
  含まれ、その Vault の書き込みの時間付き許可が無いときは、承認ダイアログを 1 回出す（文面に高機密 Vault・消す鍵の数・
  申告・接続元が出る。時間付き許可は提示しない）。`via` は `session`（承認なし）か `prompt`。拒否されたら `denied` で、何も消さない
- **ロック中**：承認を求めずに、`keys.json` から承認の要らない Vault の鍵だけを消す（`via` は `locked`）。承認の要る鍵
  （高機密 Vault の鍵、端末鍵、WebUI から預けた鍵、Windows Hello で作った鍵）は残す。対象が承認の要る鍵だけなら、何も変えずに
  `locked` で断る
- ファイルを書けなかったら `internal` で、メモリの鍵も消さない。承認のあいだにロックされたら、ファイルからだけ消す
- ロック中の削除と解錠は互いを待つ（解錠が `keys.json` を読んでからメモリに載せ終えるまで）。消した鍵が、並んで進んだ解錠で
  戻ることはない
- 対象が無ければ `forgotten` が 0 で成功する。`key_prefix` は `:` で終わらなければ断る（1 文字の前置きでほかのアカウントの
  鍵までまとめて消させないため）

## 大きさの上限

| 値 | 上限 | 理由 |
|---|---|---|
| エンベロープ（`decrypt` の要求・`encrypt` の応答） | 1,572,864 バイト（1.5 MiB） | サーバがアイテムの暗号文に受け付ける上限（`serk-server` の `MAX_ITEM_ENVELOPE_LEN`）と同じ |
| 平文（`encrypt` の要求・`decrypt` の応答） | 1,179,591 バイト | 暗号化したエンベロープ（`v1:xchacha20poly1305:` + nonce + 暗号文とタグの base64）が 1.5 MiB に収まる最大 |
| 1 行 | 1,589,248 バイト（1.5 MiB + 16 KiB） | 最大のエンベロープと、エンベロープ以外の部分（ID と申告を `\uXXXX` で書いて 6 倍に膨らませても 9 KiB 未満）が収まる |
| 1 回のバッチのアイテム数 | 100,000 件 | サーバのアカウントごとのアイテム上限（ADR 0008）と同じ |
| `batch_manifest` の 1 チャンクの事前ハッシュ | 512 件、16 MiB | 1 行の上限に収め、100,000 件の事前ハッシュを分割して送れるようにするため |
| バッチの結果として保持するメタ情報と ID | 32 MiB | `batch_result` のページングで返し、保存する結果のメモリを抑えるため |

上限を上げても、メモリとゼロ化の扱いは変えていない。

- 読み取りの行のバッファは、上限ぶんを先に確保せず、16 KiB から倍々に伸ばす。伸ばすときは新しい領域に写してから古い領域を
  容量の全体までゼロ化して捨てる（`framing::extend_zeroizing`）。`Vec` に任せて伸ばすと、平文を含む古い領域がゼロ化されずに解放される
- 応答の 1 行は、先に長さを数えてから、改行まで含めた大きさを一度で確保して書く（上限ぶんを毎回確保しない）
- ブリッジは、行に改行を足さずに別に書く（足すと確保し直しが起きる）
- Named Pipe の送受信バッファは 64 KiB のまま（バイト単位のパイプなので、長い行も分けて流れる）
- Linux の CLI の標準入力の上限（1 MiB）より、エージェントの平文の上限のほうが大きい

## サービスモード（プロトコル v2、ADR 0011）

[ADR 0011](../../docs/adr/0011-isolate-win-agent-from-same-user-code.md) のサービスモードでは、エージェントを仮想アカウント
`NT SERVICE\serk-agent` の Windows サービスとして動かす。SCM が `serk-win-agent.exe service run` で起動する
（`win::service_host`）。承認ヘルパー（`serk-approver.exe`）と、ブリッジ・CLI での承認の受け渡し（#41）、
ブリッジと CLI のモードの判定（#42。下の「ブリッジと CLI のモード」）もできている。登録と `enroll` は下の
「登録・インストーラー・自己テスト」。

- データのフォルダは `%ProgramData%\serk\agent\<利用者の SID>\`（`svcdata` に形式と規則）。サービスは起動のたびに
  `%ProgramData%\serk\` と `agent\` を、初めて接続してきた利用者のフォルダをそのときに確かめる。リパースポイントでないこと、
  所有者がサービスの SID・`SY`・`BA`・`TrustedInstaller` のどれかであること、DACL がそれ以外に書き込み・`WRITE_DAC`・
  `WRITE_OWNER`・削除を許していないこと。`%ProgramData%\serk\` か `agent\` が通らなければ起動しない（理由はイベントログの
  アプリケーション、ソース `serk-agent`）。利用者のフォルダが通らなければ、その利用者の要求に `internal` を返す
- 利用者のフォルダに `enrollment.json` が無ければ、登録していない利用者として扱う。中のファイルは
  `FILE_FLAG_OPEN_REPARSE_POINT` で開き、リパースポイントなら使わない
- アンロック鍵（`unlock-key.dpapi`、先頭は `SERKLUK2`）は、サービスのアカウントの DPAPI で守る（エントロピーなし）。
  `policy.mac` と `agent.lock` は作らない
- `unlock-key.dpapi` と `keys.json` は、サービス・SYSTEM・Administrators・TrustedInstaller 以外に読み取りを許していても使わない
- サービスを止める（`STOP`・`SHUTDOWN`）と、新しい要求を止め、接続のスレッドの終わりを待ってから（5 秒まで）全利用者をゼロ化する。
  ログオフしたセッションから接続してきた利用者はロックする
- 同時に処理する接続は 64 本まで。最初の行まで 10 秒、行と行のあいだ 180 秒を過ぎた接続は、見張りがそのスレッドの I/O を
  `CancelSynchronousIo` で取り消す
- パイプの名前は、最初のインスタンスに自分でつないで押さえておく（インスタンスの入れ替えのあいだに名前が空かないように）。
  user モードのエージェントも同じ

- パイプは `\\.\pipe\serk-agent` の 1 つ。SDDL は `D:P(A;;GA;;;<サービスの SID>)(A;;GA;;;SY)(A;;0x12019b;;;AU)`
  （`pipe::service_pipe_sddl`）。接続ごとに相手のトークンから SID を取り、`UserTable` でその利用者の状態にだけ渡す
- 要求には `"v":2` を入れる。v1 の要求は `unsupported_version`。v1（user モード）の要求に `approval` があれば `bad_request`
- 承認の鍵を登録していない利用者には、`ping`（`"enrolled":false`）以外のすべてに `not_enrolled` を返す
- `ping` の結果に `mode`（`service`／`user`）が入る。`status` の `unlock_method` は `signed`
- `approve_policy` は `unsupported`。ポリシーは利用者が書けないフォルダから読み、MAC を使わずに信頼する。
  ポリシーを変えるのは `set_policy`（下の「ポリシーの変更」）。`status` の `policy_version` に今の版番号が出る。`policy_present` は、利用者のフォルダに `policy.json` があるか（`enroll --policy` で置いたものを含む。版番号は 0 のまま）
- `status` に `transfer_account_tag` を付けると、そのアカウントの鍵があるのに名前を保存していない Vault の ID を返す
  （`unnamed_vaults` は承認なしで開けるもの、`unnamed_vaults_needing_approval` は毎回の承認が要るもの。ロック中はどちらも空）。
  名前を保存する条件は ADR 0014 の 9-7
- `shutdown` はサービスを止めず、その利用者をロックするだけ（`"shutting_down":false`）

### 登録・インストーラー・自己テスト

配布するときは、インストーラー（`installer/wix/serk.wxs` の MSI と、それを流して `enroll --setup` まで続ける
`serk-setup.exe`（`crates/serk-win-setup`）。#44）で入れる。入れ方と消し方はリポジトリの README。
`service install`・`uninstall` は開発と実機の確かめのためのコマンドで、cargo の feature `dev-tools` のときだけ入る
（MSI で入れたサービスをこれで消すと、MSI の記録と食い違うため）。

| コマンド | 誰が | 中身 |
|---|---|---|
| `serk-win-agent.exe service install` | 管理者 | `dev-tools` のときだけ。`%ProgramFiles%\serk\` を管理者だけが書けるフォルダとして作り、同じフォルダの `serk-win-agent.exe`・`serk-wsl-bridge.exe`・`serk-approver.exe` を写す（feature `webview-ui` のときは、同じフォルダに `WebView2Loader.dll` があればそれも写す。`uninstall` で消す。写す元のフォルダを管理者以外も書けるときは、警告を出して続ける）。サービス `serk-agent` を `NT SERVICE\serk-agent`・自動起動で登録し、`%ProgramData%\serk\agent\` を作り、イベントログのソース `serk-agent` を登録して起動する |
| `serk-win-agent.exe service uninstall` | 管理者 | `dev-tools` のときだけ。`ImagePath` とアカウントが `install` の登録と同じサービスだけを止めて消し、写した実行ファイルとイベントログのソースの登録を消す。`%ProgramData%\serk\` は消さない |
| `serk-win-agent.exe installer prepare` | MSI（SYSTEM） | ファイルを置く前に、`%ProgramFiles%\serk\` と `%ProgramData%\serk\agent\` を作るか確かめる。中に MSI が置くもの以外があるか、既にあるフォルダの所有者・DACL・リパースポイントが規則に合わなければ止まる（直さない。中身も消さない）。サービスの SID は、登録の前なので名前から計算する |
| `serk-win-agent.exe installer cleanup` | MSI（SYSTEM） | アンインストールが確定したあと（commit のカスタムアクション）に流す。巻き戻しが無効（`DisableRollback` のポリシーなど）だと流れず、空のフォルダが残る。`%ProgramFiles%\serk\`（`SHGetKnownFolderPath` で得る）が空のフォルダなら消す。中に何か残っている、リパースポイントである、のどちらかなら残す。`%ProgramData%\serk\` には触らない（#102） |
| `serk-win-agent.exe enroll [--recreate] [--setup] [--policy <path>]` | 利用者が自分のアカウントで昇格して | Windows Hello の承認の鍵 `serk-approval-v1` を作り、SID と公開鍵を `enrollment.json` に書く。下の表のとおり、登録と鍵の状態で動きが変わる。同じ利用者の `enroll` は、`%ProgramData%\serk\agent\.enroll-<SID>.lock` を共有なしで開いて 1 つずつ流れ、ほかに流れていれば止まる（名前付き mutex は、昇格していない利用者も `Global\` に先に作れるので使わない）。`--policy` で利用者のフォルダに `policy.json` を置く（新しく登録するときだけ） |
| `serk-win-agent.exe selftest [unlock \| status \| delete-keys]` | 利用者（昇格しない） | `dev-tools` のときだけ。承認ヘルパーとブリッジの代わりに、サービスのパイプにつないで署名し（署名のたびに承認ヘルパーと同じ確認のウィンドウを出し、［今回のみ承認］のあとにそのウィンドウを親にして Windows Hello を開く）、解錠・送り直しの拒否・ロック・高機密の Vault（`res/selftest-policy.json`）の承認を確かめる。配布物には入れない |
| `serk-win-agent.exe selftest webview [--placeholder]` | 利用者（昇格しない） | `dev-tools` と `webview-ui` のときだけ（#67）。WebView2 で、埋め込んだ承認の画面に見本の文面を出し、押されたボタンと世代をコンソールに出す（承認も Windows Hello もしない）。`--placeholder` を付けると、外を読まない守りを確かめる仮の画面を出す。窓を閉じると、返した要求・断った要求・取り消したナビゲーションなどの数と、WebView2 のクラッシュダンプのフォルダを出す。`webview-ui` でビルドする前に、`web/` で `bun run build:approval` を流しておく（出力の `web/dist-approval/` を埋め込む。無ければビルドが止まる）。`serk-win-agent.exe` と同じフォルダに `WebView2Loader.dll`（ビルドのときに `webview2-com-sys` が `target/<target>/<profile>/build/` の下の `webview2-com-sys` のフォルダの `out/x64/`（cargo の版によって `webview2-com-sys-<ハッシュ>/out/` か `webview2-com-sys/<ハッシュ>/out/`。`find target -name WebView2Loader.dll` で探せる） に写すもの）を置いておく。配布物には入れない |

`enroll` の動き（`crate::installer::enroll_action`）：

| 登録（`enrollment.json`） | 承認の鍵 | `enroll` | `--recreate` | `--setup`（インストーラーが流す） |
|---|---|---|---|---|
| 無い | 無い | 作って登録 | 同じ | 同じ |
| 無い | ある | 止まる（昇格していないコードが作った鍵かもしれない） | 作り直して登録 | 作り直して登録 |
| ある | 登録と同じ公開鍵 | 止まる（登録済み） | 作り直して登録し直す | 何もせず成功 |
| ある | 無い・登録と違う | 止まる | 作り直して登録し直す | 作り直して登録し直す |

- 作り直すときは、同じ名前の鍵を置き換える形で作る（先に消すと、Windows Hello を取り消したときに登録した鍵が無くなるため）
- 登録し直しても、封印した鍵とポリシーは残す。登録し直したら、動いているサービスを起動し直し、覚えている利用者の状態を読み直させる。
  起動し直しが済むまで、利用者のフォルダに `restart.pending` を置き、起動し直しに失敗したときは、次の `enroll`（`--setup` を含む）が起動し直す
- 読めない `enrollment.json` は書き直さずに止まる
- アンインストールしても、`%ProgramData%\serk\` と利用者の承認の鍵は残る。入れ直したときに鍵を消していれば、`--setup` が作り直して登録し直す
- 別の Windows ユーザーの登録を消すには、管理者がサービス `serk-agent` を止め、`%ProgramData%\serk\agent\<その利用者の SID>\` を消してから起動し直す（預けた鍵も消える）

イベントログ：サービスはアプリケーションのログに、ソース `serk-agent`・イベント ID 1 で書く。`serk-win-agent.exe` に
message table（`res/serk-agent-messages.mc`。ID 1 の本文は `%1`）を埋め込み、ソースの `EventMessageFile` にこの exe を登録する。

### 承認の往復

解錠と、高機密の Vault の操作（`authorize`・`store_key`・`decrypt`・`encrypt`・`forget_keys`）は、2 回の往復になる。

```text
→ {"v":2,"id":1,"cmd":"unlock"}
← {"v":2,"id":1,"ok":false,"error":{"code":"approval_required","message":"…",
     "approval":{"request":"{\"format\":\"serk-approval-request/v2\",…}","nonce":"<32 桁の 16 進>","choices":["once"],"expires_in_secs":120}}}
→ {"v":2,"id":2,"cmd":"unlock","approval":{"nonce":"<同じノンス>","choice":"once","signature":"<base64>"}}
← {"v":2,"id":2,"ok":true,"result":{"unlocked":true,…}}
```

- `request` は正規化した承認の要求（フィールドの順を固定した、空白なしの JSON）。利用者の SID、サービスの起動ごとの乱数、
  ノンス、期限、ロックの世代番号、解錠の世代、承認の対象（`subject`：操作・Vault・アイテム・鍵・版番号・`persist`・
  申告・`grant_secs`・エンベロープや平文や Vault 鍵の SHA-256・削除の対象の一覧の SHA-256）、選択肢、確認のウィンドウの文面を持つ
- 承認ヘルパーは `request` の文面を出し、利用者が選んだ `choice` について、次のバイト列を Windows Hello の鍵
  （`serk-approval-v1`）で署名させる。Windows Hello は、これを SHA-256 で要約して RSASSA-PKCS1-v1_5 で署名する

  ```text
  "serk-approval/v1\n" || SHA-256(request のバイト列) || "\n" || choice
  ```

- サービスは、登録した公開鍵（SubjectPublicKeyInfo、2048 ビット以上の RSA）で署名を確かめる。送り直された要求から作った
  承認の対象が、承認の要求のものと一致しなければ `bad_request`（エンベロープなどを差し替えさせない）。`choice` が選択肢に
  無ければ `bad_request`。署名が合わない・ノンスが使用済みか期限切れなら `denied`。承認の要求のあとに `lock` されたら
  （ロックの世代番号が変わったら）、再解錠されたら `locked`
- 署名（`approval`）が付いた要求は、承認なしで通る判定になっても、署名と対象を確かめてから実行する
- ロック中の `forget_keys` は、user モードと同じく署名なしで封印した鍵を消す（ADR 0011 の 6）
- ノンスは 1 回だけ使える（確かめに失敗しても消す）。期限は 120 秒。保留は利用者ごとに 16 件まで
- 高機密の Vault には、既定では `grant_secs` を付けても `once` だけを提示する。ポリシーでその Vault に
  `allow_timed_grant: true` を書いたときだけ、`grant:<秒>` も提示する（秒数は `max_grant_secs` と解錠の期限で切り詰める）。
  `default_vault` に書けば、一覧に無い高機密の Vault にも当たる

### ポリシーの変更（`set_policy`）

ポリシーは `%ProgramData%\serk\agent\<利用者の SID>\policy.json` にあり、利用者は直接書けない。変えるときは
`set_policy` に本文（`policy.json` の中身を 1 つの文字列にしたもの、64 KiB まで）を送り、承認の往復を通す（ADR 0011 の 4）。

```text
→ {"v":2,"id":1,"cmd":"set_policy","policy":"{\"vaults\":{…}}"}
← approval_required（subject は kind が policy、policy_sha256 が本文の SHA-256、policy_version が新しい版番号）
→ {"v":2,"id":2,"cmd":"set_policy","policy":"<同じ本文>","approval":{…}}
← {"v":2,"id":2,"ok":true,"result":{"applied":true,"policy_version":1}}
```

- 版番号は `policy.version`（10 進の数字と改行）にあり、無ければ 0。`policy_version` を省略すると今の版 + 1 を使う。
  付けるときは今の版より大きい値（2^53 - 1 まで）にする。今の版以下なら、承認の要求を作らずに `bad_request`
- 送り直された本文の SHA-256 か版番号が、署名した承認の要求と違えば `bad_request`。署名と版番号を確かめたあと、
  `policy.version`、`policy.json` の順に書いてから、メモリのポリシーを差し替える。書けなければポリシーは差し替えず、
  版番号だけを進めたものとして扱う（`policy.version` だけを書けたときに、それより小さい版を受け付けないため）。
  ほかの `set_policy` が先に適用されたら、前の版で作った承認の要求は通らない
- 解錠中でもロック中でも使える（解錠は要らない）。承認の要求のあとに `lock` されたら `locked`
- 適用すると、前のポリシーで作った時間付きの許可と、解錠以外の保留中の承認の要求を捨てる。あわせて解錠の世代を進めるので、
  前のポリシーで判定した承認の要求への署名や、判定してから実行するまでの復号・暗号化・鍵の保存・削除は `locked` になる
  （やり直すと新しいポリシーで判定する）。解錠の承認の要求は世代を持たないので、ポリシーを変えても通る。解錠の期限は、いまから新しい
  `unlock_timeout_secs` までに縮める（延ばさない）
- 承認の画面には、`approve_policy` と同じ規則の要約に、版番号（今の版 → 新しい版）と、時間付きの許可を許した高機密の
  Vault（`require_prompt_every_time` と `allow_timed_grant` の両方が真）を全件足す。20 件を超えると全件を出せないので
  `bad_request`。承認の要求が 32 KiB（承認ヘルパーの上限）を超えても `bad_request`
- user モードの `set_policy` は `unsupported`。user モードは `allow_timed_grant` を見ない

### ブラウザ拡張（サービスモードだけ。ADR 0014 の 6、#112）

- ポリシーの Vault ごとの `extension_accounts`（`[{"origin": "https://serk.example.com", "account_id": "…"}]`、既定は空）で、
  そのサーバとアカウントのブラウザ拡張に、Vault の鍵を渡してよいことにする。前の `expose_to_extension` は読めるが、許可として
  数えない（#368）。高機密の Vault（`require_prompt_every_time`）は、書いてあっても渡さない。`default_vault` には書けない。`set_policy` の承認の
  画面に、拡張に出す Vault を全件出すので、`set_policy` で設定できるのは、相手ごとに数えて 20 件まで（超えると `bad_request`。ポリシーの形の上限は
  拡張用のセッションの範囲と同じ 100 件）
- `extension_status`：`locked`・`lock_epoch`・`unlock_generation`・`policy_version`・`extension_permissions`（`vault_id`・`origin`・`account_id`
  の一覧）・`transfer_formats`（承認なし）
- `extension_unlock`：`recipient`（拡張の使い捨ての X25519 の公開鍵、base64）・`request_nonce`（小文字の 16 進 32 桁）・`vaults`
  （`vault_id`・`generation`・`key_epoch` の一覧、1〜100 件）・`transfer_origin` と `transfer_account_id`（拡張のログイン中の
  サーバの origin とアカウント ID。無いか正規の形でなければ `bad_request`）。相手の 2 つは承認の画面と署名の対象に入り、包んだ鍵の
  AAD にも入る（形 3。`transfer_formats` は `[2, 3]`）。この相手の拡張に出さない Vault を含めば、承認を求めずに `denied`。承認の要求の形は
  `serk-extension-unlock-request/v3`（署名の区切りもほかの承認と別）。署名つきの送り直しで、署名の対象の公開鍵で鍵を包み、
  `vaults[].wrapped` に返す（鍵が無い世代は `null`）。ロック中なら、同じ承認で常駐エージェントも解錠する（`agent_unlocked`）
- ホストは `serk-native-host.exe`。MSI が `%ProgramFiles%\serk\serk-native-host.json` を置き、
  `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\serk.agent` に登録する。user モード（`HKCU`）の登録は作らない
- WSL の CLI からは `serk agent set-policy <policy.json のパス> [--version <n>]` で送る（#84）。CLI は、送る前に
  ファイルが 64 KiB 以下の UTF-8 の JSON のオブジェクトで、一番上のキーがポリシーのもの（`unlock_timeout_secs`・
  `max_grant_secs`・`unlock_method`・`default_vault`・`vaults`）であることを確かめる。ポリシーは Windows ユーザーごとなので、
  `account.json` を見ずに、サービスの登録だけからつなぎ先を決める（ログインの前でも、鍵束の方式のアカウントでも使える）。
  サービスが登録されていなければ、ブリッジを起動せずに断る。この利用者が登録されていなければ `not_enrolled` の案内で止まる。`set_policy` の途中でサービスが `not_enrolled` を返しても、
  user モードに切り替えて送り直さない。承認の往復は、ほかの要求と同じく承認ヘルパーの署名を付けて 1 回だけ送り直す。
  `serk agent status` は `policy_version=` に今の版番号を出す

### 承認ヘルパー（`serk-approver.exe`）

サービスは利用者の画面にダイアログを出せないので、承認ヘルパーが利用者のセッションで確認のウィンドウを出し、
Windows Hello で署名させる。CLI・ブリッジ・ヘルパーのあいだの受け渡しは次のとおり（OS に依存しない部分は `approver`）。

```text
CLI ─▶ ブリッジ ─▶ サービス   {"v":2,"id":1,"cmd":"unlock"}
CLI    ブリッジ ◀─ サービス   approval_required（error.approval に承認の要求）
       ブリッジ ─▶ serk-approver.exe（stdin）   {"v":1,"request":"…","nonce":"…","choices":["once"],"expires_in_secs":120}
       ブリッジ ◀─ serk-approver.exe（stdout）  {"v":1,"result":"approved","choice":"once","signature":"<base64>"}
CLI ◀─ ブリッジ              approval_required に error.approval.proof（nonce・choice・signature）を添えたもの
CLI ─▶ ブリッジ ─▶ サービス   {"v":2,"id":2,"cmd":"unlock","approval":{"nonce":"…","choice":"once","signature":"…"}}
```

- ブリッジは、パイプの所有者をサービスの SID と照合した接続（`--service`）で v2 の `approval_required` の応答を受けたときだけ、
  置き場所を確かめた自分のフォルダ（`%ProgramFiles%\serk`）の `serk-approver.exe` を起動する。所有者がいまの利用者のパイプ（user モード）の応答では起動しない
  （正規のサービスか分からない相手の文面で、承認と Windows Hello を求めないため）。ヘルパーに前面に出る権利を分ける
  （`AllowSetForegroundWindow`。WSL から起動されたブリッジは権利を持たないことがあり、そのときヘルパーの確認のウィンドウは最前面に置かれ、タスクバーの点滅と通知で知らせる）。要求の期限（120 秒で切り詰める）に 30 秒を足しても終わらなければ止める。見張りを
  始められなければ、ヘルパーを止めて断る。ヘルパーは「閉じたら中のプロセスを止める」Job に入れ、ブリッジが強制終了されても
  ヘルパーが残らないようにする
- ヘルパーは、画面に出す文面も、署名する範囲も、正規化した要求（`request`）からだけ取る。`request` の外の `nonce`・
  `choices` が `request` の中の値と違う、`request` の利用者の SID が自分と違う、期限が過ぎている、形の名前が
  `serk-approval-request/v2` でない、同じキーが 2 回ある、のどれかなら署名せずに断る。確認のウィンドウを出しているあいだに
  期限が過ぎたら（鍵を開いたあと、署名させる直前にも確かめる）、署名させずに `denied`（`timeout`）
- 時間付きのボタン（［N 分間承認］）は、選択肢に `grant:<秒>` があり、文面に時間付きのボタンの文があるときだけ出す。
  高機密の Vault（`once` だけ）では［今回のみ承認］と［拒否］だけになる
- ヘルパーは承認の鍵（`serk-approval-v1`）を `OpenAsync` で開くだけで、作らない（作り直すと、サービスに登録した公開鍵と
  合わなくなる）。鍵が無ければ、確認のウィンドウを出さずに `hello_unavailable` を返す
- ヘルパーの結果は `approved`（`choice`・`signature`）、`denied`（`reason` はサービスと同じ `rejected`・`timeout`・`hello_canceled` など）、`failed`
  （`code`・`message`）。ブリッジは、拒否を `reason` つきの `denied`、`hello_unavailable` の失敗を `hello_unavailable`、それ以外の失敗と
  起動できないときを `internal`・`hello_unavailable` にして CLI に返す。`not_enrolled` はヘルパーの結果からは作らない
  （CLI が user モードへ切り替える合図なので、照合の通ったサービスからの応答だけに使う）。提示していない `choice` や形の
  違う署名は、CLI に送り直させない
- CLI（`serk-cli` の `Link`）は、`proof` が付いた `approval_required` を受けたら、`proof` を `approval` に入れて同じ要求を
  1 回だけ送り直す。要求も応答も v2 で、応答の相関 ID が要求と同じときだけ送り直す。`proof` が無いとき（ブリッジが古い・ヘルパーが無い）と、送り直しにも承認を求められたときは送り直さない

### ブリッジと CLI のモード（ADR 0011 の 2・7、#42）

- CLI は、サービス（`serk-agent`）が登録されているかを、Windows のシステムのフォルダの `sc.exe qc serk-agent` で読む
  （SCM の登録は管理者だけが書ける）。環境変数・`SERK_AGENT_BRIDGE`・ファイルの有無では決めない。`sc.exe` が
  「サービスが無い」（エラー 1060）と答え、`reg.exe` でもサービスのキーが無いときだけ user モードにし、ほかの失敗はエラーにする
- 登録されていれば、CLI は起動の前に、`ImagePath` のフォルダが `<ProgramFilesDir>\serk`（`HKLM` の `ProgramFilesDir` を
  システムのフォルダの `reg.exe` で読む）であることを確かめる。違えば、ブリッジを起動せずに断る（利用者が書けるフォルダに
  登録されたサービスのブリッジに、鍵を含む要求を渡さないため）。Windows のパスは、利用者の `PATH` の `wslpath` を使わずに、
  `/proc/mounts` の drvfs のマウント（ドライブの根）から WSL のパスにする
- 登録されていれば、`ImagePath` と同じフォルダの `serk-wsl-bridge.exe` を `--service` で起動し、v2 で話す。
  `SERK_AGENT_BRIDGE`（指定があれば無視したと知らせる）、`%LOCALAPPDATA%\serk\bin` に写したブリッジ、
  `account.json` に記録したブリッジは使わない。`ImagePath` は、ドライブ名から始まる絶対パスの `.exe` だけを受け付ける
  （環境変数・UNC・`..` を断る）
- `--service` のブリッジは、何も送る前に次を確かめる。どれかが通らなければ、何も送らずに終わる
  1. 自分のフォルダが、SCM（`QueryServiceConfigW`）から読んだ `ImagePath` のフォルダとも、`%ProgramFiles%\serk` とも同じ
     （リンクをたどった実際のパスで比べる。`%ProgramFiles%\serk` は `service install` と同じく `SHGetKnownFolderPath` で得る）。
     フォルダと、ブリッジ・承認ヘルパーの実行ファイルが、`service install` と同じ規則（管理者だけが書ける）を満たす。終了コード 5
  2. サービスのパイプ（`\\.\pipe\serk-agent`）が開ける。`FILE_GENERIC_READ` と `FILE_WRITE_DATA` だけを求めて開く。終了コード 3
  3. パイプの所有者が `NT SERVICE\serk-agent` の SID（`owner_is_service`）。終了コード 4
- サービスが登録されていれば、どの失敗（ブリッジの置き場所、サービスが止まっている、所有者が違う、サービスのエラーの応答）でも
  user モードに切り替えない。切り替えるのは、確かめの通ったサービスが「この利用者は登録されていない」
  （`not_enrolled`、`ping` の `enrolled: false`）と答えたときだけで、同じブリッジを `--service` を付けずに起動し直し、
  同じ要求を v1 で 1 回だけ送り直す。`serk agent status`・`serk agent ping` は、どちらのモードかを `mode=` の行に出す
- user モードのエージェントに鍵を預けたことのあるアカウントでは（`account.json` の `agent.user_mode_keys`。#42 より前の
  アカウントと、サービスモードで再ログインしたアカウントも含む）、サービスモードで話していても、`serk lock`・`serk logout`・
  `serk purge` は user モードのエージェントにもロックと鍵の削除（鍵や平文を含まない要求）を送る。サービスと user モードの
  削除は、片方が失敗しても両方を試し、失敗したほうを知らせる。`serk logout` で user モードの側に鍵が残っていないと確かめたら記録を消す
- 移行（#45）：`serk agent migrate` は、user モードのエージェントに預けた鍵とポリシーをサービスへ移す。サービスの接続で `ping` し、
  サービスがこの利用者を登録していると答えたときだけ進む（移行のあいだは user モードに切り替えない）。サービスに何か送る前に、
  user モードの `policy.json` の形を確かめ、マスターパスワードと Secret Key（user モードの端末鍵で戻し、戻せなければ聞く）から
  鍵を作り直してキャッシュの鍵と照らす。ポリシーは、サービスにまだ無い（`status` の `policy_present` が `false`）ときか `--policy` を指定したときだけ `set_policy` で
  送る（`--no-policy` で送らない。既定のときは、確かめたときの版 + 1 を付け、あいだに入ったポリシーを上書きしない）。続けてサービスを解錠して鍵を預け、サービスで封印した Secret Key を戻して一致を確かめ、
  `status` で鍵の数を確かめてから、`account.json` を書き、user モードのエージェントをロックしてこのアカウントの鍵を消す。
  消せたら `agent.user_mode_keys` を `false` にする。消せなかったら `true` のまま残し、`serk agent forget --user-mode` を案内する。
  `account.json` は書くたびに、そのロックの中で読み直し、始めたときと同じアカウントでログイン中のときだけ書く。やり直したとき、
  前の移行で鍵を預け終えていれば（`agent.sealed_by_service`）、サービスで控えを戻せることと鍵の数を確かめて、削除から続ける
- 制限：CLI は、サービスの登録を確かめる `sc.exe` と `reg.exe` を `C:\Windows\System32` から起動する（利用者が変えられる
  環境変数や `PATH` からシステムのフォルダを探さないため）。Windows を `C:` 以外のドライブに入れた端末では、サービスの有無を
  確かめられず、エージェントの操作（`serk login`・`unlock`・`read` など）が失敗する。サービスを入れていない user モードの
  端末でも同じ

実機での確かめ（管理者権限は要らない）：

| コマンド | 中身 |
|---|---|
| `serk-approver.exe --self-check` | 自分あての承認の要求を作り、確認のウィンドウと Windows Hello で署名させ、サービスと同じ検証（`rsa` crate）で確かめる。承認の鍵には触れず、確かめ専用の鍵 `serk-approval-selfcheck-v1`（無ければ作る）を使う |
| `serk-approver.exe --public-key` | 承認の鍵（`serk-approval-v1`）の公開鍵（SubjectPublicKeyInfo の DER を base64）を出す |

## 古い CLI・ブリッジとの組み合わせ

プロトコルの版（`"v":1`）は変えていない。コマンドとフィールドを足し、上限を上げただけなので、古い CLI の要求はそのまま通る。

| CLI とブリッジ | エージェント | ふるまい |
|---|---|---|
| 古い | 新しい | これまでどおり動く（`forget_keys` は送らない）。32 KiB を超える平文のアイテムを復号すると、応答が古いブリッジの 1 行の上限（64 KiB）を超え、ブリッジが `internal` を 1 行返して終わる。今も Linux の CLI・WebUI で作った大きなアイテムでは同じ |
| 新しい | 古い | `forget_keys` は `bad_request`（`unknown command`）で断られ、CLI は「エージェントが古い」と知らせる（`logout` はログアウトの印で解錠を止める）。32 KiB を超える平文の `encrypt` は `bad_request`（1 行の上限か平文の上限）になり、CLI は「エージェントかブリッジが古い」と知らせる |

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

Vault ごとの `allow_timed_grant`（既定は `false`）は、サービスモードだけが見る（上の「サービスモード」）。

- 起動時に 1 回だけ読む。IPC からは変えられない。解釈できなければ起動しない
- **ポリシーは、アンロック鍵で作った MAC（`policy.mac`）が合うときだけ使う。** MAC が無い・合わない（WSL 側から書き換えた、消した）ときは安全側で動く：全 Vault を都度承認、時間付き許可なし、解錠の有効時間は 15 分まで。`status` と `unlock` の `policy_trusted` で分かる
- ポリシーを書いたら、エージェントを起動し直し、解錠してから `approve_policy` を送る。承認ダイアログにポリシーの要約が出るので、中身を確かめて承認すると `policy.mac` が書かれる
- 要約の Vault は、ポリシーの一覧にあるものと、一覧に無いがエージェントが鍵を預かっているもの（`default_vault` の扱いになる）を合わせて、解錠中は承認なしと都度承認に分けて件数とともに並べる。端末鍵（`vault_id` が `serk:` で始まる鍵）は Vault に数えず、ポリシーの一覧にあるものと預かっているものを、解錠中は承認なしと都度承認に分けて ID で並べ、一覧に無い端末鍵の扱いとあわせて書く。承認なしの端末鍵が 20 件を超えると、Vault と同じく承認させない。復元できなかった鍵（所属を確かめていない）は数えない。復号した名前を含む文面は、破棄するときにゼロ化する（Windows の画面の部品に渡した写しは対象外）。Windows Hello には要約ではなく固定の文（「serk: 承認ポリシー（policy.json）を有効にします」）を渡す
- 一覧に無い Vault の名前は、CLI が `key_id`（端末鍵）と `envelope` で送った名前の一覧を、エージェントの中で復号して使う。復号した名前は応答に返さないので、端末鍵の復号の承認は求めない。名前は CLI の申告なので、要約には「申告」と書く（ポリシーの一覧にある Vault は、ポリシーの `display_name` を使う）
- 解錠中は承認を省く Vault は、ID を省略せずに全件並べる。既定で承認なしになるものを含めて 20 件を超えると全件を画面で確かめられないので、`approve_policy` は `bad_request` を返して承認させない（都度承認の Vault は 20 件を超えると「ほか N 件」と省略する）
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

## 起動の引数

| 引数 | 既定 | 中身 |
|---|---|---|
| `--pipe <name>` | 利用者の SID から決めた名前 | 待ち受ける Named Pipe（`\\.\pipe\<英数字と - _ .>`） |
| `--data-dir <dir>` | `%LOCALAPPDATA%\serk\agent` | データのフォルダ |
| `--hello-key-name <name>` | `serk-win-agent-unlock-v1` | `key_credential` の解錠に使う Windows Hello の鍵の名前。実機の確かめ（`docs/windows-probe.md`）で、普段使いの鍵と分けるときだけ渡す。`serk-win-agent-` で始まり、英数字と `-` `_` `.` だけの 64 文字以内 |

鍵の名前を変えると、前の名前の鍵で保護した `unlock-key.dpapi` は取り出せない。普段使いのデータのフォルダでは名前を変えない。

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
echo '{"vaults":{"vault-0002":{"require_prompt_every_time":true,"display_name":"本番"}}}' > "$D/policy.json"
P='\\.\pipe\serk-agent-manual'
"$R/serk-win-agent.exe" --pipe "$P" --data-dir "$(wslpath -w "$D")" &
send() { printf '%s\n' "$@" | "$R/serk-wsl-bridge.exe" --pipe "$P"; }

# 1. 解錠（key_credential では、初回は鍵の作成と署名で 2 回ダイアログが出る）。policy_trusted は false
send '{"v":1,"id":1,"cmd":"unlock"}'
# 2. ポリシーを承認する（要約のダイアログが出る）。以後 policy_trusted は true
send '{"v":1,"id":2,"cmd":"approve_policy"}' '{"v":1,"id":3,"cmd":"status"}'
# 3. Vault 鍵を預け、通常の Vault はダイアログなしで暗号化・復号できる
#    鍵と、その鍵で作った Vault のメタデータは、serk-core の VAULT_METADATA_VECTORS の値（本番では使わない）
K=gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=
DEV_META=v1:xchacha20poly1305:sLGys7S1tre4ubq7vL2-v8DBwsPExcbH:QdfRE5sTec3ucbswuANDMiKAul7GAgZ-VojVfa947gJ1nK7gIbUecVEwYoLKZEQ
PROD_META=v1:xchacha20poly1305:0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn:rjkNWGUbfq6Pu7jCo_klVU8qpi9w2Y-olTcYFima6f4bpoyr_TNVgOi0Q7tRdtpXES-A-QjmlnyAez-4RZpLkamLsQ
send "{\"v\":1,\"id\":4,\"cmd\":\"store_key\",\"key_id\":\"dev-key\",\"vault_id\":\"vault-0001\",\"material\":\"$K\",\"persist\":true}" \
     "{\"v\":1,\"id\":5,\"cmd\":\"encrypt\",\"key_id\":\"dev-key\",\"item_id\":\"db\",\"revision\":1,\"plaintext\":\"aGVsbG8=\",\"current_metadata\":\"$DEV_META\"}"
#    id 5 の envelope を ENV に入れて復号する
send "{\"v\":1,\"id\":6,\"cmd\":\"decrypt\",\"key_id\":\"dev-key\",\"item_id\":\"db\",\"revision\":1,\"envelope\":\"$ENV\"}"
# 4. 高機密の Vault は毎回ダイアログ。grant_secs を付けると、確認のウィンドウに時間付きのボタンが出る
send "{\"v\":1,\"id\":7,\"cmd\":\"store_key\",\"key_id\":\"prod-key\",\"vault_id\":\"vault-0002\",\"material\":\"$K\",\"intent\":\"初期設定\"}"
send "{\"v\":1,\"id\":8,\"cmd\":\"encrypt\",\"key_id\":\"prod-key\",\"item_id\":\"db\",\"revision\":1,\"plaintext\":\"aGk=\",\"declared_caller\":{\"pid\":1,\"command\":\"serk write\"},\"intent\":\"deploy\",\"grant_secs\":120,\"current_metadata\":\"$PROD_META\"}" \
     '{"v":1,"id":9,"cmd":"status"}' \
     "{\"v\":1,\"id\":10,\"cmd\":\"encrypt\",\"key_id\":\"prod-key\",\"item_id\":\"db\",\"revision\":1,\"plaintext\":\"aGk=\",\"current_metadata\":\"$PROD_META\"}"
# 5. ロックしてから解錠し直すと、persist した鍵が戻る
send '{"v":1,"cmd":"lock"}' '{"v":1,"cmd":"unlock"}' '{"v":1,"cmd":"status"}'
# 6. 鍵を消す。prod-key は 5 で戻らない（persist していない）ので、先に預け直す（承認ダイアログが出る）。
#    消すときは prod-key を含むので承認ダイアログが出る。消したあとの status の key_count は 0
send "{\"v\":1,\"id\":13,\"cmd\":\"store_key\",\"key_id\":\"prod-key\",\"vault_id\":\"vault-0002\",\"material\":\"$K\"}"
send '{"v":1,"id":11,"cmd":"forget_keys","key_ids":["dev-key","prod-key"],"intent":"logout"}' '{"v":1,"id":12,"cmd":"status"}'
# 後片付け
send '{"v":1,"cmd":"shutdown"}'
rm -rf "$D"
```

期待する結果：

- 2 の `status` で `policy_trusted` が `true`。`policy.json` を書き換えて起動し直すと、解錠のあとの `policy_trusted` は `false` に戻り、通常の Vault でもダイアログが出る
- 3 の id 6 で `plaintext` が `aGVsbG8=`。`item_id` を変えて復号すると `crypto_failed`
- 4 の id 7・id 8 で確認のウィンドウが出る（本文に Vault・アイテム・操作・申告・接続元が出る）。承認のボタンを押すと、その上に Windows Hello が出る。id 8 では時間付きのボタンも出る
  - ［今回のみ承認］を選ぶと、id 9 の `status` の `grants` は空で、id 10 でもう一度ダイアログが出る
  - ［2 分間承認］を選ぶと、id 9 の `grants` に `vault-0002` の `write` が載り、id 10 はダイアログなしで通り、応答の `via` が `grant` になる
  - ［拒否］、ウィンドウを閉じる、Windows Hello の取り消しのどれかで `denied`
- 5 の `unlock` で `restored_keys` が 1（persist したのは dev-key だけ）
- 6 の id 13 と id 11 でダイアログが出る（id 11 の文面に「預けた鍵の削除」と本番（vault-0002）が出る）。承認すると `forgotten` が 2、取り消すと `denied` で何も消えない

`key_credential` で作った鍵 `serk-win-agent-unlock-v1` は、Windows の「設定」の Windows Hello からは消せない。
消すときは PoC の `key_delete` と同じく `KeyCredentialManager::DeleteAsync` を呼ぶ（いまはコマンドを用意していない）。
