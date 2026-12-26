# serk の Chrome 拡張

serk のログイン情報をブラウザで使うための拡張です。設計は [ADR 0014](../docs/adr/0014-browser-extension-scope-and-threat-model.md) にあります。ログイン、拡張で使う Vault の選択、ロックの解除、選んだ Vault の同期、ロック（#110）と、開いているページに合うログイン情報を候補に出し、選ぶと入力して送信すること（#111）ができます。ページの中に出す部品は後の段です。

## 作り

- `src/core/`：service worker の処理（WXT に依らない）。`controller.ts` がログイン・選択・ロック解除・同期・ロックを持つ。`autofill/` が候補（フレームの列を `serk-wasm` の `match_item` に照らす）と、入力の前の照合を持つ
- `src/content/`：content script の処理。鍵も値も持たず、入力欄を探して送り先を答え、渡された値を入れ、照合した送り先に固定して送る
- `src/ui/`：ポップアップの画面（React と Tailwind。見た目は #93 で決める）
- `src/entrypoints/`：WXT の入口（service worker・ポップアップ・content script）
- WebUI と同じコード（API のクライアント、鍵導出の検査、確認済みの基準、`serk-wasm`）は、写さずに `@web`（`../web/src`）から読む

鍵は service worker の WASM の中（`serk-wasm` の鍵束）にだけ持ち、ポップアップには渡しません。

## Windows サービスに接続する形（ADR 0014 の 6）

Windows に serk の Windows サービス（サービスモード）を入れ、`serk agent extension-vaults --add <Vault>` で拡張機能で使う Vault を
許可してあれば、ログインのときにネイティブメッセージングのホスト（`serk.agent`、`serk-native-host.exe`）につなぎ、選ぶ画面を出さずに
許可した Vault を範囲にする。許可はサーバとアカウントごとで、拡張はログイン中のアカウントの分だけを使う。ロックの解除は［Windows Hello でロックを解除］で、鍵は Windows サービスから受け取り、
保存場所に置かない。Windows サービスがロックしたときと、接続が切れたときは、拡張機能もロックする。ポリシーが変わったときは、外れた Vault の鍵と平文を捨て、残りの Vault はロック解除したままにする（続けてよいと確かめられなければロックする）。

- 接続の処理は `src/core/agentLink.ts`、ログインとロック解除は `src/core/controller.ts`
- ポリシーで拡張機能で使う Vault が変わっても、ログアウトせずにロックし、ロックの画面から「拡張機能で使う Vault の変更」を始めて、
  WebUI のパスキーの承認で反映する（ADR 0014 の 9-4）。始める条件は `src/core/scopeChange.ts`
- ポリシーから外れた Vault は、承認を待たずに今のセッションの範囲から外す（同じ 9-4 の「範囲を縮める」）。外すだけの変更に承認は要らない
- 拡張だけで解錠する形でも、ポップアップを開いたときとロックを解除するときにポリシーの一覧を読み、出す Vault があれば
  つなぐ形への切り替えを案内する。選んだら、先に Windows Hello で鍵を受け取れるかを試し、受け取れなければ何も変えない。済んだら保存してある Secret Key と鍵を消す（同じ 9-4 の「拡張だけで解錠する形からの切り替え」）
- テストでは `src/test/fakeAgent.ts` がホストと Windows サービスのふりをする（同じ包み方を Node の暗号でする。golden vector で確かめる）
- Windows Hello の承認を待つあいだ、ポップアップに「確認コード」を出す。承認ウィンドウの確認コードと見比べてもらう（#135）
- 拡張の ID は `wxt.config.ts` の `key` で `hnfmbjiopnedcjldcldgicgjefldoilo` に固定してある。ホストのマニフェストの
  `allowed_origins` はこの ID だけ

## 権限

| 権限 | 使う所 |
|---|---|
| `storage` | ログインの状態と設定を置く。値の置き場所は ADR 0014 の 5 |
| `alarms` | 自動ロック、定期の同期、コピーした値を消す期限 |
| `idle` | デバイスがロックされたら、拡張機能もロックする |
| `webNavigation` | 候補を出すフレームの URL とドキュメントの ID を、ブラウザから取る |
| `nativeMessaging` | Windows サービスに接続する |
| `offscreen`・`clipboardRead`・`clipboardWrite` | コピーした値を、30 秒あとかロックしたときにクリップボードから消す（#430）。読むのは、中身がコピーした値のままかを確かめるときだけ |

サーバへのアクセスは、ログインのときにそのサーバの分だけを求める。

## ビルドとテスト

Rust（`wasm32-unknown-unknown` のターゲット）、`wasm-bindgen-cli`（`Cargo.lock` と同じ版）、`cargo-about`（[README](../README.md#試してみる) の前提と同じ）、Bun が要ります。

```bash
(cd ../web && bun install --frozen-lockfile)
bun install --frozen-lockfile
(cd .. && bun third-party/generate.mjs --profile extension --out extension/public/THIRD-PARTY-NOTICES.txt)   # 無いと build が失敗する
bun run build       # serk-wasm をビルドしてから .output/chrome-mv3 に出す
bun run typecheck
bun run lint
bun run test        # Vitest
```

e2e は、ビルドした拡張を Chromium に読み込ませ、手元の `serk-server`（空の SQLite）に対して、ログインからロックまでを通します。候補と入力は、確かめ用のサイト（`e2e/site.ts`。`*.test` のホスト名を手元に向ける）のログインのページで確かめます。

```bash
cargo build -p serk-server     # リポジトリのルートで
bun run build
bunx playwright install chromium
bun run e2e
```

## 手で入れて試す

1. `bun run build` で `.output/chrome-mv3` を作る
2. Chrome で `chrome://extensions` を開き、「デベロッパー モード」を有効にする
3. 「パッケージ化されていない拡張機能を読み込む」で `.output/chrome-mv3` を選ぶ
4. ツールバーの拡張のアイコンからポップアップを開き、サーバの URL・メールアドレス・マスターパスワード・Secret Key を入れてログインする（サーバへのアクセスを求める画面が出たら許可する）
5. ログイン情報のアイテム（URL を入れたもの）があるサイトのログインのページを開き、ポップアップ（または Alt+Shift+L）で候補を選ぶと、入力して送信する。アイテムの詳細で［自動で送信しない］にチェックを入れると、送信しない
