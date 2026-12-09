# リリースの手順

- リリースの前に `scripts/update-public-suffix-list.sh` を流し、公開サフィックス一覧の差分と版（`// VERSION:` の行）を確かめてコミットする（ADR 0014 の 3）

## 第三者ライセンスの一覧（#120）

配布物に入れる第三者の部品の告知（`THIRD-PARTY-NOTICES.txt`）は、手で書かず、ビルドのたびに `third-party/generate.mjs` が、その配布物が使っている部品から作る。

| 配布物 | プロファイル | 一覧の置き場所 | 数える部品 |
|---|---|---|---|
| MSI・`serk-setup.exe` | `windows` | インストール先（`Program Files\serk\THIRD-PARTY-NOTICES.txt`） | `serk-win-agent`（feature `webview-ui`）と `serk-win-setup` の crate（Windows の target）、承認の画面の npm のパッケージ、WebView2 SDK（`third-party/static/webview2.txt`） |
| WSL の CLI（tar.gz） | `linux-cli` | tar.gz の中 | `serk-cli`（Linux）と、同梱する `serk-wsl-bridge.exe` の crate |
| `serk-server` に埋め込む WebUI | `server` | `/THIRD-PARTY-NOTICES.txt`（設定の「第三者ライセンス」から開く） | `serk-server` の crate、`serk-wasm`、`web` の npm のパッケージ（書体を含む） |
| Chrome 拡張 | `extension` | 拡張のフォルダ・zip の直下 | `serk-wasm`、`extension` と `web` の npm のパッケージ |

- Rust の crate は `cargo-about`（`third-party/about.toml`）で数える。開発用・ビルド用の依存と、配布物の target に入らない依存は数えない
- npm のパッケージは、`package.json` の `dependencies` から `node_modules` をたどって数える（`devDependencies` は入れない。ただし、ビルドの道具が出力に書き込む `tailwindcss`・`vite`・`wxt` だけは、`generate.mjs` の `BUNDLED_DEV` で数える）。どのファイルが実際にバンドルに入ったかまでは見ないので、使っていない部品を含むことがある
- 許すライセンスは `third-party/about.toml` の `accepted`（SPDX の識別子）。一覧に無いライセンスの部品が入ると、一覧の生成が失敗する。CI の `third-party` ジョブが、4 つのプロファイルをすべて検査する
- 手で書く告知（Microsoft の WebView2 のローダー、公開サフィックス一覧）は `third-party/static/` に置く。同梱するバイナリや写しを足したら、ここに告知を足す
- 手元で作るとき：`cargo install cargo-about --version 0.9.3 --locked --features cli`、`web` と `extension` で `bun install --frozen-lockfile` のあと、`bun third-party/generate.mjs --profile <プロファイル> --out <ファイル>`
- WebUI と拡張は、CI の `web`・`extension` ジョブがビルドの前に `web/public/`・`extension/public/` へ一覧を作る（git には入れない）。手元でビルドするときも同じに作る（`bun run build` の `postbuild` が、一覧が無いと失敗する）
