# リリースの手順

- リリースの前に `scripts/update-public-suffix-list.sh` を流し、公開サフィックス一覧の差分と版（`// VERSION:` の行）を確かめてコミットする（ADR 0014 の 3）

## 第三者ライセンスの一覧（#120）

配布物に入れる第三者の部品の告知（`THIRD-PARTY-NOTICES.txt`）は、手で書かず、ビルドのたびに `third-party/generate.mjs` が、その配布物が使っている部品から作る。

| 配布物 | プロファイル | 一覧の置き場所 | 数える部品 |
|---|---|---|---|
| MSI・`serk-setup.exe` | `windows` | インストール先（`Program Files\serk\THIRD-PARTY-NOTICES.txt`） | `serk-win-agent`（feature `webview-ui`）と `serk-win-setup` の crate（Windows の target）、承認の画面の npm のパッケージ、WebView2 SDK（`third-party/static/webview2.txt`） |
| WSL の CLI（tar.gz） | `linux-cli` | tar.gz の中 | `serk-cli`（Linux）と、同梱する `serk-wsl-bridge.exe` の crate |
| `serk-server` に埋め込む WebUI | `server` | `/THIRD-PARTY-NOTICES.txt`（設定の「第三者ライセンス」から開く） | `serk-server` の crate、`serk-wasm`、`web` の npm のパッケージ |
| Chrome 拡張 | `extension` | 拡張のフォルダ・zip の直下 | `serk-wasm`、`extension` と `web` の npm のパッケージ |

- Rust の crate は `cargo-about`（`third-party/about.toml`）で数える。開発用・ビルド用の依存と、配布物の target に入らない依存は数えない
- npm のパッケージは、`package.json` の `dependencies` から `node_modules` をたどって数える（`devDependencies` は入れない。ただし、ビルドの道具が出力に書き込む `tailwindcss`・`vite`・`wxt` だけは、`generate.mjs` の `BUNDLED_DEV` で数える）。どのファイルが実際にバンドルに入ったかまでは見ないので、使っていない部品を含むことがある
- 許すライセンスは `third-party/about.toml` の `accepted`（SPDX の識別子）。一覧に無いライセンスの部品が入ると、一覧の生成が失敗する。CI の `third-party` ジョブが、4 つのプロファイルをすべて検査する
- 手で書く告知（Microsoft の WebView2 のローダー、書体、公開サフィックス一覧）は `third-party/static/` に置く。同梱するバイナリや写しを足したら、ここに告知を足す
- 手元で作るとき：`cargo install cargo-about --version 0.9.3 --locked --features cli`、`web` と `extension` で `bun install --frozen-lockfile` のあと、`bun third-party/generate.mjs --profile <プロファイル> --out <ファイル>`
- WebUI と拡張は、CI の `web`・`extension` ジョブがビルドの前に `web/public/`・`extension/public/` へ一覧を作る（git には入れない）。手元でビルドするときも同じに作る（`bun run build` の `postbuild` が、一覧が無いと失敗する）

### 同梱する書体（#414）

WebUI・Chrome 拡張・承認ウィンドウで使う書体は、npm のパッケージの WOFF2 のファイルを、手を加えずに同梱する（`web/src/brand/fonts.css`）。どちらも SIL Open Font License 1.1。

| 書体 | 入手元（npm） | 版 | 元のリポジトリ | 同梱するもの |
|---|---|---|---|---|
| LINE Seed JP | `@fontsource/line-seed-jp` | 5.3.3 | [line/seed](https://github.com/line/seed) | 和文 400・700、欧文 400・700・800 |
| Spline Sans Mono | `@fontsource/spline-sans-mono` | 5.3.1 | [SorkinType/SplineSansMono](https://github.com/SorkinType/SplineSansMono) | 欧文 400・500・600 |

- 版は `web/package.json` で 1 つに固定し、パッケージのハッシュ（SHA-512）は `web/bun.lock` に入っている。`bun install --frozen-lockfile` が照らす
- 著作権の表示は `third-party/static/fonts.txt`、ライセンスの本文はパッケージの `LICENSE` から一覧に入る
- 版を上げるときは、上の表を直し、`fonts.css` の `unicode-range` が新しいファイルの文字の範囲と合うかを確かめる
