# CI の runner

ワークフローのジョブは、すべて GitHub の hosted の runner（`ubuntu-latest`。`Release` の一部は `windows-latest`）で動かす。public のリポジトリでは、hosted の runner の分数は数えられない。

- **self-hosted の runner は使わない。** public のリポジトリでは、だれでも fork から PR を出せ、PR の側でワークフローの `runs-on` を書き換えられる。self-hosted の runner を登録しておくと、他人のコードがそのマシンで動きうる。ワークフローの式では防げない
- **fork からの PR は、承認してから流す。** Settings → Actions → General の「Approval for running fork pull request workflows from contributors」を「Require approval for all external contributors」にする。承認の前に、PR の中身（ワークフローの変更を含む）を見る
- Rust の toolchain、Bun、`wasm-bindgen-cli`、`cargo-about`、Playwright の Chromium とそのシステムのライブラリは、ジョブが毎回入れる。C コンパイラ、Python、`curl`、Node.js（`wasm-bindgen-test-runner` が WASM のテストを動かす）は、runner に入っているものを使う

2026-12-10 から公開の前までは、hosted の runner の分数を使い切らないよう、`CI`・`公開できない情報`・`依存の脆弱性` を self-hosted の runner で動かしていた（#207）。

## CI のジョブと差分判定

- **公開できない情報の検査**では、[検査のスクリプト](../scripts/check-public-info.py)が、追跡しているファイル、PR（push なら push した範囲）のコミットごとの差分とメッセージ、PR のタイトルと本文を見る。個人のホームのパス、メールアドレス、LAN・tailnet のアドレス、Windows のマシン名、トークンや秘密鍵などの形があれば失敗する。公開してよいものは、理由を付けて [例外の一覧](../scripts/public-info-exceptions.toml) に書く。変更の種類にかかわらず毎回流す。詳しくは「公開できない情報の検査」の節にある。
- **Rust（fmt・clippy・test・wasm32・MSRV・ライセンス）**では、安定版 Rust、サポートする最低 Rust バージョン、第三者ライセンスを検査する。
- **WebUI・Chrome 拡張・統合確認**では、各クライアントを検査し、WebUI を埋め込んだサーバの release ビルドと HTTP 応答を確認する。
- **Rust・WebUI・Chrome 拡張の依存を監査**では、Cargo.lock と WebUI・Chrome 拡張それぞれの bun.lock を検査する。依存関連の変更、毎日の定期実行、手動実行で動く。

Rust と WebUI のジョブは、PR の変更パスを [差分判定スクリプト](../.github/ci-checks.py) に渡し、必要な検査を選ぶ。文書だけの PR で検査対象がなければ、この 2 つのジョブは検査ステップをスキップして成功を返す。main への push、手動実行、PR の差分を取得できないときは全検査を実行する。共通のマニフェスト、lockfile、ツールチェーン、CI の設定、分類外の変更でも全検査を実行する。

暗号コア、WASM、WebUI、Chrome 拡張のいずれかに変更があれば、ネイティブと WASM、および両クライアントの golden vector を検査する。各ジョブでは前の検査が失敗しても、準備が済んだ独立の検査を続ける。失敗はステップとジョブの結果に反映される。

## 公開できない情報の検査

`CI` とは別のワークフローにしている。push では `before..after` の範囲だけを見るので、続けて push されても前の実行を取り消さない。PR のタイトルか本文を直すと、この検査だけがやり直される。本文で失敗したときは、本文を直せばよい（前の実行の re-run は、直す前の本文を見る）。

手で流すと、そのブランチの全部のコミットを見る。タグの push では動かない。リリースするコミットは、main に入るときに見ているため。タグの名前とメッセージは見ない。

ログには、見た範囲とコミットの数、見つけた場所と種類を出す。値は出さず、ファイル名の中にあれば `***` に替える。

次のものは見つけられない。通ったあとも、自分で読んで確かめる。

- 人の名前、社名、非公開のリポジトリの名前。形が決まっていないため
- UTF-16 のファイル（PowerShell の出力など）、画像などのバイナリの中身。NUL のあるファイルは読まない
- 途中のコミットだけにあったもののうち、`.gitattributes` で `-diff` を付けたファイルの中身と、バイナリや空のファイルの名前。差分に出ないため（最後まで残っていれば、名前とテキストの中身は見つかる）
- 途中のコミットにあった、8000 バイトより後ろに NUL のあるファイル。git がテキストとして出すので、差分を正しく区切れない。検査が終了コード 2 で止まるか、見落とす
- コミットの名義（author と committer）の名前とメールアドレス。名義は、コミットする人が自分で決めて公開するものとして扱う

コミットのメッセージと PR の本文には例外を書けない。`Signed-off-by` や `Co-authored-by` の行にメールアドレスがあると止まる。`users.noreply.github.com` のアドレスなら通る。GitHub が squash マージで足す行にも当たるので、外の人の PR を受ける前に扱いを決める。
