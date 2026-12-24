# CI の runner

`CI`（`.github/workflows/ci.yml`）、`公開できない情報`（`.github/workflows/public-info.yml`）、`依存の脆弱性`（`.github/workflows/audit.yml`）のジョブは、GitHub が用意する hosted の runner ではなく、self-hosted の runner で動かす（#207）。非公開のあいだは hosted の runner の分数が数えられ、2026 年 12 月は 10 日で予算に届いて CI が止まったため。

## どの runner で動くか

| 実行のきっかけ | runner |
|---|---|
| main への push、同じリポジトリのブランチからの PR、手で流す（`workflow_dispatch`） | self-hosted（ラベル `self-hosted`・`linux`・`x64`・`ci`） |
| fork からの PR（fork が消されて、元のリポジトリを確かめられない PR を含む） | hosted（`ubuntu-latest`） |
| `依存の脆弱性` の毎日の定期の実行 | hosted（`ubuntu-latest`） |
| `Release`（`.github/workflows/release.yml`） | hosted（Windows の runner が要り、回数も少ない） |

runner は、ジョブの `runs-on` の式で決まる。

```yaml
runs-on: ${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && fromJSON(vars.CI_RUNS_ON || '["self-hosted","linux","x64","ci"]') || 'ubuntu-latest' }}
```

- fork からの PR のジョブを self-hosted の runner で動かさない守りの本体は、リポジトリの設定にある。非公開のあいだは、Settings → Actions → General の「Fork pull request workflows in private repositories」の「Run workflows from fork pull requests」を無効のままにする（2026-12-10 に無効であることを確かめた。`gh api repos/{owner}/{repo}/actions/permissions/fork-pr-workflows-private-repos` の `run_workflows_from_fork_pull_requests` が `false`）。無効なら、fork からの PR ではワークフローが動かない。この設定を有効にするなら、先に hosted に戻す
- 式は、PR のブランチがこのリポジトリのものだと確かめられたときだけ self-hosted を選ぶ。PR の側でワークフローを書き換えれば外せる。runner を登録する仕組みも fork の run をきっかけに runner を登録しないが、登録した runner に GitHub がどのジョブを渡すかは選べない。どちらも、上の設定の代わりにはならない
- self-hosted の runner には sudo が無い。Rust の toolchain（rustup）、Bun、Playwright の Chromium の本体はジョブが毎回入れる。C のツール（`build-essential`・`pkg-config`）、Node.js（`wasm-bindgen-test-runner` が WASM のテストを Node.js で動かす）、Git、Chromium が要るシステムのライブラリは runner の側に入れてある。runner を用意し直すときも、これらを入れる。ジョブに新しいシステムのパッケージが要るときは、runner の側に足してもらう
- self-hosted の runner は 1 台につき同時に 1 ジョブを実行する。空いている runner があれば、CI のジョブは並行して実行できる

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

## hosted に戻す

self-hosted の runner が長く使えないときは、ワークフローを変えずに、リポジトリの変数 `CI_RUNS_ON` で hosted に切り替える。

```bash
gh variable set CI_RUNS_ON --body '"ubuntu-latest"'
```

値は JSON で書く（文字列なら `"ubuntu-latest"`、ラベルの並びなら `["self-hosted","linux","x64","ci"]`）。self-hosted に戻すときは変数を消す。

```bash
gh variable delete CI_RUNS_ON
```

- 変数は、ジョブが始まるときに読まれる。切り替える前から self-hosted の runner を待っているジョブは、取り消してから流し直す
- hosted に戻すと分数を使う。1 回の CI と依存の検査で 15〜20 分ほど（2026-12-10 の時点）

## 公開するとき

public のリポジトリでは、誰でも fork から PR を出せる。self-hosted の runner でそのジョブを流すと、他人のコードが runner のマシンで動く。public のリポジトリでは、fork からの PR のワークフローを止める設定（上の「Run workflows from fork pull requests」）が無く、ワークフローの式と runner の側の検査では防げない。公開の前に次をする。

1. ワークフローの既定（`'["self-hosted","linux","x64","ci"]'`）を `'"ubuntu-latest"'` に変え、`CI`・`公開できない情報`・`依存の脆弱性` を hosted に戻す。public のリポジトリでは、hosted の runner の分数は数えられない
2. self-hosted の runner の登録の対象から、このリポジトリを外してもらう
3. 公開のあとも self-hosted の runner を使い続けることは勧めない。どうしても使うなら、Settings → Actions → General の「Fork pull request workflows from outside collaborators」を「Require approval for all outside collaborators」にし、承認の前に PR の中身（ワークフローの変更を含む）を見る。main に入ったコードも self-hosted の runner で動く
