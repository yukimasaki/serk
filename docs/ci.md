# CI の runner

`CI`（`.github/workflows/ci.yml`）と `依存の脆弱性`（`.github/workflows/audit.yml`）のジョブは、GitHub が用意する hosted の runner ではなく、self-hosted の runner で動かす（#207）。非公開のあいだは hosted の runner の分数が数えられ、2026 年 12 月は 10 日で予算に届いて CI が止まったため。

## どの runner で動くか

| 実行のきっかけ | runner |
|---|---|
| main への push、同じリポジトリのブランチからの PR、手で流す（`workflow_dispatch`） | self-hosted（ラベル `self-hosted`・`linux`・`x64`・`ci`） |
| fork からの PR | hosted（`ubuntu-latest`） |
| `依存の脆弱性` の毎日の定期の実行 | hosted（`ubuntu-latest`） |
| `Release`（`.github/workflows/release.yml`） | hosted（Windows の runner が要り、回数も少ない） |

runner は、ジョブの `runs-on` の式で決まる。

```yaml
runs-on: ${{ github.event.pull_request.head.repo.fork && 'ubuntu-latest' || fromJSON(vars.CI_RUNS_ON || '["self-hosted","linux","x64","ci"]') }}
```

- self-hosted の runner には sudo が無い。Rust の toolchain（rustup）、Bun、Playwright の Chromium の本体はジョブが毎回入れる。C のツール（`build-essential`）と、Chromium が要るシステムのライブラリは runner の側に入れてある。ジョブに新しいシステムのパッケージが要るときは、runner の側に足してもらう
- self-hosted の runner は 1 度に 1 本のジョブしか動かさない。1 回の CI の 9 本のジョブは順に動くので、hosted より結果が出るまでが長い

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

public のリポジトリでは、誰でも fork から PR を出せる。self-hosted の runner でそのジョブを流すと、他人のコードが runner のマシンで動く。ワークフローは fork からの PR を hosted に回すが、それだけに頼らない。公開の前に次をする。

1. ワークフローの既定（`'["self-hosted","linux","x64","ci"]'`）を `'"ubuntu-latest"'` に変え、`CI` と `依存の脆弱性` を hosted に戻す。public のリポジトリでは、hosted の runner の分数は数えられない
2. self-hosted の runner の登録の対象から、このリポジトリを外してもらう
3. 公開のあとも self-hosted の runner を使い続けると決めたときは、Settings → Actions → General の「Fork pull request workflows from outside collaborators」を「Require approval for all outside collaborators」にし、外部の人の PR をマージする前に中身を見る（main に入ったコードは self-hosted の runner で動く）
