#!/usr/bin/env bash
# npm 系の依存（bun.lock）の既知の脆弱性を調べる（#156）。
#
#   scripts/bun-audit.sh <web|extension>
#
# - 本番の依存（配布物に入るもの）：重さに関係なく、1 件でもあれば失敗する
# - 開発用の依存も含めた全体：high と critical があれば失敗する
# - それより軽い（moderate・low）開発用の依存の件は、一覧を出して警告だけにする
#
# 無視する advisory は scripts/bun-audit-ignore.txt に、理由と一緒に書く。
set -euo pipefail

dir="${1:?使い方：scripts/bun-audit.sh <web|extension>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
ignore_file="$root/scripts/bun-audit-ignore.txt"

ignore_args=()
if [ -f "$ignore_file" ]; then
  # 1 行に 1 つ。行頭の GHSA の ID（か数字の ID）だけを読み、# から後ろは理由として読み飛ばす
  while read -r id _; do
    case "$id" in
      ''|'#'*) continue ;;
    esac
    ignore_args+=("--ignore=$id")
  done < "$ignore_file"
fi

cd "$root/$dir"

status=0

echo "== 本番の依存（どの重さでも失敗にする）"
bun audit --prod "${ignore_args[@]}" || status=1

echo "== 開発用の依存を含めた全体（high 以上で失敗にする）"
bun audit --audit-level=high "${ignore_args[@]}" || status=1

echo "== 開発用の依存を含めた全体（moderate・low も出す。警告だけ）"
if ! bun audit "${ignore_args[@]}"; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::warning title=bun audit（$dir）::開発用の依存に、moderate か low の既知の脆弱性があります。上の一覧を見てください"
  fi
fi

exit "$status"
