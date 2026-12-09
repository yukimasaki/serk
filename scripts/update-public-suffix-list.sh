#!/usr/bin/env bash
# 公開サフィックス一覧を、公式の配布元から取り込み直す（ADR 0014 の 3）。
# リリースのたびに実行し、差分と版（`// VERSION:` の行）をコミットする。
set -euo pipefail

dest="$(cd "$(dirname "$0")/.." && pwd)/crates/serk-core/data/public_suffix_list.dat"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

curl -fsSL --max-time 60 -o "$tmp" https://publicsuffix.org/list/public_suffix_list.dat
# 形が壊れた一覧や、別のものを取り込まないための最低限の確認
grep -q '^// ===BEGIN ICANN DOMAINS===$' "$tmp"
grep -q '^// ===BEGIN PRIVATE DOMAINS===$' "$tmp"
grep -q '^// VERSION: ' "$tmp"
grep -qx 'com' "$tmp"

mv "$tmp" "$dest"
grep -E '^// (VERSION|COMMIT):' "$dest"
