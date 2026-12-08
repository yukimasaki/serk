#!/usr/bin/env bash
# WSL2 から Windows Hello の本人確認（hello_verify）を手元で試す。
# Windows の画面に Windows Hello のダイアログが出るので、顔・指紋・PIN で応答する。
#
#   使い方: scripts/try-hello-verify.sh [consent|key]
#     consent（既定）: UserConsentVerifier::RequestVerificationAsync
#     key            : KeyCredentialManager（OpenAsync → 無ければ RequestCreateAsync → RequestSignAsync）
#                      鍵 "serk-poc" が残る。消すには: scripts/try-hello-verify.sh key-delete
#
# 事前に: cargo build --release --target x86_64-pc-windows-gnu
set -euo pipefail

mode="${1:-consent}"
here="$(cd "$(dirname "$0")/.." && pwd)"
bin="$here/target/x86_64-pc-windows-gnu/release"
agent="$bin/serk-poc-agent.exe"
bridge="$bin/serk-poc-bridge.exe"

for f in "$agent" "$bridge"; do
  [[ -x "$f" ]] || { echo "not built: $f" >&2; exit 2; }
done

case "$mode" in
  consent | key) req="{\"id\":1,\"cmd\":\"hello_verify\",\"mode\":\"$mode\",\"message\":\"serk PoC: Windows Hello で本人確認\"}" ;;
  key-delete) req='{"id":1,"cmd":"key_delete"}' ;;
  *) echo "usage: $0 [consent|key|key-delete]" >&2; exit 2 ;;
esac

# 既にエージェントが動いていれば使い回し、自分で起動したときだけ終了させる
started=0
if ! echo '{"cmd":"ping"}' | "$bridge" >/dev/null 2>&1; then
  "$agent" &
  started=1
  for _ in $(seq 1 50); do
    echo '{"cmd":"ping"}' | "$bridge" >/dev/null 2>&1 && break
    sleep 0.1
  done
fi
cleanup() {
  if [[ $started == 1 ]]; then
    echo '{"cmd":"shutdown"}' | "$bridge" >/dev/null 2>&1 || true
    wait 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "$req" | "$bridge"
