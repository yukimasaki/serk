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

# 常駐のエージェントとは別に、この実行専用のパイプ名でエージェントを起動する。
# 終了要求（shutdown）はこのパイプにしか送らないので、同時に動いている別のスクリプトや
# 常駐のエージェントを止めない。
pipe="\\\\.\\pipe\\serk-poc-try-$$-$RANDOM$RANDOM"
"$agent" --pipe "$pipe" &
agent_job=$!
cleanup() {
  echo '{"cmd":"shutdown"}' | "$bridge" --pipe "$pipe" >/dev/null 2>&1 || true
  wait "$agent_job" 2>/dev/null || true
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 50); do
  if echo '{"cmd":"ping"}' | "$bridge" --pipe "$pipe" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.1
done
[[ $ready == 1 ]] || { echo "agent did not start on $pipe" >&2; exit 1; }

echo "$req" | "$bridge" --pipe "$pipe"
