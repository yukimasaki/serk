#!/usr/bin/env bash
# 開発用の serk-server を裏で立ち上げ、試す用のアカウントと Vault・アイテムを seed し、
# Tailscale の HTTPS（tailnet の中だけ）で開けるようにする。
#
#   scripts/dev-server.sh up      ビルド → 起動 → Tailscale の serve → seed（済んでいれば飛ばす）
#   scripts/dev-server.sh down    サーバを止め、このスクリプトが足した Tailscale の serve を外す
#   scripts/dev-server.sh reset   down のあと、DB と CLI の状態を消して up し直す
#   scripts/dev-server.sh status  動いているか、URL、試す用のアカウントを表示する
#
# 環境変数：
#   SERK_DEV_DIR          DB・CLI の状態・ログ・Secret Key を置く場所
#                         （既定 ${XDG_STATE_HOME:-~/.local/state}/serk-dev）
#   SERK_DEV_PORT         serk-server が 127.0.0.1 で待ち受けるポート（既定 8185）
#   SERK_DEV_HTTPS_PORT   tailnet に出す HTTPS のポート（既定 9185）
#   SERK_DEV_PUBLIC_URL   公開の URL を自分で決める（既定は tailscale status から
#                         https://<host>.<tailnet>.ts.net:<SERK_DEV_HTTPS_PORT> を作る）
#   SERK_DEV_TAILSCALE    0 なら Tailscale を使わない（http://localhost:<ポート> だけで開く）
#   SERK_KEY_HIERARCHY_V2 1 なら、serk-server で鍵の階層の版 2 への切り替えを受け付ける（既定 0）
#   SERK_PASSKEY_UNLOCK   1 なら、serk-server でパスキーの PRF で開く操作を受け付ける（既定 0）
#   SERK_PUBLIC_VAULT_WRAP 1 なら、serk-server で公開鍵ラップによる Vault の作成を受け付ける（既定 0）
#                         この 3 つは serk-server と同じ名前で、動いているサーバと違えば up が止まる
#
# funnel は使わない（インターネットには出さない）。既存の serve の設定は変えない。
set -euo pipefail
# $(...) の中の関数の失敗でも止まる。
shopt -s inherit_errexit

root_dir="$(cd "$(dirname "$0")/.." && pwd)"
dev_dir="${SERK_DEV_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/serk-dev}"
# 相対パスでも、サーバを起こすサブシェル（cd する）から同じ場所を指すようにする。
dev_dir="$(realpath -m -- "$dev_dir")"
port="${SERK_DEV_PORT:-8185}"
https_port="${SERK_DEV_HTTPS_PORT:-9185}"
use_tailscale="${SERK_DEV_TAILSCALE:-1}"
# serk-server に渡す機能の設定。値は 1 か 0 にそろえる。
server_flags=(SERK_KEY_HIERARCHY_V2 SERK_PASSKEY_UNLOCK SERK_PUBLIC_VAULT_WRAP)

# 試す用のアカウント。値はダミーで、開発用のサーバだけで使う。
dev_email="dev@example.com"
dev_password="serk-dev-password"

marker="$dev_dir/.serk-dev"
pid_file="$dev_dir/server.pid"
log_file="$dev_dir/server.log"
url_file="$dev_dir/public-url"
serve_file="$dev_dir/tailscale-serve"
seeded_file="$dev_dir/seeded"
cli_server_file="$dev_dir/cli-server"
cli_home="$dev_dir/cli"
sk_file="$dev_dir/secret-key"
local_url="http://127.0.0.1:$port"

step() { printf '\n==> %s\n' "$1"; }
die() {
  printf 'エラー: %s\n' "$1" >&2
  exit 1
}

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

target_dir() {
  local dir
  dir="$(cd "$root_dir" && cargo metadata --format-version 1 --no-deps |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
  [ -n "$dir" ] || die "cargo の target ディレクトリが分かりません"
  printf '%s\n' "$dir"
}

# JSON から値を 1 つ取り出す（python3 を使う。-I で、カレントのファイルを読み込まない）。
json_get() {
  local code="$1"
  shift
  python3 -I -c "$code" "$@"
}

# プロセスの開始時刻（/proc/<pid>/stat の 22 番目。起動からの clock tick）。無ければ空。
start_time() {
  local stat
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 0
  # 2 番目（コマンド名）は空白や括弧を含みうるので、最後の「)」の後ろから数える。
  stat="${stat##*) }"
  # shellcheck disable=SC2086 # 空白で分ける
  set -- $stat
  printf '%s\n' "${20:-}"
}

# 機能の設定の値を 1 か 0 にそろえる（serk-server の parse_bool と同じ語を受ける）。空なら 0。
flag_value() {
  case "$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" in
    '' | 0 | false | no) printf '0\n' ;;
    1 | true | yes) printf '1\n' ;;
    *) die "$1 の値が不正です（1 か 0）: $2" ;;
  esac
}

# 呼んだときに指定された機能の設定（`名前=値` を 1 行ずつ）。
requested_flags() {
  local name
  for name in "${server_flags[@]}"; do
    printf '%s=%s\n' "$name" "$(flag_value "$name" "${!name:-}")"
  done
}

# 動いている serk-server の機能の設定（`名前=値` を 1 行ずつ）。読めなければ空。
running_flags() {
  local pid="$1" name env
  env="$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null)" || return 0
  for name in "${server_flags[@]}"; do
    printf '%s=%s\n' "$name" "$(flag_value "$name" "$(printf '%s\n' "$env" | sed -n "s/^$name=//p" | tail -1)")"
  done
}

# このスクリプトが起こした serk-server の pid。動いていなければ空。
running_pid() {
  local pid started recorded exe
  [ -f "$pid_file" ] || return 0
  read -r pid started recorded <"$pid_file" || true
  case "$pid" in '' | *[!0-9]*) return 0 ;; esac
  # pid が使い回されていても、ほかのプロセスを自分のものとみなさない（開始時刻と実行ファイルで確かめる）。
  if [ -z "$started" ] || [ "$(start_time "$pid")" != "$started" ]; then
    return 0
  fi
  # ビルドし直すと実行ファイルが置き換わり、リンクの末尾に「 (deleted)」が付く。
  # 起こした実行ファイルのパスを記録しておき、それと比べる（別の worktree から起こしたサーバも見つける）。
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  case "${exe% (deleted)}" in
    */release/serk-server) [ "${exe% (deleted)}" = "${recorded:-}" ] && printf '%s\n' "$pid" ;;
  esac
  return 0
}

# pid ファイルの pid が、まだ動いているか（自分のサーバと確かめられなくても）。
recorded_pid_alive() {
  local pid started
  [ -f "$pid_file" ] || return 1
  read -r pid started _ <"$pid_file" || true
  case "$pid" in '' | *[!0-9]*) return 1 ;; esac
  [ -n "$started" ] && [ "$(start_time "$pid")" = "$started" ]
}

port_in_use() {
  # shellcheck disable=SC2016 # $1 は bash -c の側で展開する
  timeout 1 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' _ "$1" 2>/dev/null
}

# tailnet の中でのこの端末の名前（<host>.<tailnet>.ts.net）。
tailnet_host() {
  local json
  json="$(tailscale status --json)" || die "tailscale status を読めません"
  printf '%s' "$json" | json_get '
import json, sys
d = json.load(sys.stdin)
if d.get("BackendState") != "Running":
    sys.exit("Tailscale が動いていません（tailscale up でつないでください）")
name = (d.get("Self") or {}).get("DNSName", "").rstrip(".")
if not name:
    sys.exit("tailscale status から、この端末の名前を読めません")
print(name)'
}

# HTTPS のポート（$1）の serve の設定を、転送先（$2）と比べて調べる。
#   free：使われていない / ours：その転送先へ tailnet の中だけで転送している
#   funnel：funnel でインターネットに出している / other：ほかのものが使っている
serve_state() {
  local json state
  json="$(tailscale serve status --json)" || die "tailscale serve status を読めません"
  state="$(printf '%s' "$json" | json_get '
import json, sys
port, target = sys.argv[1], sys.argv[2]
raw = sys.stdin.read().strip()
d = json.loads(raw) if raw else {}
web_all = d.get("Web") or {}
for hp, on in (d.get("AllowFunnel") or {}).items():
    if not on:
        continue
    # 指定したポートの funnel と、ほかのポートで同じ転送先を出している funnel の両方を見る。
    handlers = (web_all.get(hp) or {}).get("Handlers") or {}
    if hp.rsplit(":", 1)[-1] == port or any(h.get("Proxy") == target for h in handlers.values()):
        print("funnel"); sys.exit()
if port not in (d.get("TCP") or {}):
    print("free"); sys.exit()
for hostport, web in (d.get("Web") or {}).items():
    if hostport.rsplit(":", 1)[-1] == port:
        handlers = web.get("Handlers") or {}
        if list(handlers) == ["/"] and handlers["/"].get("Proxy") == target:
            print("ours"); sys.exit()
print("other")' "$1" "$2")" || true
  case "$state" in
    free | ours | other | funnel) printf '%s\n' "$state" ;;
    *) die "tailscale serve status を読めません" ;;
  esac
}

# serve の設定を変える。operator でなければ断られるので、パスワードなしの sudo で試し直す。
ts_serve() {
  tailscale serve "$@" 2>/dev/null && return
  sudo -n tailscale serve "$@" ||
    die "tailscale serve を実行できません。sudo tailscale set --operator=\$USER を 1 回実行するか、sudo を使える端末で実行してください"
}

public_url() {
  if [ -n "${SERK_DEV_PUBLIC_URL:-}" ]; then
    printf '%s\n' "${SERK_DEV_PUBLIC_URL%/}"
  elif [ "$use_tailscale" = 0 ]; then
    printf 'http://localhost:%s\n' "$port"
  else
    local host
    host="$(tailnet_host)"
    printf 'https://%s:%s\n' "$host" "$https_port"
  fi
}

build() {
  step "ビルドします（scripts/dev-up.sh --build-only）"
  "$root_dir/scripts/dev-up.sh" --build-only
  step "試す用のアカウントを登録する道具をビルドします"
  # example は開発用の依存ごとビルドする。その中の常駐サービスのテストの部品は、release では使えない
  (cd "$root_dir" && cargo build -p serk-cli --example dev_register)
}

start_server() {
  local target="$1" url="$2" pid i
  pid="$(running_pid)"
  if [ -n "$pid" ]; then
    if [ "$(cat "$url_file" 2>/dev/null)" != "$url" ]; then
      die "動いているサーバ（pid $pid）の公開の URL が違います。scripts/dev-server.sh down で止めてから up してください"
    fi
    local running
    running="$(running_flags "$pid")"
    if [ -n "$running" ] && [ "$running" != "$(requested_flags)" ]; then
      die "動いているサーバ（pid $pid）の機能の設定が違います（$(printf '%s' "$running" | tr '\n' ' ')）。scripts/dev-server.sh down で止めてから、設定を付けて up してください"
    fi
    step "serk-server は動いています（pid $pid）"
    return
  fi
  port_in_use "$port" &&
    die "127.0.0.1:$port はすでに使われています。SERK_DEV_PORT=<別のポート> を付けて実行してください"

  step "serk-server を起動します（127.0.0.1:$port）"
  printf '%s\n' "$url" >"$url_file"
  (
    # DB の URL には固定の相対パスを渡す（開発用の場所のパスを URL として解釈し直させない）。
    cd "$dev_dir"
    # 機能の設定は、呼んだシェルの値によらず、1 か 0 にそろえて渡す。
    local name
    for name in "${server_flags[@]}"; do
      export "$name=$(flag_value "$name" "${!name:-}")"
    done
    SERK_BIND="127.0.0.1:$port" \
      SERK_DATABASE_URL="sqlite://serk.db?mode=rwc" \
      SERK_PUBLIC_URL="$url" \
      setsid nohup "$target/release/serk-server" >>"$log_file" 2>&1 </dev/null &
    # setsid と nohup は、新しいプロセスを作らずに serk-server へ置き換わるので、pid は変わらない。
    printf '%s %s %s\n' "$!" "$(start_time "$!")" "$target_release/serk-server" >"$pid_file"
  )
  read -r pid _ <"$pid_file"
  for i in $(seq 1 60); do
    if curl -fsS -o /dev/null "$local_url/api/v1/health" 2>/dev/null; then
      # 応答したのが、自分の起こしたプロセスであることを確かめる。
      [ -n "$(running_pid)" ] ||
        die "127.0.0.1:$port で応答したのは、起こした serk-server ではありません。ログを見てください：$log_file"
      return
    fi
    # 置き換わる前（setsid・nohup のあいだ）でも、プロセスが終わっていなければ待つ。
    [ -d "/proc/$pid" ] || die "serk-server が止まりました。ログを見てください：$log_file"
    [ "$i" -lt 60 ] && sleep 0.5
  done
  die "serk-server が 30 秒たっても応答しません。ログを見てください：$log_file"
}

add_serve() {
  local state
  [ "$use_tailscale" = 0 ] && return
  state="$(serve_state "$https_port" "$local_url")"
  case "$state" in
    ours)
      # 自分で足したものでなければ記録しない（down で外さない）。
      if [ "$(cat "$serve_file" 2>/dev/null)" != "$https_port $local_url" ]; then
        step "Tailscale の serve（HTTPS の $https_port → 127.0.0.1:$port）は前からあるものを使います（down では外しません）"
        return
      fi
      step "Tailscale の serve は設定済みです（HTTPS の $https_port → 127.0.0.1:$port）" ;;
    free)
      step "Tailscale の serve を足します（HTTPS の $https_port → 127.0.0.1:$port、tailnet の中だけ）"
      # 足す前に記録する（足したあとで止まっても、down で外せるように）。
      printf '%s %s\n' "$https_port" "$local_url" >"$serve_file"
      ts_serve --bg --https="$https_port" "$local_url"
      ;;
    funnel) die "Tailscale の HTTPS の $https_port か、127.0.0.1:$port へ転送するほかのポートが funnel でインターネットに出ています。tailscale serve status で確かめてください" ;;
    *) die "Tailscale の HTTPS の $https_port はほかのものが使っています。SERK_DEV_HTTPS_PORT=<別のポート> を付けて実行してください" ;;
  esac
}

# up で足した serve を、そのとき記録したポートと転送先で外す（いまの環境変数は見ない）。
remove_serve() {
  local hp to state
  [ -f "$serve_file" ] || return 0
  read -r hp to <"$serve_file" || true
  if [ -z "$hp" ] || [ -z "$to" ]; then
    die "$serve_file の形が違います。tailscale serve status で確かめてから消してください"
  fi
  state="$(serve_state "$hp" "$to")"
  case "$state" in
    ours)
      step "Tailscale の serve（HTTPS の $hp → $to）を外します"
      ts_serve --https="$hp" off
      ;;
    free) ;;
    *)
      printf '注意: Tailscale の HTTPS の %s は、ほかの転送先か funnel に変わっているので外しません\n' "$hp" >&2
      ;;
  esac
  rm -f "$serve_file"
}

# serk CLI を、開発用の状態（SERK_HOME）で動かす。
dev_serk() {
  SERK_HOME="$cli_home" "$target/release/serk" "$@"
}

seed() {
  local target="$1"
  if [ -f "$seeded_file" ]; then
    step "seed は済んでいます（作り直すときは scripts/dev-server.sh reset）"
    return
  fi
  if [ -e "$cli_home" ] || [ -e "$sk_file" ]; then
    die "前の seed が途中で止まっています。scripts/dev-server.sh reset で作り直してください"
  fi

  step "試す用のアカウントを登録します（$dev_email）"
  printf '%s\n' "$local_url" >"$cli_server_file"
  printf '%s\n' "$dev_password" |
    SERK_HOME="$cli_home" "$target/debug/examples/dev_register" \
      --server "$local_url" --email "$dev_email" --secret-key-out "$sk_file"

  step "Vault とアイテムを作ります"
  # ログイン情報（拡張の候補に出る）。パスワードは生成する。
  dev_serk vault create web --description "サイトのログイン情報"
  printf '%s\n' "alice@example.com" "https://example.com/login" |
    dev_serk item create example.com --vault web --kind login \
      --field username:text --field url:url --generate password:20
  printf '%s\n' "alice" "https://login.example.org/" |
    dev_serk item create example.org --vault web --kind login \
      --field username:text --field url:url --generate password:20
  printf '%s\n' "bob@example.net" "https://app.example.net/signin" |
    dev_serk item create example.net --vault web --kind login \
      --field username:text --field url:url --generate password:20

  # 開発用のシークレット。
  dev_serk vault create dev --description "開発用のシークレット"
  printf '%s\n' "https://api.example.com" |
    dev_serk item create api --vault dev --field endpoint:url --generate token:40
  printf '%s\n' "app" |
    dev_serk item create db --vault dev --field username:text --generate password:24

  # 高機密の印を付けた Vault。
  dev_serk vault create prod --description "本番の資格情報（ダミー）" --sensitive
  printf '%s\n' "deploy" |
    dev_serk item create deploy-key --vault prod --field username:text --generate secret:48

  : >"$seeded_file"
}

summary() {
  local url pid state flags=""
  url="$(cat "$url_file" 2>/dev/null || true)"
  pid="$(running_pid)"
  state="止まっています"
  if [ -n "$pid" ]; then
    state="動いています（pid $pid）"
    flags="$(running_flags "$pid" | sed 's/^/  /; s/=1$/: 有効/; s/=0$/: 無効/')"
  fi
  cat <<EOF

------------------------------------------------------------
serk-server：$state
  WebUI（tailnet の端末から）: ${url:-（未設定）}
  WebUI（この端末から）      : $local_url
  ログ                       : $log_file
${flags:+機能の設定：
$flags
}
試す用のアカウント：
  メールアドレス     : $dev_email
  マスターパスワード : $dev_password
  Secret Key         : $sk_file に保存（0600）

この端末で CLI を試すとき：
  export SERK_HOME='$cli_home'
  export PATH='$target/release':"\$PATH"
  serk vault list
------------------------------------------------------------
EOF
}

prepare_dir() {
  if [ -d "$dev_dir" ] && [ ! -f "$marker" ] && [ -n "$(ls -A "$dev_dir")" ]; then
    die "$dev_dir に、このスクリプトが作ったものではないファイルがあります。SERK_DEV_DIR で別の場所を指定してください"
  fi
  mkdir -p "$dev_dir"
  chmod 700 "$dev_dir"
  : >"$marker"
}

cmd_up() {
  local url state
  umask 077
  command -v curl >/dev/null 2>&1 || die "curl がありません"
  if [ "$use_tailscale" != 0 ]; then
    command -v tailscale >/dev/null 2>&1 || die "tailscale がありません（SERK_DEV_TAILSCALE=0 で、この端末だけで開けます）"
    command -v python3 >/dev/null 2>&1 || die "python3 がありません（Tailscale の設定を読むのに使います）"
  fi
  prepare_dir
  # seed した CLI の状態は、そのときのサーバの URL を持つ。ポートを変えたら作り直しが要る。
  if [ -f "$seeded_file" ] && [ "$(cat "$cli_server_file" 2>/dev/null)" != "$local_url" ]; then
    die "seed したときと SERK_DEV_PORT が違います（CLI の接続先が合いません）。同じポートで up するか、scripts/dev-server.sh reset で作り直してください"
  fi
  url="$(public_url)"
  # 先に、HTTPS のポートがほかのものに使われていないかを確かめる（ビルドの前に止まる）。
  if [ "$use_tailscale" != 0 ]; then
    state="$(serve_state "$https_port" "$local_url")"
    [ "$state" != funnel ] ||
      die "Tailscale の HTTPS の $https_port か、127.0.0.1:$port へ転送するほかのポートが funnel でインターネットに出ています。tailscale serve status で確かめてください"
    [ "$state" = free ] || [ "$state" = ours ] ||
      die "Tailscale の HTTPS の $https_port はほかのものが使っています。SERK_DEV_HTTPS_PORT=<別のポート> を付けて実行してください"
  fi
  build
  start_server "$target" "$url"
  add_serve
  seed "$target"
  summary
}

cmd_down() {
  local pid i
  pid="$(running_pid)"
  if [ -n "$pid" ]; then
    step "serk-server（pid $pid）を止めます"
    kill -INT "$pid"
    for i in $(seq 1 40); do
      [ -d "/proc/$pid" ] || break
      [ "$i" -lt 40 ] && sleep 0.25
    done
    [ -d "/proc/$pid" ] && die "serk-server（pid $pid）が止まりません"
  elif recorded_pid_alive; then
    # 記録した pid は動いているのに自分のサーバと確かめられない。DB を消す前に止まる。
    die "$pid_file の pid は動いていますが、記録した serk-server と確かめられません。手で確かめてから止めてください"
  else
    step "serk-server は動いていません"
  fi
  rm -f "$pid_file"
  # SERK_DEV_TAILSCALE ではなく、up で足したときの記録に従って外す。
  remove_serve
}

cmd_reset() {
  [ ! -d "$dev_dir" ] || [ -f "$marker" ] ||
    die "$dev_dir は、このスクリプトが作った場所ではないので消しません"
  # サーバが動いているうちに消す（サーバのセッションも失効させる）。
  if [ -d "$cli_home" ] && [ -x "$target/release/serk" ]; then
    step "開発用の CLI の状態と鍵束の鍵を消します"
    dev_serk purge --yes || true
  fi
  cmd_down
  step "$dev_dir を消します"
  rm -rf -- "$dev_dir"
  cmd_up
}

# 機能の設定の値を、どのコマンドでも先に確かめる（不正な値で止める）。
for flag in "${server_flags[@]}"; do
  flag_value "$flag" "${!flag:-}" >/dev/null
done

target="$(target_dir)"
target_release="$target/release"
case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  reset) cmd_reset ;;
  status) summary ;;
  *) usage ;;
esac
