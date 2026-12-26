#!/usr/bin/env bash
# 手元で serk を試すためのスクリプト。WASM → WebUI → serk-server → serk CLI の順にビルドし、
# serk-server をフォアグラウンドで起動する（Ctrl+C で止まる）。
# --build-only を付けると、ビルドだけして終わる（scripts/dev-server.sh が使う）。
#
# 環境変数：
#   SERK_BIND          待ち受けアドレス（既定 127.0.0.1:8080）
#   SERK_DATABASE_URL  DB（既定 ~/.local/share/serk-dev/serk.db の SQLite）
set -euo pipefail

root_dir="$(cd "$(dirname "$0")/.." && pwd)"
web_dir="$root_dir/web"
bind="${SERK_BIND:-127.0.0.1:8080}"
build_only=false
case "${1:-}" in
  "") ;;
  --build-only) build_only=true ;;
  *)
    printf 'エラー: 知らない引数です: %s\n' "$1" >&2
    exit 2
    ;;
esac

step() { printf '\n==> %s\n' "$1"; }
die() {
  printf 'エラー: %s\n' "$1" >&2
  exit 1
}

# 前提のコマンドを確かめる。足りないものはまとめて出して止まる。
check_prerequisites() {
  local missing=() locked installed libdir

  command -v cc >/dev/null 2>&1 ||
    missing+=("C コンパイラ（cc）：Debian / Ubuntu なら sudo apt install build-essential")
  command -v cargo >/dev/null 2>&1 ||
    missing+=("Rust（cargo）：https://rustup.rs/")
  command -v bun >/dev/null 2>&1 ||
    missing+=("Bun：https://bun.sh/")
  command -v cargo-about >/dev/null 2>&1 ||
    missing+=("cargo-about（WebUI に入れる第三者ライセンスの一覧を作る）：cargo install cargo-about --version 0.9.3 --locked --features cli")

  locked="$(grep -A1 '^name = "wasm-bindgen"$' "$root_dir/Cargo.lock" |
    sed -n 's/^version = "\(.*\)"$/\1/p')"
  [ -n "$locked" ] || die "Cargo.lock から wasm-bindgen のバージョンを読めません"
  installed=""
  if command -v wasm-bindgen >/dev/null 2>&1; then
    installed="$(wasm-bindgen --version | awk '{print $2}')"
  fi
  [ "$installed" = "$locked" ] ||
    missing+=("wasm-bindgen-cli $locked（今は ${installed:-なし}）：cargo install wasm-bindgen-cli --version $locked --locked")

  if command -v rustc >/dev/null 2>&1; then
    # rustup なら、rust-toolchain.toml のあるディレクトリで実行すると wasm32 も入る。
    libdir="$(cd "$root_dir" && rustc --print target-libdir --target wasm32-unknown-unknown)"
    compgen -G "$libdir/libcore-*.rlib" >/dev/null ||
      missing+=("wasm32-unknown-unknown のターゲット：rustup target add wasm32-unknown-unknown")
  fi

  if [ "${#missing[@]}" -gt 0 ]; then
    printf '次の前提が足りません。入れてから、もう一度実行してください。\n' >&2
    printf '  - %s\n' "${missing[@]}" >&2
    exit 1
  fi
}

# WebUI の元になるファイルの一覧・大きさ・更新時刻から作る指紋。
# Vite は毎回 web/dist を書き直し、そのたびに serk-server が再コンパイルされるので、
# 指紋が前回のビルドと同じなら WebUI のビルドを飛ばす。
web_fingerprint() {
  (cd "$root_dir" &&
    find Cargo.toml Cargo.lock rust-toolchain.toml crates/serk-core crates/serk-wasm web third-party \
      \( -path web/node_modules -o -path web/dist -o -path web/.vite -o -path web/src/wasm/pkg \
      -o -path web/public/THIRD-PARTY-NOTICES.txt \) -prune \
      -o -type f -printf '%p %s %T@\n' |
    LC_ALL=C sort | sha256sum)
}

# ビルドの記録：元になるファイルの指紋と、web/dist に出力されたファイルの一覧。
# 生成物が欠けたり変わったりしていれば一覧が合わなくなり、ビルドし直す。
web_build_record() {
  printf '%s\n' "$1"
  if [ -d "$web_dir/dist" ]; then
    (cd "$web_dir/dist" && find . -type f -printf '%p %s\n' | LC_ALL=C sort)
  fi
}

# 利用者が貼り付けて実行できるように、シングルクォートで囲む。
quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# 待ち受けアドレスがすでに使われていれば、ビルドする前に止まる。
check_port() {
  local host="${bind%:*}" port="${bind##*:}"
  host="${host#[}"
  host="${host%]}"
  # WSL2 のネットワーク設定によっては、閉じたポートへの接続が拒否されずに待ち続けるので、時間を区切る。
  # shellcheck disable=SC2016 # $1 と $2 は bash -c の側で展開する
  if timeout 1 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null; then
    die "$bind はすでに使われています。使っているプロセスを止めるか、SERK_BIND=127.0.0.1:<別のポート> を付けて実行してください"
  fi
}

# 子プロセスを待っているあいだの Ctrl+C でも、先へ進まずに終わる。
trap 'exit 130' INT

check_prerequisites
"$build_only" || check_port

target_dir="$(cd "$root_dir" && cargo metadata --format-version 1 --no-deps |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
[ -n "$target_dir" ] || die "cargo の target ディレクトリが分かりません"
stamp="$target_dir/serk-dev-web.stamp"

fingerprint="$(web_fingerprint)"
if [ -f "$web_dir/dist/index.html" ] && [ -f "$stamp" ] &&
  [ "$(cat "$stamp")" = "$(web_build_record "$fingerprint")" ]; then
  step "WebUI は変わっていないので、ビルドを飛ばします"
else
  step "WASM と WebUI をビルドします"
  (cd "$web_dir" && bun install --frozen-lockfile)
  # WebUI のビルドは、埋め込む第三者ライセンスの一覧が無いと止まる（docs/release.md）。
  (cd "$root_dir" && bun third-party/generate.mjs --profile server --out "$web_dir/public/THIRD-PARTY-NOTICES.txt")
  (cd "$web_dir" && bun run build)
  mkdir -p "$target_dir"
  web_build_record "$fingerprint" >"$stamp"
fi

step "serk-server をビルドします（初回は数分かかります）"
(cd "$root_dir" && cargo build --release -p serk-server)

step "serk CLI をビルドします"
(cd "$root_dir" && cargo build --release -p serk-cli)

if "$build_only"; then
  exit 0
fi

# DB には暗号文しか入らないが、ほかの利用者から読めないようにする。
umask 077
data_dir="${XDG_DATA_HOME:-$HOME/.local/share}/serk-dev"
# 試用の CLI の状態は、普段使いの状態（~/.config/serk）と混ざらない場所に置く。
cli_home="$data_dir/cli"
if [ -z "${SERK_DATABASE_URL:-}" ]; then
  mkdir -p "$data_dir"
  SERK_DATABASE_URL="sqlite://$data_dir/serk.db?mode=rwc"
fi
case "$SERK_DATABASE_URL" in
  sqlite:*)
    db_label="${SERK_DATABASE_URL#sqlite:}"
    db_label="${db_label#//}"
    db_label="${db_label%%\?*}"
    # 相対パスは、このスクリプトを実行したディレクトリが基準になる。
    case "$db_label" in
      /* | :memory:) ;;
      *) db_label="$PWD/$db_label" ;;
    esac
    ;;
  # 接続文字列にはパスワードが入ることがあるので、表示しない。
  *) db_label="SERK_DATABASE_URL の指定先" ;;
esac
export SERK_DATABASE_URL
export SERK_BIND="$bind"

# パスキーの既定のオリジンは `http://localhost:<ポート>`（ADR 0015 の 2-1）。127.0.0.1 で開くと登録できない。
web_url="http://$bind"
case "$bind" in
  127.0.0.1:*) [ -n "${SERK_PUBLIC_URL:-}" ] || web_url="http://localhost:${bind##*:}" ;;
esac

check_port

cat <<EOF

------------------------------------------------------------
serk を起動します。止めるには Ctrl+C を押します。

  WebUI : $web_url
  CLI   : $target_dir/release/serk
  DB    : $db_label

別の端末で CLI を試すとき（次の行を順に実行します）：
  export SERK_HOME=$(quote "$cli_home")
  export PATH=$(quote "$target_dir/release"):"\$PATH"
  serk login --server http://$bind --no-agent
EOF
if [ -n "${WSL_DISTRO_NAME:-}${WSL_INTEROP:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; then
  cat <<'EOF'

WSL2 では --no-agent を付けてください。付けないと CLI は Windows の
常駐エージェントを使おうとします（エージェントはこのスクリプトでは起動しません）。
EOF
fi
printf -- '------------------------------------------------------------\n\n'

exec "$target_dir/release/serk-server"
