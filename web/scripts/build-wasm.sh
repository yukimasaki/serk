#!/usr/bin/env bash
# serk-wasm を wasm32 でビルドし、wasm-bindgen で web/src/wasm/pkg に JS のバインディングを出す。
# wasm-bindgen CLI のバージョンは Cargo.lock の wasm-bindgen と同じものを使う。
set -euo pipefail

web_dir="$(cd "$(dirname "$0")/.." && pwd)"
root_dir="$(cd "$web_dir/.." && pwd)"
out_dir="$web_dir/src/wasm/pkg"

profile="${SERK_WASM_PROFILE:-release}"
cargo build --manifest-path "$root_dir/Cargo.toml" -p serk-wasm \
  --target wasm32-unknown-unknown --profile "$profile"

target_dir="$(cargo metadata --manifest-path "$root_dir/Cargo.toml" --format-version 1 --no-deps \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
profile_dir="$profile"
if [ "$profile" = "dev" ]; then profile_dir="debug"; fi

wasm-bindgen --target web --out-dir "$out_dir" \
  "$target_dir/wasm32-unknown-unknown/$profile_dir/serk_wasm.wasm"
