#!/bin/sh
# Builds the web client (crates/tether-web) into OUT_DIR (default
# target/web): tether_web.js and tether_web_bg.wasm, which tetherd serves at
# /web/. Needs the wasm32-unknown-unknown target; installs the wasm-bindgen
# command that matches Cargo.lock when it's missing.
set -eu
out=${1:-target/web}
cd "$(dirname "$0")/../.."
version=$(sed -n '/^name = "wasm-bindgen"$/{n;s/^version = "\(.*\)"$/\1/p;}' Cargo.lock)
if [ -z "$version" ]; then
  echo "wasm-bindgen isn't in Cargo.lock" >&2
  exit 1
fi
if [ "$(wasm-bindgen --version 2>/dev/null | cut -d' ' -f2)" != "$version" ]; then
  cargo install wasm-bindgen-cli --version "$version" --locked
fi
rustup target add wasm32-unknown-unknown 2>/dev/null || true
cargo build -p tether-web --target wasm32-unknown-unknown --profile wasm ${CARGO_LOCKED:-}
target=${CARGO_TARGET_DIR:-target}
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section \
  --out-dir "$out" "$target/wasm32-unknown-unknown/wasm/tether_web.wasm"
ls -l "$out"
