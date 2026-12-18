#!/bin/sh
# Builds the browser parts of tetherd into OUT_DIR (default target/web),
# which tetherd serves at /web/assets/: the web client (crates/tether-web)
# and the console's behaviours (crates/tether-console), both Rust built to
# WebAssembly, plus web-client.js and console.js, the one-line modules that
# start each one (browsers can only start WebAssembly from a script). Needs the wasm32-unknown-unknown target; installs the wasm-bindgen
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
cargo build -p tether-web -p tether-console --target wasm32-unknown-unknown --profile wasm ${CARGO_LOCKED:-}
target=${CARGO_TARGET_DIR:-target}
for crate in tether_web tether_console; do
  wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section \
    --out-dir "$out" "$target/wasm32-unknown-unknown/wasm/$crate.wasm"
done
# Each starter loads its module; if that fails (say the .wasm is missing), the
# web client page says so instead of showing "Loading…" for ever.
cat > "$out/web-client.js" <<'JS'
import init from "./tether_web.js";
init({ module_or_path: "/web/assets/tether_web_bg.wasm" }).catch((e) => {
  const m = document.getElementById("w-msg");
  if (m) m.textContent = "The web client didn't load: " + e;
  document.getElementById("w-loading")?.setAttribute("hidden", "");
});
JS
cat > "$out/console.js" <<'JS'
import init from "./tether_console.js";
init({ module_or_path: "/web/assets/tether_console_bg.wasm" });
JS
ls -l "$out"
