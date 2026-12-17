// Starts the Tether web client (crates/tether-web, built to WebAssembly).
import init, { start } from "/web/assets/tether_web.js";

try {
  await init({ module_or_path: "/web/assets/tether_web_bg.wasm" });
  start();
} catch (e) {
  const m = document.getElementById("w-msg");
  if (m) m.textContent = "The web client didn't start: " + e;
  const l = document.getElementById("w-loading");
  if (l) l.hidden = true;
}
