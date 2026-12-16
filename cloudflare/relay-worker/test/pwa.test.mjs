// Static + unit checks for the shared PWA shell
// (SecureAppLocker.Relay/wwwroot). Zero dependencies, plain Node.
import assert from "node:assert";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const wwwroot = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../SecureAppLocker.Relay/wwwroot");
const read = (name) => readFileSync(path.join(wwwroot, name), "utf8");
const appJs = read("app.js");
const indexHtml = read("index.html");
const appCss = read("app.css");
const swJs = read("sw.js");
const headers = read("_headers");
const manifest = JSON.parse(read("manifest.webmanifest"));

// --- esc() really escapes (extract and run the shipped function) ---
const escMatch = appJs.match(/function esc\(value\) \{[\s\S]*?\n\}/);
assert.ok(escMatch, "esc() present in app.js");
const esc = new Function(`${escMatch[0]}; return esc;`)();
assert.equal(esc(`<script>alert("x")</script>`),
  "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
assert.equal(esc(`a & b 'c'`), "a &amp; b &#39;c&#39;");
assert.equal(esc(null), "");
assert.equal(esc(undefined), "");
assert.equal(esc(42), "42");
// attribute-breakout payload stays inert inside quoted attributes
assert.ok(!esc(`" onmouseover="alert(1)`).includes('"'));

// --- every server-controlled interpolation goes through esc() ---
for (const needle of [
  "esc(d.name)", "esc(d.ownerUsername)", "esc(u.username)",
  "esc(entry.actor)", "esc(entry.deviceName)", "esc(result)",
  "esc(d.id)", "esc(u.id)", "esc(err.message)",
]) {
  assert.ok(appJs.includes(needle), `app.js escapes ${needle}`);
}
assert.ok(!/(?<![.\w])prompt\(/.test(appJs), "no password-in-prompt() flow");
assert.ok(appJs.includes("assignmentPermissions"),
  "Manage form edits assignment permissions");
assert.ok(appJs.includes("2 ** attempt"), "events socket reconnects with backoff");
assert.ok(appJs.includes("AbortController"), "api() has a timeout");
assert.ok(appJs.includes('data-action="pause"'), "device card has Pause button");
assert.ok(appJs.includes('"Extend pause…"'), "pause can be extended");
assert.ok(appJs.includes("/api/me/password"), "self-service password change wired");
assert.ok(indexHtml.includes('id="accountBtn"'), "account button present");
assert.ok(indexHtml.includes('id="passwordSheet"'), "change-password sheet present");

// --- every $("id") the JS touches exists in the HTML ---
const ids = new Set([...appJs.matchAll(/\$\("([A-Za-z0-9]+)"\)/g)].map((m) => m[1]));
assert.ok(ids.size > 30);
for (const id of ids) {
  assert.ok(indexHtml.includes(`id="${id}"`), `#${id} exists in index.html`);
}

// --- a11y structure ---
assert.match(indexHtml, /role="tablist"/);
assert.match(indexHtml, /aria-selected="true"/);
assert.match(indexHtml, /role="radiogroup"/);
assert.match(indexHtml, /role="radio" aria-checked="true"/);
assert.match(indexHtml, /aria-modal="true"/);
assert.match(indexHtml, /name="color-scheme" content="light dark"/);
assert.ok(!indexHtml.includes('id="deviceList" class="device-grid" aria-live'),
  "device list is not a live region (poll would announce constantly)");

// [hidden] must beat author display rules, or the unlock sheet
// (display:flex backdrop) is pinned open over the app.
assert.match(appCss, /\[hidden\]\s*\{\s*display:\s*none\s*!important/);
assert.match(appCss, /prefers-reduced-motion: reduce/);
assert.match(appCss, /summary:focus-visible/);
assert.match(appCss, /safe-area-inset-bottom/);

// --- contrast: key text/background pairs meet WCAG AA (4.5:1) ---
function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
function cssVars(block) {
  const vars = {};
  for (const m of block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)) {
    vars[m[1]] = m[2];
  }
  return vars;
}
const light = cssVars(appCss.split("@media (prefers-color-scheme: dark)")[0]);
const dark = {
  ...light,
  ...cssVars(appCss.split("@media (prefers-color-scheme: dark)")[1].split("}")[0]),
};
for (const [name, v] of [["light", light], ["dark", dark]]) {
  assert.ok(contrast(v.text, v.bg) >= 4.5, `${name} text/bg`);
  assert.ok(contrast(v.muted, v.surface) >= 4.5, `${name} muted/surface`);
  assert.ok(contrast(v["on-accent"], v.accent) >= 4.5, `${name} on-accent/accent`);
  assert.ok(contrast(v["on-danger"], v.danger) >= 4.5, `${name} on-danger/danger`);
  assert.ok(contrast(v.danger, v.surface) >= 4.5, `${name} danger/surface`);
  assert.ok(contrast(v.ok, v.surface) >= 4.5, `${name} ok/surface`);
  assert.ok(contrast(v.warn, v.surface) >= 4.5, `${name} warn/surface`);
}

// --- service worker: shell only, API network-only, nav fallback ---
assert.match(swJs, /sal-remote-shell-v5/);
for (const p of ["/api/", "/ws/", "/hubs/"]) {
  assert.ok(swJs.includes(`startsWith("${p}")`), `sw excludes ${p}`);
}
assert.match(swJs, /event\.request\.mode === "navigate"/);
assert.match(swJs, /url\.origin !== self\.location\.origin/);

// --- headers + manifest + icons ---
assert.match(headers, /Content-Security-Policy:.*object-src 'none'/);
assert.match(headers, /Cache-Control: no-cache/);
assert.match(headers, /Permissions-Policy:/);
assert.equal(manifest.display, "standalone");
assert.equal(manifest.name, "AppLock by Biplop");
assert.equal(manifest.short_name, "AppLock");
assert.equal(manifest.theme_color, "#6d28d9");
assert.ok(indexHtml.includes("<title>AppLock by Biplop Remote</title>"),
  "index.html carries the AppLock by Biplop brand");
const pngIcons = manifest.icons.filter((i) => i.type === "image/png");
assert.ok(pngIcons.some((i) => i.sizes === "192x192"));
assert.ok(pngIcons.some((i) => i.sizes === "512x512"));
assert.ok(pngIcons.some((i) => i.purpose === "maskable"));
for (const icon of manifest.icons) {
  const file = path.join(wwwroot, icon.src);
  assert.ok(existsSync(file), `${icon.src} exists`);
  if (icon.type === "image/png") {
    const bytes = readFileSync(file);
    assert.deepEqual([...bytes.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47],
      `${icon.src} is a PNG`);
    const [w, h] = [bytes.readUInt32BE(16), bytes.readUInt32BE(20)];
    assert.equal(`${w}x${h}`, icon.sizes, `${icon.src} dimensions match manifest`);
  }
}
assert.match(indexHtml, /apple-touch-icon" href="\/icon-192\.png"/);

console.log("ALL PWA TESTS PASSED");
