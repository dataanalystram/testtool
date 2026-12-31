// Post-build assertions on dist/: no mock code shipped, no inline scripts, CSP present.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const dist = new URL("../dist/", import.meta.url).pathname;
const failures = [];
const files = [];
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else files.push(p);
  }
})(dist);

if (files.some((f) => f.endsWith("mockServiceWorker.js"))) failures.push("dist contains mockServiceWorker.js");
for (const f of files.filter((f) => f.endsWith(".js"))) {
  const s = readFileSync(f, "utf8");
  for (const needle of ["msw/browser", "setupWorker", "mock.analyst (synthetic)", "x-axiom-mock"]) {
    if (s.includes(needle)) failures.push(`${f} contains mock code marker "${needle}"`);
  }
}
const html = readFileSync(join(dist, "index.html"), "utf8");
if (!html.includes('http-equiv="Content-Security-Policy"')) failures.push("index.html has no CSP meta");
for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
  if (!/\bsrc=/.test(m[1]) || m[2].trim() !== "") failures.push(`inline <script> in index.html: ${m[0].slice(0, 80)}`);
}
if (/\son[a-z]+=/i.test(html)) failures.push("inline event handler attribute in index.html");

if (failures.length) {
  console.error("check-dist FAILED:\n- " + failures.join("\n- "));
  process.exit(1);
}
console.log(`check-dist OK (${files.length} files): no mock code, no inline scripts, CSP meta present.`);
