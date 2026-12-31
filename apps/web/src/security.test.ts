import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const SRC = join(__dirname);
/** Source with comments removed, so documentation that mentions storage does not count as use. */
const code = (f: string) => readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
function files(d: string): string[] {
  return readdirSync(d).flatMap((f) => {
    const p = join(d, f);
    return statSync(p).isDirectory() ? files(p) : /\.(ts|tsx)$/.test(f) && !/\.test\.tsx?$/.test(f) ? [p] : [];
  });
}

test("web storage is used only for the theme preference and the transient OIDC state store", () => {
  const offenders = files(SRC).filter((f) => /\b(localStorage|sessionStorage)\b/.test(code(f)));
  expect(offenders.map((f) => f.slice(SRC.length + 1)).sort()).toEqual(["auth/oidc.ts", "theme/theme.tsx"]);
});

test("no eval / new Function / dangerouslySetInnerHTML in app code", () => {
  for (const f of files(SRC)) {
    const s = readFileSync(f, "utf8");
    expect(s, f).not.toMatch(/\beval\(|new Function\(|dangerouslySetInnerHTML/);
  }
});

test("the browser never sends a tenant header", () => {
  for (const f of files(SRC)) expect(readFileSync(f, "utf8"), f).not.toMatch(/["']x-(axiom-)?tenant/i);
});
