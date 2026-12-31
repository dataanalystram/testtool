import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import { loadEnv, type Plugin } from "vite";
import { defineConfig } from "vitest/config";
import { assertNoMocksInBuild, buildCsp } from "./build/guards";

/** Injects a strict CSP <meta> into the built index.html only (dev needs the HMR preamble). */
function cspMeta(env: Record<string, string>): Plugin {
  return {
    name: "axiom-csp-meta",
    apply: "build",
    transformIndexHtml(html) {
      const tag = `<meta http-equiv="Content-Security-Policy" content="${buildCsp(env)}" />`;
      return html.replace("<head>", `<head>\n    ${tag}`);
    },
  };
}

export default defineConfig(({ command, mode }) => {
  const env = { ...loadEnv(mode, process.cwd(), "VITE_"), ...pickVite(process.env) };
  assertNoMocksInBuild(command, env);
  return {
    plugins: [react(), cspMeta(env)],
    resolve: {
      // packages/ui is source-only and has no node_modules: resolve its bare imports from apps/web.
      dedupe: ["react", "react-dom", "@radix-ui/react-dropdown-menu"],
      alias: {
        "@axiom/ui": fileURLToPath(new URL("../../packages/ui/src/index.ts", import.meta.url)),
        "@": fileURLToPath(new URL("./src", import.meta.url)),
      },
    },
    server: { fs: { allow: ["../.."] } },
    // Same-origin API in e2e: `vite preview` forwards /api/* to the real axiom-api on loopback
    // (AXIOM_E2E_API_PROXY, CI only). /api/v1/me -> /v1/me. No CORS needed; CSP stays connect-src 'self'.
    preview: process.env.AXIOM_E2E_API_PROXY
      ? { proxy: { "/api": { target: process.env.AXIOM_E2E_API_PROXY, changeOrigin: false, rewrite: (p: string) => p.replace(/^\/api/, "") } } }
      : {},
    build: {
      sourcemap: true,
      // Avoid the inline modulepreload polyfill so the CSP needs no 'unsafe-inline'.
      modulePreload: { polyfill: false },
      target: "es2022",
    },
    test: {
      environment: "jsdom",
      globals: true,
      setupFiles: ["./src/test/setup.ts"],
      include: ["src/**/*.test.{ts,tsx}", "build/**/*.test.ts"],
      css: false,
    },
  };
});

function pickVite(e: NodeJS.ProcessEnv): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(e)) if (k.startsWith("VITE_") && v !== undefined) out[k] = v;
  return out;
}
