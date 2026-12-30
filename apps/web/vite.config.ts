import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The UI calls the real Axiom API at /v1 (proxied in development to AXIOM_API_URL).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    host: "127.0.0.1",
    proxy: { "/v1": { target: process.env.AXIOM_API_URL ?? "http://127.0.0.1:8090", changeOrigin: false } },
  },
  build: { sourcemap: false },
});
