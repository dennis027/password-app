import { defineConfig } from "vitest/config";
import type { Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const target = process.env.API_TARGET ?? "http://localhost:8000";
const apiUrl = (process.env.VITE_API_URL ?? "").replace(/\/+$/, "");

/** Static hosts (GitHub Pages) can't send headers, so ship the CSP nginx would set as a <meta> tag.
 *  (frame-ancestors is not supported in <meta>; everything else matches deploy/nginx/denpass.conf.) */
function cspMeta(api: string): Plugin {
  const wss = api.replace(/^http/, "ws");
  const csp = [
    "default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:", `connect-src 'self' ${api} ${wss} https://api.pwnedpasswords.com`, "font-src 'self'",
    "object-src 'none'", "base-uri 'none'", "form-action 'self'", "upgrade-insecure-requests",
  ].join("; ");
  return {
    name: "denpass-csp-meta",
    apply: "build",
    transformIndexHtml: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: csp }, injectTo: "head-prepend" }],
  };
}

export default defineConfig({
  base: process.env.VITE_BASE ?? "/",
  plugins: [react(), tailwindcss(), ...(apiUrl ? [cspMeta(apiUrl)] : [])],
  server: {
    host: "0.0.0.0",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target, changeOrigin: false, xfwd: true },
      "/ws": { target: target.replace("http", "ws"), ws: true },
    },
  },
  build: { sourcemap: false, target: "es2022", chunkSizeWarningLimit: 2500 },
  test: { environment: "node", include: ["src/**/*.test.ts"], testTimeout: 60000 },
});
