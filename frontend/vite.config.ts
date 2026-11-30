import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const target = process.env.API_TARGET ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react(), tailwindcss()],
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
