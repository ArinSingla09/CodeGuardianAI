import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run dev` proxies the orchestrator API (default http://localhost:8000), so the browser
// talks to one origin. `npm run build` produces dist/, which the orchestrator serves at /ui.
const target = process.env.CG_API ?? "http://localhost:8000";
const proxied = ["/scans", "/dashboard", "/feedback", "/health"];

export default defineConfig(({ command, isPreview }) => ({
  base: command === "build" || isPreview ? "/ui/" : "/",
  plugins: [react()],
  preview: { port: 4173, proxy: Object.fromEntries(proxied.map((p) => [p, { target, changeOrigin: true }])) },
  server: {
    port: 5173,
    proxy: Object.fromEntries(proxied.map((p) => [p, { target, changeOrigin: true }])),
  },
}));
