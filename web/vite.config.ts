import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath, URL } from "node:url";

// The console is served by aetherd from web/dist in production. In
// development Vite proxies the API so cookies and CORS are not involved.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  server: {
    port: 5173,
    proxy: {
      "/api": { target: process.env.AETHER_API ?? "http://localhost:8080", changeOrigin: true },
      "/healthz": process.env.AETHER_API ?? "http://localhost:8080",
    },
  },
  build: {
    target: "es2023",
    sourcemap: true,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("@xyflow") || id.includes("dagre")) return "graph";
          if (id.includes("node_modules/three/")) return "three"; // only the optional 3D view loads it
          if (id.includes("node_modules")) return "vendor";
        },
      },
    },
  },
  test: { environment: "node", include: ["src/**/*.test.ts"] },
});
