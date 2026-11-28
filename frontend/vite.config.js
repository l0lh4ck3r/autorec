import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const apiTarget = process.env.AUTOREC_API_URL || "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: "127.0.0.1",  // "true" exposed the dev server, and the API behind it, to the LAN
    proxy: {
      "/api": { target: apiTarget, changeOrigin: true },
      "/ws": { target: apiTarget, ws: true, changeOrigin: true },
      "/screenshots": { target: apiTarget, changeOrigin: true },
    },
  },
});
