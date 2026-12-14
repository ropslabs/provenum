import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// `npm run dev` serves the UI with hot reload and sends /api to the demo
// server (make demo, http://127.0.0.1:8090).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Build files under /static/: /assets/… are the Assets view's pages.
  build: { outDir: "dist", assetsDir: "static", emptyOutDir: true },
  server: {
    proxy: { "/api": "http://127.0.0.1:8090" },
  },
});
