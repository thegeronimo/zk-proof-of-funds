import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

export default defineConfig({
  plugins: [react()],
  resolve: {
    // sdk/src is imported as source and has no copy of these packages of its
    // own; resolve them from web/ instead of from beside the importing file.
    dedupe: ["@noble/curves", "@noble/hashes"],
    alias: {
      "@zk-proof-of-funds/sdk/plume": path.resolve(__dirname, "../sdk/src/plume.ts"),
      "@zk-proof-of-funds/sdk": path.resolve(__dirname, "../sdk/src/index.ts"),
      // The policy catalog is shared with the agent and the deploy script —
      // read the one in config/ rather than keeping a divergent copy here.
      "@zkpof/policies.json": path.resolve(__dirname, "../config/policies.json"),
    },
  },
  server: {
    port: 5173,
    // Allow serving config/policies.json and sdk/src, which live outside web/.
    fs: { allow: [path.resolve(__dirname, "..")] },
    proxy: {
      "/api": {
        target: "http://localhost:3000",
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api/, ""),
      },
      // The bank console reaches the Mode A verifier's staff routes through
      // here, so the verifier needs no cross-origin rules. Only /staff/ is
      // forwarded: the customer routes trust a header and must not be
      // reachable from a browser.
      "/bank-api/staff": {
        target: process.env.BANK_VERIFIER_URL ?? "http://127.0.0.1:8787",
        rewrite: (p) => p.replace(/^\/bank-api/, ""),
      },
    },
  },
});
