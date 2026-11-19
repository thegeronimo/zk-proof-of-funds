import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

// Cross-origin isolation: required for SharedArrayBuffer, which is what lets
// the prover use more than one thread. Without these two headers the page
// still works, single-threaded. Append ?isolate=0 handling lives in the page
// (it cannot remove headers), so to measure the non-isolated case run
// `ZKPOF_NO_ISOLATION=1 npm run dev`.
const isolation: Record<string, string> = process.env.ZKPOF_NO_ISOLATION
  ? {}
  : {
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
    };

export default defineConfig(({ command }) => ({
  plugins: [react()],
  // bb.js's browser build imports Node's `buffer`; this shim supplies it.
  resolve: { alias: { buffer: fileURLToPath(new URL("./src/core/buffer-shim.ts", import.meta.url)) } },
  server: { port: 5183, strictPort: true, headers: isolation },
  preview: { port: 5183, strictPort: true, headers: isolation },
  worker: { format: "es" },
  // bb.js and noir_js load their own .wasm files by URL, so they must not be
  // pre-bundled; their CommonJS dependencies still have to be.
  optimizeDeps: {
    exclude: ["@aztec/bb.js", "@noir-lang/noir_js"],
    include: ["@aztec/bb.js > pino"],
  },
  // public/ holds development fixtures (large lists and throwaway keys) and
  // bench.html signs with those keys. Neither belongs in a production build:
  // the build has no public directory and only the one entry page.
  publicDir: command === "build" ? false : "public",
  build: { target: "es2022" },
}));
