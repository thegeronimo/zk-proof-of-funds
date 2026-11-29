import { defineConfig } from "cf/config";

// The prover page: static files only, no server code. Built by
// scripts/build-prover.mjs and deployed with `npx cf deploy ../../../web-prover/dist`.
// It must be a different site from the bank's: a page the bank serves could
// read the wallet address before any proof exists.
export default defineConfig({
	worker: {
		name: "zkpof-prover",
		compatibilityDate: "2026-11-17",
		assets: { notFoundHandling: "404-page" },
	},
});
