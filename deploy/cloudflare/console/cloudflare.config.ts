import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

// The bank staff console: the built `web/` app, plus the one path that
// reaches the verifier's staff routes. Staff sign in with the staff token,
// which the browser sends and this Worker passes on; it holds no secret.
//
// For a deployment set ZKPOF_VERIFIER_URL in the shell that runs `cf deploy`.
declare const process: { env: Record<string, string | undefined> };

export default defineConfig({
	worker: {
		name: "zkpof-bank-console",
		compatibilityDate: "2026-11-17",
		entrypoint,
		observability: { enabled: true },
		assets: { runWorkerFirst: ["/bank-api/*", "/"], notFoundHandling: "single-page-application" },
		env: {
			/** Where the verifier is. No browser is ever told. */
			VERIFIER_URL: bindings.text(process.env.ZKPOF_VERIFIER_URL ?? "http://127.0.0.1:8787"),
		},
	},
});
