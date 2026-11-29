import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

// The demo bank's own site: the customer page, and the one server allowed to
// call the verifier's customer routes. A stand-in for a bank, not a bank.
//
// The three addresses default to the local setup. For a deployment, set
// ZKPOF_VERIFIER_URL, ZKPOF_PROVER_URL and ZKPOF_LIST_URL in the shell that
// runs `cf deploy`. The two secrets are never written here (see README).
declare const process: { env: Record<string, string | undefined> };
const at = (name: string, local: string) => process.env[name] ?? local;

export default defineConfig({
	worker: {
		name: "zkpof-demo-bank",
		compatibilityDate: "2026-11-17",
		entrypoint,
		observability: { enabled: true },
		assets: { runWorkerFirst: ["/v1/*", "/dev/*"], notFoundHandling: "404-page" },
		env: {
			/** Where the verifier is. Only this Worker calls it; no browser is ever told. */
			VERIFIER_URL: bindings.text(at("ZKPOF_VERIFIER_URL", "http://127.0.0.1:8787")),
			/** The prover page customers are sent to. A different site from this one. */
			PROVER_URL: bindings.text(at("ZKPOF_PROVER_URL", "http://localhost:5183/")),
			/** The list file the prover page downloads. */
			LIST_URL: bindings.text(at("ZKPOF_LIST_URL", "http://127.0.0.1:8790/lists/current.bin")),
			RELYING_PARTY: bindings.text("Demo Bank"),
			ACTION: bindings.text("card-tier:gold"),
			/** Sent to the verifier with every call (its ZKPOF_MODEA_BACKEND_TOKEN). */
			BACKEND_TOKEN: bindings.secret(),
			/** Signs the visitor cookie. */
			SESSION_SECRET: bindings.secret(),
		},
	},
});
