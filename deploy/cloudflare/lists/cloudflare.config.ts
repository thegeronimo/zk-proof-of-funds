import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

// Serves the publisher's signed log and list files from an R2 bucket.
// Nothing here is secret: every log entry is signed, and a list is only
// believed if it hashes to a root the log names.
export default defineConfig({
	worker: {
		name: "zkpof-lists",
		compatibilityDate: "2026-11-17",
		entrypoint,
		observability: { enabled: true },
		env: {
			LISTS: bindings.r2({ name: "zkpof-lists" }),
		},
	},
});
