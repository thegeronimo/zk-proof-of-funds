import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			// Test values only; real ones are Worker secrets.
			miniflare: { bindings: { BACKEND_TOKEN: "test-backend-token", SESSION_SECRET: "test-session-secret" } },
		}),
	],
});
