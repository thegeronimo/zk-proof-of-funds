import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
	plugins: [cloudflare()],
	// Fixed, so the pieces can find each other on one machine.
	server: { port: 5184, strictPort: true, host: "127.0.0.1" },
	// The customer page is the same three files the local harness serves.
	publicDir: "../../../web-prover/dev/bank",
	fmt: { useTabs: true },
	lint: { options: { typeAware: true, typeCheck: true } },
});
