import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
	plugins: [cloudflare()],
	// Fixed, so the pieces can find each other on one machine.
	server: { port: 5194, strictPort: true, host: "127.0.0.1" },
	// The console is the `web/` app, built first with VITE_ENABLE_BANK_CONSOLE=1 (see README).
	publicDir: "../../../web/dist",
	fmt: { useTabs: true },
	lint: { options: { typeAware: true, typeCheck: true } },
});
