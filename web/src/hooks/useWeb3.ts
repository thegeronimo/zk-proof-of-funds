import { http, createConfig } from "wagmi";
import { mainnet, sepolia, foundry } from "wagmi/chains";
import { injected, mock } from "wagmi/connectors";

/**
 * A development-only wallet backed by Anvil's built-in unlocked accounts, so
 * owner-only screens can be exercised without a browser extension. It exists
 * only in a dev server started with `VITE_DEV_WALLET=1`; `import.meta.env.DEV`
 * is false in every production build, which removes it from the bundle.
 * `?devAccount=1` selects Anvil's second account, to see a non-owner's view.
 */
const ANVIL_ACCOUNTS = [
  "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
  "0x70997970c51812dc3a010c7d01b50d0d17dc79c8",
] as const;

const devWallet =
  import.meta.env.DEV && import.meta.env.VITE_DEV_WALLET === "1"
    ? [
        mock({
          accounts:
            new URLSearchParams(window.location.search).get("devAccount") === "1"
              ? [ANVIL_ACCOUNTS[1], ANVIL_ACCOUNTS[0]]
              : [ANVIL_ACCOUNTS[0], ANVIL_ACCOUNTS[1]],
        }),
      ]
    : [];

/** wagmi configuration with injected (MetaMask/browser) wallet connector. */
export const wagmiConfig = createConfig({
  chains: [mainnet, sepolia, foundry],
  connectors: [injected(), ...devWallet],
  transports: {
    [mainnet.id]: http(),
    [sepolia.id]: http(),
    [foundry.id]: http("http://127.0.0.1:8545"),
  },
});
