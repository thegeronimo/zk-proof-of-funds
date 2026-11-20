/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_AGENT_URL: string;
  readonly VITE_CHAIN_ID: string;
  readonly VITE_WALLETCONNECT_PROJECT_ID: string;
  readonly VITE_ORACLE_ADDRESS?: string;
  readonly VITE_POLICY_REGISTRY_ADDRESS?: string;
  readonly VITE_ORACLE_CHAIN_ID?: string;
  readonly VITE_POLICY_REGISTRY_DEPLOY_BLOCK?: string;
  readonly VITE_ENABLE_OPERATOR_CONSOLE?: string;
  readonly VITE_ENABLE_POLICY_CONSOLE?: string;
  readonly VITE_DEV_WALLET?: string;
  readonly VITE_ENABLE_BANK_CONSOLE?: string;
  readonly VITE_BANK_VERIFIER_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

// EIP-1193 provider for window.ethereum
interface Window {
  ethereum?: {
    request(args: { method: string; params?: unknown[] }): Promise<unknown>;
    isMetaMask?: boolean;
  };
}
