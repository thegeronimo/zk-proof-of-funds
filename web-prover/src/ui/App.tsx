import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import type { Hex, ProverCore, WalletConnector } from "../core/types";
import { Screen } from "./components";
import {
  NOT_PUBLISHED_MESSAGE,
  atLeast,
  buildSendUrl,
  initialState,
  isTerminal,
  proofFileName,
  reducer,
  shouldLoadList,
  shouldReadRoot,
  signFailureMessage,
  sourceIsSigned,
  stepOf,
  type State,
} from "./flow";
import {
  ConnectScreen,
  DoneScreen,
  ExpiredScreen,
  HardStopScreen,
  InvalidScreen,
  LookupScreen,
  NotEligibleScreen,
  ProveScreen,
  ReviewScreen,
  SentScreen,
  SignScreen,
  SmallGroupScreen,
  StoppedScreen,
  type TypedDataView,
} from "./screens";
import { getServices, type Services } from "./services";
import type { WalletChoice } from "./wallet";

const nowSeconds = () => Math.floor(Date.now() / 1000);
class UnusableWalletError extends Error {}
const named = (e: unknown, name: string) => e instanceof Error && e.name === name;
const codeOf = (e: unknown) => (e && typeof e === "object" ? (e as { code?: unknown }).code : undefined);

function boot(services: Services): State {
  try {
    const link = services.parseLink(window.location.hash);
    return initialState({ ...link, allowedOracles: services.allowedOracles }, nowSeconds());
  } catch (e) {
    return initialState({ error: e instanceof Error ? e.message : "The link could not be read." }, nowSeconds());
  }
}

export default function App() {
  const [services] = useState<Services>(() => getServices());
  const [state, dispatch] = useReducer(reducer, services, boot);
  const stateRef = useRef(state);
  stateRef.current = state;

  const coreRef = useRef<ProverCore | null>(null);
  const getCore = useCallback(() => {
    if (!coreRef.current) coreRef.current = services.createCore();
    return coreRef.current;
  }, [services]);
  const connectorRef = useRef<WalletConnector | null>(null);
  const [busy, setBusy] = useState(false);
  // Listed from the moment the page opens; no wallet is asked for anything until one is picked.
  const [wallets, setWallets] = useState<WalletChoice[]>([]);
  useEffect(() => services.watchWallets(setWallets), [services]);

  // The exact object shown in the preview and handed to the wallet.
  const typedData = useMemo<TypedDataView>(() => {
    if (!state.request) return { ok: false };
    try {
      return { ok: true, value: services.typedDataFor(state.request) };
    } catch {
      return { ok: false };
    }
  }, [services, state.request]);

  // Release the proving worker when the page goes away.
  useEffect(() => {
    const dispose = () => {
      coreRef.current?.dispose();
      coreRef.current = null;
    };
    window.addEventListener("pagehide", dispose);
    return () => {
      window.removeEventListener("pagehide", dispose);
      dispose();
    };
  }, []);

  // Countdown. Also re-check when the tab becomes visible again (timers are throttled in the background).
  useEffect(() => {
    const tick = () => dispatch({ type: "TICK", now: nowSeconds() });
    const id = window.setInterval(tick, 1000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, []);

  // Published root, read through the page's own RPC endpoint (never the link's).
  useEffect(() => {
    const s = stateRef.current;
    // Never for an oracle this build does not trust (the link names it), and never with no allowlist.
    if (!s.request || !shouldReadRoot(s)) return;
    const signed = sourceIsSigned(s);
    if (!signed && !services.rpcUrl) {
      dispatch({
        type: "ROOT_FAILED",
        reason: "no-rpc",
        message: "This build has no Ethereum RPC endpoint configured (VITE_RPC_URL), so the list cannot be checked.",
      });
      return;
    }
    let cancelled = false;
    services
      .readPublishedRoot(services.rpcUrl, s.request)
      .then((published) => !cancelled && dispatch({ type: "ROOT_OK", published }))
      .catch(
        (e: unknown) =>
          !cancelled &&
          (named(e, "RootNotPublishedError")
            ? dispatch({ type: "ROOT_FAILED", reason: "not-published", message: NOT_PUBLISHED_MESSAGE })
            : dispatch({
                type: "ROOT_FAILED",
                reason: "network",
                message: signed
                  ? "The publisher's signed log could not be read or did not check out. Check your connection and try again."
                  : "The published list could not be read from Ethereum. Check your connection and try again.",
              })),
      );
    return () => {
      cancelled = true;
    };
  }, [services, state.rootAttempt]);

  // The published list, downloaded and checked in the proving core.
  useEffect(() => {
    const s = stateRef.current;
    if (!s.request || !shouldLoadList(s)) return;
    let cancelled = false;
    (async () => {
      try {
        const list = await getCore().loadList(s.request!, s.snapshotUrl);
        if (!cancelled) dispatch({ type: "LIST_OK", list });
      } catch (e) {
        if (cancelled) return;
        if (named(e, "ListMismatchError")) {
          dispatch({ type: "LIST_FAILED", kind: "mismatch", message: (e as Error).message });
        } else {
          dispatch({
            type: "LIST_FAILED",
            kind: "network",
            message: "The list could not be downloaded or read. Check your connection and try again.",
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [getCore, state.listAttempt]);

  // Look the connected wallet up, locally, once the list is here.
  useEffect(() => {
    const s = stateRef.current;
    if (s.phase !== "lookup" || s.listCheck.status !== "ready" || !s.address) return;
    let cancelled = false;
    getCore()
      .lookup(s.address)
      .then((membership) => !cancelled && dispatch({ type: "LOOKUP_RESULT", membership }))
      .catch(
        () =>
          !cancelled &&
          dispatch({ type: "LOOKUP_FAILED", message: "This page could not look the wallet up on the list. Try again or use another wallet." }),
      );
    return () => {
      cancelled = true;
    };
  }, [getCore, state.phase, state.listCheck.status, state.address]);

  // Prove.
  useEffect(() => {
    const s = stateRef.current;
    if (s.phase !== "proving" || !s.request || !s.signature) return;
    let cancelled = false;
    getCore()
      .prove(s.request, s.signature, {
        onStage: (stage, st) => !cancelled && dispatch({ type: "PROVE_STAGE", stage, state: st }),
      })
      .then(({ bundle }) => !cancelled && dispatch({ type: "PROVE_DONE", bundle }))
      .catch((e: unknown) => {
        if (cancelled) return;
        if (named(e, "NotEligibleError")) dispatch({ type: "PROVE_NOT_ELIGIBLE" });
        else dispatch({ type: "PROVE_FAILED", message: e instanceof Error ? e.message : "Unknown error." });
      });
    return () => {
      cancelled = true;
    };
  }, [getCore, state.phase, state.proveAttempt]);

  // Once the flow has ended, forget the wallet connector (the page keeps no handle to it).
  useEffect(() => {
    if (isTerminal(state.phase)) connectorRef.current = null;
  }, [state.phase]);

  // Warn before the tab is closed while a proof is being built.
  const working = state.phase === "proving" && !state.proveError;
  useEffect(() => {
    if (!working) return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [working]);

  // Move focus to the new screen's heading on every transition.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    document.getElementById("screen-title")?.focus();
  }, [state.phase]);

  // ---- handlers

  const connectWith = async (c: WalletConnector) => {
    setBusy(true);
    try {
      const address = await c.connect();
      connectorRef.current = c;
      dispatch({ type: "WALLET_CONNECTED", address });
    } catch (e) {
      const message =
        named(e, "NoWalletError")
          ? `${(e as Error).message} Install a wallet extension, or choose another option.`
          : codeOf(e) === 4001
            ? "You declined the connection in your wallet. Nothing was shared."
            : "The wallet could not connect. Try again or choose another option.";
      dispatch({ type: "WALLET_FAILED", message });
    } finally {
      setBusy(false);
    }
  };

  const sign = async () => {
    const s = stateRef.current;
    const c = connectorRef.current;
    if (!c || !s.address || !typedData.ok) return;
    dispatch({ type: "SIGN_START" });
    try {
      const signature = await c.signRequest(s.address, typedData.value);
      // The proof needs a signature made by the wallet's own key. A smart-contract
      // wallet returns something else, or a signature by a different key.
      let signer: Hex | null;
      try {
        if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("not a 65-byte signature");
        signer = s.request ? await services.signerOf(s.request, signature as Hex) : null;
      } catch {
        throw new UnusableWalletError();
      }
      if (signer && signer !== s.address.toLowerCase()) throw new UnusableWalletError();
      dispatch({ type: "SIGNED", signature: signature as Hex });
    } catch (e) {
      dispatch({
        type: "SIGN_REJECTED",
        message: signFailureMessage(
          e instanceof UnusableWalletError ? "unusable" : named(e, "WrongNetworkError") ? "network" : codeOf(e) === 4001 ? "declined" : "other",
          named(e, "WrongNetworkError") ? (e as { chainId: number }).chainId : undefined,
        ),
      });
    }
  };

  const download = () => {
    const b = state.bundle;
    if (!b) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(b, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = proofFileName(b);
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  const send = () => {
    const s = stateRef.current;
    if (!s.bundle || !s.returnUrl) return;
    const url = buildSendUrl(s.returnUrl, s.bundle);
    if (!url) return;
    dispatch({ type: "SENT" });
    window.location.assign(url);
  };

  // ---- render

  const r = state.request;
  const bank = r?.relyingParty ?? "the bank";
  const frame = {
    bank,
    atLeast: atLeast(state.label),
    minStreak: r?.minStreak ?? 1,
    step: stepOf(state.phase),
    mock: services.mock,
  };
  const body = (() => {
    switch (state.phase) {
      case "invalid":
        return <InvalidScreen s={state} />;
      case "expired":
        return <ExpiredScreen s={state} />;
      case "hard-stop":
        return <HardStopScreen s={state} />;
      case "review":
        return (
          <ReviewScreen
            s={state}
            onConnect={() => dispatch({ type: "GO_CONNECT" })}
            onRetryRoot={() => dispatch({ type: "ROOT_RETRY" })}
            onRetryList={() => dispatch({ type: "LIST_RETRY" })}
          />
        );
      case "connect":
        return (
          <ConnectScreen
            s={state}
            busy={busy}
            hasDevKey={services.dev !== null}
            wallets={wallets}
            onWallet={(w) => void connectWith(w.connector)}
            onDev={() => services.dev && void connectWith(services.dev)}
            onBack={() => dispatch({ type: "BACK_TO_REVIEW" })}
          />
        );
      case "lookup":
        return (
          <LookupScreen
            s={state}
            onRetryList={() => dispatch({ type: "LIST_RETRY" })}
            onCancel={() => dispatch({ type: "TRY_ANOTHER" })}
          />
        );
      case "not-eligible":
        return <NotEligibleScreen s={state} onTryAnother={() => dispatch({ type: "TRY_ANOTHER" })} />;
      case "small-group":
        return (
          <SmallGroupScreen
            s={state}
            onStop={() => dispatch({ type: "SMALL_STOP" })}
            onContinue={() => dispatch({ type: "SMALL_CONTINUE" })}
          />
        );
      case "sign":
        return <SignScreen s={state} typedData={typedData} onSign={() => void sign()} onDifferent={() => dispatch({ type: "TRY_ANOTHER" })} />;
      case "proving":
        return <ProveScreen s={state} onRetry={() => dispatch({ type: "PROVE_RETRY" })} />;
      case "done":
        return <DoneScreen s={state} onSend={send} onDownload={download} />;
      case "sent":
        return <SentScreen s={state} />;
      case "stopped":
        return <StoppedScreen s={state} />;
    }
  })();

  return (
    <Screen {...frame} danger={state.phase === "hard-stop"}>
      {body}
    </Screen>
  );
}
