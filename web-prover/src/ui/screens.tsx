// One component per screen. Presentational: they read State and call handlers.
// Request strings (relyingParty, action) are attacker-controlled and are only
// ever rendered as React text.

import { useState } from "react";
import type { ReactNode } from "react";
import { DefList, Title } from "./components";
import type { WalletChoice } from "./wallet";
import {
  MIN_ANONYMITY,
  PROVE_TIME_ESTIMATE,
  atLeast as atLeastText,
  bundleBytes,
  canConnect,
  connectBlockReason,
  formatBytes,
  formatCountdown,
  humanAction,
  proveRows,
  provenanceLine,
  sourceWords,
  sendHost,
  shortHex,
  streakPhrase,
  walletStatement,
  walletsMeet,
  type State,
} from "./flow";
import {
  CheckBigIcon,
  CheckCircleIcon,
  CheckCircleLargeIcon,
  ChevronIcon,
  HardwareIcon,
  KeyIcon,
  MonitorIcon,
  PhoneIcon,
  StopIcon,
  WarnIcon,
} from "./icons";

type Req = NonNullable<State["request"]>;
const req = (s: State): Req => s.request as Req;
const remaining = (s: State) => formatCountdown(req(s).expiry - s.now);

function Button(props: {
  kind?: "primary" | "secondary" | "dark";
  onClick?: () => void;
  disabled?: boolean;
  describedBy?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      className={`btn btn-${props.kind ?? "primary"}`}
      onClick={props.onClick}
      disabled={props.disabled}
      aria-describedby={props.describedBy}
    >
      {props.children}
    </button>
  );
}

const TextButton = (p: { onClick: () => void; children: ReactNode }) => (
  <button type="button" className="textbtn" onClick={p.onClick}>
    {p.children}
  </button>
);

// ------------------------------------------------------------------ review

export function ReviewScreen(p: { s: State; onConnect: () => void; onRetryRoot: () => void; onRetryList: () => void }) {
  const { s } = p;
  const r = req(s);
  const bank = r.relyingParty;
  const threshold = atLeastText(s.label);

  let listRow: ReactNode;
  if (s.rootCheck.status === "failed") {
    const notPublished = s.rootCheck.reason === "not-published";
    listRow = (
      <div className="check-fail">
        <span role="alert">
          <strong>{notPublished ? "No list is published for this request's period." : "Could not confirm the list."}</strong>{" "}
          {notPublished ? `Go back to ${bank}'s site and start again.` : s.rootCheck.message}
        </span>
        {s.rootCheck.reason === "network" && (
          <Button kind="secondary" onClick={p.onRetryRoot}>
            Retry the check
          </Button>
        )}
      </div>
    );
  } else if (s.listCheck.status === "failed") {
    listRow = (
      <div className="check-fail">
        <span role="alert">
          <strong>Could not download the list.</strong> {s.listCheck.message}
        </span>
        <Button kind="secondary" onClick={p.onRetryList}>
          Retry the download
        </Button>
      </div>
    );
  } else if (s.rootCheck.status === "checking") {
    listRow = <span role="status">Checking…</span>;
  } else if (s.listCheck.status === "loading") {
    listRow = <span role="status">Confirmed {sourceWords(s).on}. Downloading the list…</span>;
  } else {
    const published = s.rootCheck.status === "confirmed" ? s.rootCheck.published : null;
    listRow = (
      <span className="with-icon">
        <CheckCircleIcon color="#0E5A4B" className="shift-icon" />
        <span>
          Matches the list {sourceWords(s).signed ? "the publisher signed" : "published on Ethereum"}:{" "}
          {walletsMeet(s.listCheck.list.eligible)}.
          {published && <span className="raw">{provenanceLine(published.provenance, sourceWords(s).signed)}</span>}
        </span>
      </span>
    );
  }

  // One selector decides, for the button and for the reducer's GO_CONNECT.
  const enabled = canConnect(s);
  const reason = connectBlockReason(s) ?? "";

  return (
    <>
      <p className="eyebrow">Request from {bank}</p>
      <Title size="xl">Prove you hold {threshold}, without showing your wallet</Title>
      <p className="lead">
        {bank} wants to confirm you qualify for the {humanAction(r.action)}. This page builds the proof on your device and gives the bank a
        yes, and nothing else about your wallet.
      </p>
      <DefList
        rows={[
          { term: "Unlocks", value: humanAction(r.action) },
          {
            term: "Requirement",
            value: `${threshold.charAt(0).toUpperCase()}${threshold.slice(1)} at ${streakPhrase(r.minStreak)}`,
          },
          { term: "Published list", value: listRow },
          { term: "Request expires", value: `In ${remaining(s)}` },
        ]}
      />
      <div className="actions">
        <Button onClick={p.onConnect} disabled={!enabled} describedBy={enabled ? undefined : "connect-reason"}>
          Connect wallet
        </Button>
        <p className="note grow" id={enabled ? undefined : "connect-reason"}>
          {enabled ? `Nothing is sent to ${bank} until you choose to send the finished proof.` : reason}
        </p>
      </div>
      {!enabled && <p className="note">Nothing is sent to {bank} until you choose to send the finished proof.</p>}
    </>
  );
}

// ----------------------------------------------------------------- connect

function Option(p: { icon: ReactNode; title: string; sub: string; onClick?: () => void; disabled?: boolean; note?: string }) {
  return (
    <button type="button" className="option" onClick={p.onClick} disabled={p.disabled}>
      <span className="option-icon">{p.icon}</span>
      <span className="option-text">
        <span className="option-title">{p.title}</span>
        <span className="option-sub">{p.sub}</span>
        {p.note && <span className="option-note">{p.note}</span>}
      </span>
      <ChevronIcon color="#4F5E59" />
    </button>
  );
}

export function ConnectScreen(p: {
  s: State;
  busy: boolean;
  hasDevKey: boolean;
  wallets: WalletChoice[];
  onWallet: (w: WalletChoice) => void;
  onDev: () => void;
  onBack: () => void;
}) {
  const bank = req(p.s).relyingParty;
  return (
    <>
      <Title>Choose the wallet that holds the funds</Title>
      <p className="lead">Your wallet connects to this page only. {bank} is not part of the connection and never sees which wallet you pick.</p>
      <div className="options">
        {p.wallets.map((w) => (
          <Option
            key={w.key}
            icon={w.icon ? <img src={w.icon} alt="" width={24} height={24} /> : <MonitorIcon color="#0E5A4B" />}
            title={w.name}
            sub="A wallet extension installed in this browser"
            onClick={() => p.onWallet(w)}
            disabled={p.busy}
          />
        ))}
        {p.wallets.length === 0 && (
          <Option
            icon={<MonitorIcon color="#0E5A4B" />}
            title="Browser wallet"
            sub="A wallet extension installed in this browser"
            disabled
            note="No wallet extension was found in this browser"
          />
        )}
        <Option
          icon={<PhoneIcon color="#0E5A4B" />}
          title="Mobile wallet"
          sub="Scan a code with the wallet app on your phone"
          disabled
          note="Not available in this prototype"
        />
        <Option
          icon={<HardwareIcon color="#0E5A4B" />}
          title="Hardware wallet"
          sub="A device plugged into this computer"
          disabled
          note="Not available in this prototype"
        />
        {p.hasDevKey && (
          <Option
            icon={<KeyIcon color="#0E5A4B" />}
            title="Development key"
            sub="Development builds only. Signs with the key in the page address, on this device."
            onClick={p.onDev}
            disabled={p.busy}
          />
        )}
      </div>
      {p.busy && (
        <p className="note" role="status">
          Waiting for your wallet…
        </p>
      )}
      {p.s.connectError && (
        <p className="inline-error" role="alert">
          {p.s.connectError}
        </p>
      )}
      <p className="note">
        Connecting lets this page read the wallet's address so it can look for it on the list, here on your device. It cannot move funds.
      </p>
      <p className="note">
        Use an ordinary wallet account. Smart-contract wallets (such as Safe) cannot be used: the proof needs a signature made by the wallet's own key.
      </p>
      <TextButton onClick={p.onBack}>Back to the request</TextButton>
    </>
  );
}

// ------------------------------------------------------------------ lookup

export function LookupScreen(p: { s: State; onRetryList: () => void; onCancel: () => void }) {
  const { s } = p;
  const failed = s.listCheck.status === "failed";
  return (
    <>
      <p className="eyebrow muted">Wallet {s.address ? shortHex(s.address) : ""}</p>
      <Title>{failed ? "The list could not be downloaded" : "Checking the list on this device"}</Title>
      {failed ? (
        <>
          <p className="inline-error" role="alert">
            {s.listCheck.status === "failed" ? s.listCheck.message : ""}
          </p>
          <div className="actions">
            <Button onClick={p.onRetryList}>Retry the download</Button>
            <Button kind="secondary" onClick={p.onCancel}>
              Use a different wallet
            </Button>
          </div>
        </>
      ) : (
        <>
          <p className="lead" role="status">
            {s.listCheck.status === "ready"
              ? "Looking for your wallet on the list…"
              : "Getting the published list…"}
          </p>
          <p className="note">
            The whole list is downloaded and searched here, so nothing about your wallet is sent anywhere.
          </p>
          <TextButton onClick={p.onCancel}>Use a different wallet</TextButton>
        </>
      )}
    </>
  );
}

// ------------------------------------------------------------ not eligible

export function NotEligibleScreen(p: { s: State; onTryAnother: () => void }) {
  const { s } = p;
  const r = req(s);
  const bank = r.relyingParty;
  const threshold = atLeastText(s.label);
  return (
    <>
      <p className="eyebrow muted">Wallet {s.address ? shortHex(s.address) : ""}</p>
      <Title>This wallet isn't on the list</Title>
      <p className="lead">
        It needs to have held {threshold} at {streakPhrase(r.minStreak)}. Nothing was sent to {bank}, and they don't know you tried.
      </p>
      <div className="stack">
        <h2 className="h-sub">Common reasons</h2>
        <ul className="bullets">
          <li>The funds are in a different wallet.</li>
          <li>The balance dipped below the threshold at one of the checks.</li>
          <li>The funds arrived after the last check, on [LAST CHECK DATE].</li>
          <li>It is a smart-contract wallet, which this proof does not support yet.</li>
        </ul>
      </div>
      <div className="actions">
        <Button onClick={p.onTryAnother}>Try another wallet</Button>
      </div>
      <p className="note">Go back to {bank}'s site and start again.</p>
      <p className="note">The next check is on [NEXT CHECK DATE].</p>
    </>
  );
}

// ------------------------------------------------------------- small group

export function SmallGroupScreen(p: { s: State; onStop: () => void; onContinue: () => void }) {
  const { s } = p;
  const bank = req(s).relyingParty;
  const eligible = s.listCheck.status === "ready" ? s.listCheck.list.eligible : 0;
  return (
    <>
      <div className="badge badge-warn">
        <WarnIcon color="#5E3D00" />
        <span>Privacy is weaker than usual</span>
      </div>
      <Title>Only {eligible.toLocaleString("en-US")} wallets qualify right now</Title>
      <p className="lead">
        The proof still hides which wallet is yours. But {bank} will know you are one of those {eligible.toLocaleString("en-US")}, and all{" "}
        {eligible.toLocaleString("en-US")} addresses are public.
      </p>
      <div className="stats">
        <div className="stat">
          <span className="stat-label">This request</span>
          <span className="stat-value">1 of {eligible.toLocaleString("en-US")}</span>
        </div>
        <div className="stat">
          <span className="stat-label">We warn below</span>
          <span className="stat-value">1 of {MIN_ANONYMITY.toLocaleString("en-US")}</span>
        </div>
      </div>
      <div className="actions">
        <Button onClick={p.onStop}>Stop here</Button>
        <Button kind="secondary" onClick={p.onContinue}>
          Continue anyway
        </Button>
      </div>
      <p className="note">Nothing has been sent to {bank} yet.</p>
    </>
  );
}

// -------------------------------------------------------------------- sign

export interface TypedDataView {
  ok: boolean;
  /** The exact object handed to the wallet. */
  value?: unknown;
}

function messageOf(td: unknown): Record<string, unknown> {
  const m = (td as { message?: unknown } | null)?.message;
  return m && typeof m === "object" ? (m as Record<string, unknown>) : {};
}
const show = (v: unknown) => (v === undefined || v === null ? "—" : String(v));

export function SignScreen(p: { s: State; typedData: TypedDataView; onSign: () => void; onDifferent: () => void }) {
  const { s } = p;
  const m = messageOf(p.typedData.value);
  const rawAction = show(m.action);
  const pretty = typeof m.action === "string" ? humanAction(m.action) : rawAction;
  return (
    <>
      <div role="status" className="banner">
        <CheckCircleLargeIcon color="#0B4A3E" className="shift-icon" />
        <div className="banner-text">
          <span className="banner-title">This wallet is on the list</span>
          <span className="banner-sub">
            {s.address ? shortHex(s.address) : "The wallet"} was found on your device. The lookup was not sent anywhere.
          </span>
        </div>
      </div>
      <Title>Approve the request in your wallet</Title>
      <p className="lead">
        Your wallet will ask you to sign a message. Signing shows you control the wallet. It is not a transaction and costs nothing.
      </p>
      <div className="preview">
        <div className="preview-head">Your wallet will show this</div>
        <DefList
          rows={[
            { term: "Requested by", value: show(m.relyingParty) },
            {
              term: "Action",
              value: (
                <>
                  {pretty}
                  {pretty !== rawAction && <span className="raw">Shown in your wallet as {rawAction}</span>}
                </>
              ),
            },
            { term: "Minimum checks", value: show(m.minStreak) },
            { term: "Notice", value: show(m.notice) },
          ]}
        />
      </div>
      <div className="actions">
        <Button onClick={p.onSign} disabled={s.signing || !p.typedData.ok}>
          {s.signing ? "Waiting for your wallet…" : "Sign in wallet"}
        </Button>
        <TextButton onClick={p.onDifferent}>Use a different wallet</TextButton>
      </div>
      {s.signing && (
        <p className="note" role="status">
          Waiting for your wallet… Check for a pop-up or the wallet's icon in your browser.
        </p>
      )}
      {s.signError && (
        <p className="inline-error" role="alert">
          {s.signError}
        </p>
      )}
      {!p.typedData.ok && (
        <p className="inline-error" role="alert">
          This page could not prepare the message to sign.
        </p>
      )}
      <p className="note">If the message in your wallet says anything different, reject it.</p>
    </>
  );
}

// ------------------------------------------------------------------- prove

export function ProveScreen(p: { s: State; onRetry: () => void }) {
  const { s } = p;
  const bank = req(s).relyingParty;
  const { rows, percent } = proveRows(s.stages);
  const failed = s.proveError !== null;
  const list = s.listCheck.status === "ready" ? s.listCheck.list : null;
  const details = [
    list
      ? `The whole list, ${formatBytes(list.bytes)}, so the download says nothing about you.${list.cached ? " Loaded from the copy saved on this device." : ""}`
      : "The whole list, so the download says nothing about you.",
    "Done on this device.",
    "The slow part. Your device does the work.",
    "So you never send one the bank would reject.",
  ];
  const titles = ["Downloaded the published list", "Found your wallet on the list", "Building the proof", "Checking the proof"];
  return (
    <>
      <Title>Building your proof</Title>
      <p className="lead">
        All of this runs on your device. Keep this tab open{PROVE_TIME_ESTIMATE ? `; it takes about ${PROVE_TIME_ESTIMATE}` : ""}.
      </p>
      <div
        role="progressbar"
        aria-label="Proof progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="progress"
      >
        <div className="progress-fill" style={{ width: `${percent}%` }} />
      </div>
      <ol aria-live="polite" className="stages">
        {titles.map((t, i) => {
          const st = rows[i] ?? "pending";
          return (
            <li key={t} className={`stage ${st}${failed && st === "active" ? " failed" : ""}`}>
              <span className="stage-mark" aria-hidden="true">
                {st === "done" ? "✓" : i + 1}
              </span>
              <span className="stage-text">
                <span className="stage-title">
                  {t}
                  <span className="sr-only">{st === "done" ? " (done)" : st === "active" ? " (in progress)" : " (waiting)"}</span>
                </span>
                <span className="stage-detail">{details[i]}</span>
              </span>
            </li>
          );
        })}
      </ol>
      {failed && (
        <div className="inline-error" role="alert">
          <p>Something went wrong while building the proof. Nothing was sent to {bank}.</p>
          <p className="detail">{s.proveError}</p>
          <Button onClick={p.onRetry}>Try again</Button>
        </div>
      )}
      {!failed && <p className="note">Closing the tab cancels the proof. Nothing has been sent to {bank}.</p>}
    </>
  );
}

// -------------------------------------------------------------------- done

export function DoneScreen(p: { s: State; onSend: () => void; onDownload: () => void }) {
  const { s } = p;
  const bank = req(s).relyingParty;
  const host = s.returnUrl ? sendHost(s.returnUrl) : null;
  const canSend = host !== null;
  const size = s.bundle ? formatBytes(bundleBytes(s.bundle)) : "—";
  return (
    <>
      <div className="badge-circle">
        <CheckBigIcon color="#0B4A3E" />
      </div>
      <Title size="xl">Your proof is ready</Title>
      <p className="lead">
        It is still only on this device.{" "}
        {canSend
          ? `Sending it unlocks the ${humanAction(req(s).action)}.`
          : `This request has no return address, so download the proof file and give it to ${bank} yourself.`}
      </p>
      <div className="actions">
        {canSend && <Button onClick={p.onSend}>Send proof to {host}</Button>}
        <Button kind={canSend ? "secondary" : "primary"} onClick={p.onDownload}>
          Download the proof file
        </Button>
      </div>
      {canSend && (
        <p className="note">
          {bank} asked for the proof to be sent there. That address comes from the link you opened, not from your wallet or the signed
          request, so check it is the one you expect.
        </p>
      )}
      {canSend && (
        <p className="note">
          Sending takes you to <strong className="host">{host}</strong>. The proof travels in the page address after the # and is not sent to
          any server by your browser.
        </p>
      )}
      <DefList
        rows={[
          { term: "Works for", value: "This request only, once" },
          { term: "Send it within", value: remaining(s) },
          { term: "Size", value: size },
        ]}
      />
      <p className="note">You can disconnect your wallet now. The proof does not need it.</p>
    </>
  );
}

// ------------------------------------------------------------ terminal ones

export function SentScreen({ s }: { s: State }) {
  const host = s.returnUrl ? sendHost(s.returnUrl) : null;
  return (
    <>
      <div className="badge-circle">
        <CheckBigIcon color="#0B4A3E" />
      </div>
      <Title>Proof sent</Title>
      <p className="lead">
        The proof was handed to {host ?? req(s).relyingParty}. It has been cleared from this page. You can close this tab.
      </p>
    </>
  );
}

export function StoppedScreen({ s }: { s: State }) {
  const bank = req(s).relyingParty;
  return (
    <>
      <Title>Nothing was sent</Title>
      <p className="lead">
        You stopped here. {bank} has learned nothing, and your wallet was only checked on this device. You can close this tab.
      </p>
    </>
  );
}

export function ExpiredScreen({ s }: { s: State }) {
  const bank = req(s).relyingParty;
  return (
    <>
      <div className="badge badge-warn">
        <WarnIcon color="#5E3D00" />
        <span>Request expired</span>
      </div>
      <Title>This request has expired</Title>
      <p className="lead">
        Requests last only a short time, so an old link can't be reused. Nothing was sent to {bank}. Go back to start again with a fresh
        request.
      </p>
      <div className="actions">
        <p className="note">Go back to {bank}'s site and start again.</p>
      </div>
    </>
  );
}

export function InvalidScreen({ s }: { s: State }) {
  return (
    <>
      <div className="badge badge-warn">
        <WarnIcon color="#5E3D00" />
        <span>Link problem</span>
      </div>
      <Title>This link isn't a valid proof request</Title>
      <p className="lead">
        The link is missing something or has been changed, so this page can't build a proof from it. Return to the bank's site and start
        again from there.
      </p>
      {s.invalidMessage && <p className="note">Details: {s.invalidMessage}</p>}
      <p className="note">Nothing was sent to anyone, and no wallet was connected.</p>
    </>
  );
}

export function HardStopScreen({ s }: { s: State }) {
  const [tried, setTried] = useState(false);
  const bank = req(s).relyingParty;
  const stop = s.hardStop;
  const cause = stop?.cause ?? "root-mismatch";
  const rows: { term: string; value: ReactNode }[] = [];
  let title = "This request doesn't match the published list";
  const src = sourceWords(s);
  let body =
    `The list this request points to is not the one published ${src.on}. A proof against an unknown list could reveal which wallet is yours, so this page will not make one.`;
  const root = <span className="mono">{shortHex(req(s).solventSetRoot)}</span>;

  if (cause === "revoked") {
    title = "This list has been withdrawn";
    body =
      `The list this request points to has been withdrawn ${src.on}, so it can't be relied on. A proof against it could reveal which wallet is yours, so this page will not make one.`;
    rows.push({ term: "Request points to", value: root }, { term: src.term, value: "Withdrawn" });
  } else if (cause === "chain-mismatch") {
    title = "This request is for a different network";
    body =
      "The network this request names is not the one this page checked. This page will not make a proof it cannot confirm against the right list.";
    rows.push(
      { term: "Request is for chain", value: String(req(s).chainId) },
      { term: "This page checked chain", value: String(stop?.published?.chainId ?? "—") },
    );
  } else if (cause === "unknown-oracle") {
    title = "This request points to a list source this prover doesn't recognise";
    body =
      "The link names a list source (an Ethereum contract, or a publisher's signing key) that this page was not built to trust, so it cannot tell whether the list is genuine. A proof against an unverified list could reveal which wallet is yours, so this page will not make one.";
    rows.push(
      { term: "Request names chain", value: String(req(s).chainId) },
      { term: "Request names source", value: <span className="mono">{shortHex(req(s).oracle)}</span> },
    );
  } else if (cause === "list-mismatch" && stop?.counts) {
    title = "The list you downloaded isn't the one published";
    body =
      `The downloaded list and the entry published ${src.on} disagree about how many wallets are on the list. A proof against the wrong list could reveal which wallet is yours, so this page will not make one.`;
    rows.push(
      { term: src.term, value: `${stop.counts.published.toLocaleString("en-US")} wallets` },
      { term: "Downloaded list has", value: `${stop.counts.downloaded.toLocaleString("en-US")} wallets` },
    );
  } else if (cause === "list-mismatch") {
    rows.push(
      { term: "Request points to", value: root },
      { term: "Downloaded list is", value: <span className="mono">{stop?.listRoot ? shortHex(stop.listRoot) : "not the same list"}</span> },
    );
  } else {
    rows.push(
      { term: "Request points to", value: root },
      { term: "Published on Ethereum", value: <span className="mono">{stop?.published ? shortHex(stop.published.root) : "—"}</span> },
    );
  }

  return (
    <>
      <div role="alert" className="badge badge-danger">
        <StopIcon color="#FFFFFF" />
        <span>Stopped for your safety</span>
      </div>
      <Title>{title}</Title>
      <p className="lead">{body}</p>
      <DefList rows={rows} />
      <div className="actions">
        <Button
          kind="dark"
          onClick={() => {
            window.close();
            setTried(true);
          }}
        >
          Close this page
        </Button>
        <Button kind="secondary" disabled>
          Report this to [PROVER PUBLISHER]
        </Button>
      </div>
      {tried && (
        <p className="note" role="status">
          If this tab is still open, close it yourself.
        </p>
      )}
      <p className="note">
        {walletStatement(s.walletConnected, bank)} If you got here from a link in an email or message, treat it as
        suspicious.
      </p>
    </>
  );
}
