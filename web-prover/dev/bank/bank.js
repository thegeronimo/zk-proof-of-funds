// Demo Bank page. Plain browser JS.
"use strict";
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const devMode = params.get("dev") === "1";

const b64urlEncode = (str) => {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const b64urlDecode = (s) => {
  const std = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(std);
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
};

const VIEWS = ["ask", "checking", "done", "refused"];
function view(name) {
  for (const v of VIEWS) $("view-" + v).hidden = v !== name;
}

// What a refusal means to the customer. The code is shown small underneath,
// for whoever they ask for help.
const WHY = {
  challenge_expired: "The request ran out of time before your proof arrived. Requests last ten minutes.",
  challenge_used: "This proof has already been used. Each one counts once.",
  challenge_wrong_account: "This proof was made for a different account than the one you are signed in to.",
  unknown_challenge: "We did not recognise the request this proof answers.",
  root_expired: "The list of qualifying wallets has been replaced by a newer one since you started.",
  root_revoked: "The list of qualifying wallets was withdrawn.",
  root_changed: "The list of qualifying wallets changed since you started.",
  root_not_found: "The list of qualifying wallets is not available right now.",
  provenance_too_low: "The current list of qualifying wallets is not one we accept yet.",
  proof_invalid: "The proof did not check out.",
  proof_malformed: "What came back was not a complete proof. The link may have been cut short.",
  public_inputs_mismatch: "The proof was made for different details than the ones we asked about.",
  unknown_action: "This offer is not available right now.",
  internal: "Something went wrong on our side. Please try again.",
};
function refused(code, fallback) {
  $("refused-why").textContent = WHY[code] || fallback || (code ? "The proof that came back could not be accepted." : WHY.internal);
  $("refused-code").textContent = code ? "Reference: " + code : "";
  view("refused");
}

async function api(path, init) {
  const res = await fetch(path, { credentials: "same-origin", ...init });
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON */ }
  return { ok: res.ok, status: res.status, body };
}

const fmt = (unix) => new Date(unix * 1000).toLocaleString();

async function loadGrants() {
  const { ok, body } = await api("/v1/grants");
  const list = ok && body ? body.grants : [];
  const ul = $("grants");
  ul.replaceChildren();
  $("grants-section").hidden = list.length === 0;
  for (const g of list.slice().reverse()) {
    const li = document.createElement("li");
    const what = document.createElement("span");
    what.textContent = g.action;
    const state = document.createElement("span");
    state.className = "state" + (g.status === "expired" ? " expired" : "");
    state.textContent = g.status === "expired" ? "Ran out " + fmt(g.expiresAt) : "Confirmed until " + fmt(g.expiresAt);
    li.append(what, state);
    ul.appendChild(li);
  }
}

async function startProve(cfg) {
  const btn = $("prove");
  btn.disabled = true;
  try {
    const issued = await api("/v1/requests", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: cfg.action }),
    });
    if (!issued.ok) {
      const e = issued.body && issued.body.error;
      refused(e && e.code, "We could not start this just now. Please try again.");
      return;
    }
    const r = b64urlEncode(JSON.stringify(issued.body.request));
    // Where the list file is: the bank's server says (a hosted setup), else this server's own copy.
    const list = encodeURIComponent(cfg.listUrl || location.origin + "/snapshot.bin");
    const ret = encodeURIComponent(location.origin + location.pathname);
    let url = new URL(cfg.proverUrl);
    if (devMode && cfg.devKeyAvailable) {
      // DEVELOPMENT ONLY: hand the fixture's development key to the prover page.
      const key = await fetch("/dev/dev-key").then((x) => (x.ok ? x.text() : ""));
      if (key) url.search = `?devkey=${encodeURIComponent(key.trim())}`;
    }
    url.hash = `r=${r}&list=${list}&return=${ret}`;
    location.assign(url.toString());
  } finally {
    btn.disabled = false;
  }
}

async function submitFragment() {
  const hash = location.hash;
  if (!hash.startsWith("#proof=")) return;
  const encoded = hash.slice("#proof=".length);
  // Remove the proof from the address bar and history entry immediately.
  history.replaceState(null, "", location.pathname + location.search);
  let bundle;
  try {
    bundle = JSON.parse(b64urlDecode(encoded));
  } catch (e) {
    refused("proof_malformed");
    return;
  }
  view("checking");
  const res = await api("/v1/proofs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bundle) });
  if (res.ok && res.body && res.body.grant) {
    $("done-until").textContent = fmt(res.body.grant.expiresAt);
    view("done");
  } else {
    const e = res.body && res.body.error;
    refused(e && e.code);
  }
}

(async function main() {
  const cfg = await (await fetch("/dev/config")).json();
  $("account").textContent = cfg.account;
  $("dev-note").hidden = !(devMode && cfg.devKeyAvailable);
  $("prove").addEventListener("click", () => startProve(cfg));
  $("retry").addEventListener("click", () => { view("ask"); startProve(cfg); });
  await submitFragment();
  await loadGrants();
})();
