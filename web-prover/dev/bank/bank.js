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

function show(kind, text) {
  $("result-section").hidden = false;
  const el = $("result");
  el.className = kind;
  el.textContent = text;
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
  const rows = $("grants").querySelector("tbody");
  rows.replaceChildren();
  const list = ok && body ? body.grants : [];
  $("grants-empty").hidden = list.length > 0;
  $("grants").hidden = list.length === 0;
  for (const g of list) {
    const tr = document.createElement("tr");
    for (const v of [g.action, String(g.epoch), fmt(g.grantedAt), fmt(g.expiresAt), g.status]) {
      const td = document.createElement("td");
      td.textContent = v;
      tr.appendChild(td);
    }
    rows.appendChild(tr);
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
      show("err", `Could not issue a request: ${e ? `${e.code}: ${e.message}` : `HTTP ${issued.status}`}`);
      return;
    }
    const r = b64urlEncode(JSON.stringify(issued.body.request));
    const list = encodeURIComponent(location.origin + "/snapshot.bin");
    const ret = encodeURIComponent(location.origin + location.pathname);
    let url = new URL(cfg.proverUrl);
    if (devMode) {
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
    show("err", `The proof in the link could not be decoded: ${e.message}`);
    return;
  }
  show("info", "Verifying your proof…");
  const res = await api("/v1/proofs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bundle) });
  if (res.ok && res.body && res.body.grant) {
    const g = res.body.grant;
    show("ok", `Granted: ${g.action} (epoch ${g.epoch}), valid until ${fmt(g.expiresAt)}.\n${JSON.stringify(g)}`);
  } else {
    const e = res.body && res.body.error;
    show("err", `Not granted. ${e ? `${e.code}: ${e.message}` : `HTTP ${res.status}`}`);
  }
}

(async function main() {
  const cfg = await (await fetch("/dev/config")).json();
  $("account").textContent = cfg.account;
  $("dev-note").hidden = !(devMode && cfg.devKeyAvailable);
  $("prove").addEventListener("click", () => startProve(cfg));
  await submitFragment();
  await loadGrants();
})();
