import { useState } from "react";
import { useOverview, useRequirements } from "./api";
import { duration, signedLists, sourceWord } from "./bankModel";
import { CopyRow, ErrorCard, Loading, Mono } from "./shell";

/**
 * How a bank's own site uses the verifier. Everything shown is what the
 * service does today: three routes, the link to the prover page, and the
 * fragment the proof comes back in. Things a real integration would also
 * want but that do not exist are listed as missing, not drawn as if they did.
 */
export default function Integrate() {
  const overview = useOverview();
  const requirements = useRequirements();
  const [picked, setPicked] = useState("");
  if (overview.error) return <ErrorCard error={overview.error} retry={() => void overview.refetch()} />;
  if (!overview.data || !requirements.data) return <Loading what="the service details" />;

  const list = requirements.data.requirements;
  const action = picked || list[0]?.action || "your-requirement-code";
  const o = overview.data;

  const ask = `POST /v1/requests
content-type: application/json

{ "action": "${action}" }`;

  const link = `<prover page>#r=<request, base64url JSON>
              &list=<address of the published list file>
              &return=<your page>`;

  const back = `<your page>#proof=<bundle, base64url JSON>

POST /v1/proofs
content-type: application/json

<the bundle, unchanged>`;

  const result = `{ "grant": { "id": 12, "action": "${action}",
             "grantedAt": 1763640000, "expiresAt": 1766232000,
             "status": "active" } }

{ "error": { "code": "root_expired", "message": "the root has expired" } }`;

  return (
    <main className="pc-main" style={{ paddingTop: 40 }}>
      <div className="pc-head">
        <h1>Add it to your site</h1>
        <p className="pc-lede">
          Your site's server talks to the verifier on the customer's behalf. The customer makes the proof on a separate
          prover page, so your pages never see their wallet.
        </p>
      </div>

      <div className="pc-cols">
        <div className="pc-col-main">
          <section className="pc-card">
            <h2>The four steps</h2>
            {list.length > 0 && (
              <div className="pc-field">
                <label className="pc-label" htmlFor="bk-pick">
                  Show the examples for
                </label>
                <select id="bk-pick" className="bk-select" value={action} onChange={(e) => setPicked(e.target.value)}>
                  {list.map((r) => (
                    <option key={r.action} value={r.action}>
                      {r.label}
                    </option>
                  ))}
                </select>
              </div>
            )}
            <ol className="pc-steps">
              <li>
                <span className="pc-step-n">1</span>
                <span className="pc-step-t" style={{ minWidth: 0, flex: 1 }}>
                  <strong>Ask for a request, for the signed-in customer</strong>
                  <span>
                    Your server calls the verifier and says which of your accounts it is for. The request is good for{" "}
                    {duration(o.requestTtlSecs)} and for one proof.
                  </span>
                  <pre className="bk-pre">{ask}</pre>
                </span>
              </li>
              <li>
                <span className="pc-step-n">2</span>
                <span className="pc-step-t" style={{ minWidth: 0, flex: 1 }}>
                  <strong>Send the customer to the prover page</strong>
                  <span>
                    Put the request in the link. The prover page shows who is asking and for what, checks the list
                    against the chain itself, and makes the proof in the customer's browser.
                  </span>
                  <pre className="bk-pre">{link}</pre>
                </span>
              </li>
              <li>
                <span className="pc-step-n">3</span>
                <span className="pc-step-t" style={{ minWidth: 0, flex: 1 }}>
                  <strong>Pass the proof back to the verifier</strong>
                  <span>
                    The customer returns to your page with the proof after the <code>#</code>, which browsers do not
                    send to servers. Your page reads it, clears it from the address bar, and posts it.
                  </span>
                  <pre className="bk-pre">{back}</pre>
                </span>
              </li>
              <li>
                <span className="pc-step-n">4</span>
                <span className="pc-step-t" style={{ minWidth: 0, flex: 1 }}>
                  <strong>Act on the answer</strong>
                  <span>
                    A confirmation comes back as a grant with its own end date. Anything else is a refusal with a code;
                    the Checks page puts each code into words. <code>GET /v1/grants</code> lists a customer's grants.
                  </span>
                  <pre className="bk-pre">{result}</pre>
                </span>
              </li>
            </ol>
          </section>

          <section className="pc-card">
            <h2>Not there yet</h2>
            <ul className="bk-limits">
              <li>
                <strong>No way for your server to prove who it is.</strong> The verifier trusts a header naming the
                account. It must sit behind your own server, never be reachable from a browser, and needs a real
                sign-in before any use.
              </li>
              <li>
                <strong>No ready-made button or server library.</strong> The steps above are done by hand; the project's
                demo bank page is the only example.
              </li>
              <li>
                <strong>No test mode, API keys or list of allowed sites.</strong>
              </li>
              <li>
                <strong>The return address is not part of what the customer signs.</strong> Someone who can alter the
                link can send the proof elsewhere. It would be of little use to them, but your customer would have to
                start again.
              </li>
              <li>
                <strong>The verifier reads published lists from a file,</strong> not from the chain. Someone has to keep
                that file current.
              </li>
            </ul>
          </section>
        </div>

        <aside className="pc-col-side">
          <section className="pc-card tight">
            <h2>This verifier</h2>
            <dl className="pc-dl compact">
              <div>
                <dt>Shown to customers as</dt>
                <dd>{o.relyingParty}</dd>
              </div>
              <div>
                <dt>Lists come from</dt>
                <dd>
                  {signedLists(o) ? `A publisher-signed log, for chain ${o.chainId}. Publisher key:` : `Chain ${o.chainId}`}
                  <div>
                    <Mono>{o.oracle}</Mono>
                  </div>
                </dd>
              </div>
              <div>
                <dt>Proof format</dt>
                <dd>
                  {o.statement.proofSystem}, statement {o.statement.version}
                </dd>
              </div>
            </dl>
            <CopyRow label="Verification key fingerprint" value={o.statement.vkSha256} />
            <p className="pc-note">
              The prover page must be built with this chain and {sourceWord(o)} in its trusted list, or it will refuse
              your requests.
              {signedLists(o) &&
                " A signed list is the publisher's word: nothing proves the balances, and nothing checks that everyone is shown the same log."}
            </p>
          </section>
          <section className="pc-card tight">
            <h2>Keep the prover page separate</h2>
            <p className="pc-note">
              It must be served from its own address, not yours. A page you serve could read the customer's wallet
              address before any proof exists, which is the one thing this is built to avoid.
            </p>
          </section>
        </aside>
      </div>
    </main>
  );
}
