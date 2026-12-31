import SkillTrials from "./skill-trials";
import { useState, useEffect } from "react";

async function api(path, body, expired) {
  const response = await fetch("/api/v1/review/" + path, {
    method: body ? "POST" : "GET",
    headers: { "X-AQIL": "1", "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  if (response.status === 401) expired();
  if (!response.ok)
    throw Error(
      {
        403: "Access or model policy denied this request.",
        404: "Artifact unavailable in your current scope.",
        409: "Review or method changed. Refresh the library and try again.",
        422: "Check the CVE ID, package identifier and selected values.",
        429: "Request limit reached. Try again later.",
        502: "Model output was unavailable or failed validation. No fallback was used.",
        503: "Review configuration or PostgreSQL unavailable.",
      }[response.status] || "Unable to complete review.",
    );
  return response.json();
}
function download(value, name) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function Metrics({ pairs }) {
  return (
    <dl className="review-metrics grid">
      {Object.entries(pairs).map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{value == null ? "Unknown" : String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}
function Advisory({ expired }) {
  const [result, set] = useState(null),
    [error, fail] = useState(""),
    [busy, wait] = useState(false);
  async function submit(e) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    body.cve = body.cve.trim().toUpperCase();
    body.package = body.package.trim();
    wait(true);
    fail("");
    set(null);
    try {
      set(await api("advisories", body, expired));
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  const metrics = result?.metrics;
  return (
    <article className="card exercise">
      <h2>Local advisory lookup</h2>
      <p>
        Search an installed snapshot with the exact package and version. No
        internet lookup or asset scan.
      </p>
      <form onSubmit={submit} onChange={() => set(null)}>
        <fieldset disabled={busy} className="grid">
          <label>
            CVE identifier
            <input
              required
              name="cve"
              placeholder="CVE-YYYY-NNNN"
              maxLength={21}
            />
          </label>
          <label>
            Package and version
            <input
              required
              name="package"
              placeholder="component@version"
              maxLength={128}
            />
          </label>
          <label>
            Exposure
            <select aria-label="Exposure" name="exposure">
              {["unknown", "internal", "public"].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </label>
          <label>
            Business criticality
            <select aria-label="Business criticality" name="criticality">
              {["unknown", "normal", "high"].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </label>
        </fieldset>
        <button disabled={busy}>{busy ? "Checking…" : "Check advisory"}</button>
      </form>
      {error && <p role="alert">{error}</p>}
      {result && (
        <>
          <h3>
            {result.query.cve} · {result.status}
          </h3>
          <p>
            {result.snapshot === "unconfigured"
              ? "No advisory snapshot installed."
              : result.snapshot === "stale"
                ? "Snapshot outside its validity window. Verify current records."
                : !result.matched
                  ? "No matching advisory in this snapshot."
                  : !result.vendors.length
                    ? "Exact package applicability unknown."
                    : ""}
          </p>
          <Metrics
            pairs={{
              Snapshot: result.snapshot,
              "CVSS score": metrics?.cvss,
              Severity: result.severity,
              "Review priority": result.priority,
              KEV: metrics?.kev,
              EPSS: metrics?.epss,
              "EPSS timestamp": metrics?.epss_at,
              "Patch availability": result.patch_availability,
              "Vendor fix": result.vendor_fix,
            }}
          />
          <p>{metrics?.description}</p>
          <p>Next step · {result.next_step}</p>
          <details>
            <summary>Source records and snapshot digest</summary>
            <pre>{JSON.stringify(result, null, 2)}</pre>
          </details>
          <button onClick={() => download(result, "advisory-review.json")}>
            Download advisory review
          </button>
        </>
      )}
    </article>
  );
}
function EvidenceExample({ name, cases }) {
  const [scenario, choose] = useState("missing");
  const example = cases[scenario];
  return (
    <section aria-label={name + " synthetic comparison"}>
      <h4>Synthetic evidence comparison</h4>
      <p>
        Illustrative values only. No model, tools or assigned data are used. A
        match does not establish compliance.
      </p>
      <label>
        Example for {name}
        <select value={scenario} onChange={(e) => choose(e.target.value)}>
          <option value="missing">Missing evidence</option>
          <option value="conflicting">Conflicting evidence</option>
          <option value="matching">Matching evidence</option>
        </select>
      </label>
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>Evidence</th>
              <th>Expected</th>
              <th>Observed</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {example.checks.map((c) => (
              <tr key={c.requirement}>
                <th scope="row">
                  {c.requirement}
                  <br />
                  <small>{c.field}</small>
                </th>
                <td>{JSON.stringify(c.expected)}</td>
                <td>
                  {c.state === "missing"
                    ? "Unavailable"
                    : JSON.stringify(c.observed)}
                </td>
                <td>{c.state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <small>Example SHA-256 · {example.sha256}</small>
      <button
        type="button"
        onClick={() =>
          download(example, name + "-" + scenario + "-synthetic.json")
        }
      >
        Download synthetic example
      </button>
    </section>
  );
}
export default function Review({ phase, me, onExpired }) {
  const [examples, showExamples] = useState({});
  const [catalog, showCatalog] = useState([]);
  const [models, load] = useState(null),
    [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [result, set] = useState(null);
  const allowed = phase === 12 ? me.role === "Admin" : me.role !== "Auditor";
  useEffect(() => {
    let current = true;
    if (phase !== 11 && allowed)
      Promise.all([
        api("models", null, onExpired),
        phase === 13 ? api("skills", null, onExpired) : null,
      ])
        .then((v) => {
          if (current) {
            load(v[0]);
            showCatalog(v[1]?.skills || []);
            showExamples(v[1]?.examples || {});
          }
        })
        .catch((e) => {
          if (current) fail(e.message);
        });
    return () => {
      current = false;
    };
  }, [phase, allowed]);
  async function run(path, body) {
    wait(true);
    fail("");
    set(null);
    try {
      set(await api(path, body, onExpired));
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  if (phase === 11) return <Advisory expired={onExpired} />;
  if (phase === 13 && me.role === "Auditor")
    return (
      <article className="card exercise">
        <SkillTrials request={api} onExpired={onExpired} />
      </article>
    );
  if (!allowed) return <p>Review access is limited by your role.</p>;
  const active = catalog.find(
    (s) =>
      s.id === "assigned-evidence" &&
      s.review_state === "existing read-only policy",
  );
  const ids = me.assets.filter((id) =>
    /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id),
  );
  return (
    <article className="card exercise">
      <h2>{phase === 12 ? "Model routing policy" : "Assigned image review"}</h2>
      <p>
        Local only · Cloud fallback disabled · No authority to approve or
        execute actions
      </p>
      {error && <p role="alert">{error}</p>}
      {phase === 12 && models && (
        <>
          {!models.profiles.length && (
            <p>
              No model profiles installed. Deterministic review is available in
              AI Analyst.
            </p>
          )}
          {models.profiles.map((p) => (
            <section key={p.name}>
              <h3>
                {p.name} · {p.version}
              </h3>
              <Metrics
                pairs={{
                  Route: p.kind,
                  Policy: p.available ? "Enabled" : "Blocked",
                  Evaluation: p.evaluation,
                  "Risk review": p.risk_review,
                  "Timeout (s)": p.timeout_s,
                  "Token limit": p.max_tokens,
                  "Credential reference": p.credential_configured
                    ? "Configured"
                    : "Absent",
                }}
              />
              <button
                disabled={busy || !p.available}
                onClick={() =>
                  run("models/" + encodeURIComponent(p.name) + "/evaluate", {})
                }
              >
                Evaluate {p.name}
              </button>
            </section>
          ))}
          {result && (
            <p role="status">
              {result.name} · {result.checks} synthetic tests passed
            </p>
          )}
        </>
      )}
      {phase === 13 && models && (
        <>
          <p>
            Read assigned inventory, CIS-CAT, CVE and evidence summaries. An
            optional local model receives aggregate counts and flags only.
          </p>
          <h3>AI Skills Library</h3>
          <p>
            Only assigned evidence review is available. Pending methods cannot
            run or grant access.
          </p>
          <details>
            <summary>Browse {catalog.length} versioned methods</summary>
            {catalog.map((s) => (
              <details key={s.sha256}>
                <summary>
                  {s.id} · {s.version} · {s.review_state}
                </summary>
                <p>{s.methodology}</p>
                <p>
                  {s.owner} · {s.risk} risk · {s.test_state}
                </p>
                <p>Required evidence · {s.required_evidence.join(", ")}</p>
                {examples[s.id] && (
                  <EvidenceExample name={s.id} cases={examples[s.id]} />
                )}
                <p>Permitted reads · {s.tools.join(", ") || "None"}</p>
                <details>
                  <summary>Schemas, tests and digest</summary>
                  <pre>{JSON.stringify(s, null, 2)}</pre>
                </details>
              </details>
            ))}
          </details>
          <SkillTrials request={api} onExpired={onExpired} catalog={catalog} />
          {ids.length === 0 ? (
            <p>
              No assigned image IDs. Ask an administrator to review your scope.
            </p>
          ) : (
            <form
              onChange={() => set(null)}
              onSubmit={(e) => {
                e.preventDefault();
                run("analysis", {
                  ...Object.fromEntries(new FormData(e.currentTarget)),
                  skill: {
                    id: active.id,
                    version: active.version,
                    sha256: active.sha256,
                  },
                });
              }}
            >
              <fieldset className="grid" disabled={busy}>
                <label>
                  Assigned artifact
                  <select aria-label="Assigned artifact" name="artifact">
                    {ids.map((id) => (
                      <option key={id}>{id}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Review method
                  <select aria-label="Review method" name="model">
                    <option value="rules">Deterministic rules</option>
                    {models.profiles
                      .filter((p) => p.available)
                      .map((p) => (
                        <option key={p.name} value={p.name}>
                          {p.name} · {p.version}
                        </option>
                      ))}
                  </select>
                </label>
              </fieldset>
              <button disabled={busy || !active}>
                Review assigned evidence
              </button>
            </form>
          )}
          {result && (
            <>
              <p>
                Method · {result.skill.id} · {result.skill.version}
              </p>
              <h3>Human review required · {result.proposal.action}</h3>
              {result.gaps.map((g) => (
                <p key={g}>{g}</p>
              ))}
              <p>Read-only tools · {result.tools.join(", ")}</p>
              <details>
                <summary>Review citations and evidence</summary>
                <pre>{JSON.stringify(result, null, 2)}</pre>
              </details>
              <button onClick={() => download(result, "evidence-review.json")}>
                Download review
              </button>
            </>
          )}
        </>
      )}
    </article>
  );
}
