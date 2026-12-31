import Assurance from "./assurance";
import Factory from "./factory";
import Review from "./review";
import ReportReview from "./report-review";
import { useState, useEffect } from "react";

const fields = {
  scenario: [
    "reference",
    "missing evidence",
    "wrong version",
    "unknown",
    "conflict",
    "no fix",
  ],
  test_case: [
    "reference",
    "hardening failure",
    "version mismatch",
    "stale feed",
    "new finding",
    "secret finding",
    "functional failure",
    "runtime drift",
    "runtime advisory",
  ],
  engine: ["CIS-CAT", "OpenSCAP"],
  product: ["PostgreSQL", "MySQL", "Oracle", "SQL Server", "Application"],
  kind: ["container", "vm"],
  provider: ["AWS", "Azure", "GCP", "OCI"],
};
const sections = {
  10: ["checks", "evidence"],
  11: ["advisory"],
  12: ["model"],
  13: ["plan", "model"],
  14: ["plan", "binding"],
  15: ["plan"],
  16: ["plan"],
  17: ["checks", "evidence"],
  18: ["advisory"],
  19: [],
  20: [],
  21: ["evidence", "advisory", "candidate"],
  22: [],
  23: ["model"],
  24: ["checkpoints", "release"],
  25: [],
};
function title(s) {
  return s[0].toUpperCase() + s.slice(1).replaceAll("_", " ");
}
export default function Exercises({ me, phase, onExpired }) {
  const [form, edit] = useState(
    Object.fromEntries(Object.entries(fields).map(([k, a]) => [k, a[0]])),
  );
  const [page, set] = useState(null),
    [busy, wait] = useState(false),
    [error, fail] = useState(""),
    [offset, move] = useState(0);
  async function request(path = "", body) {
    const r = await fetch("/api/v1/exercises" + path, {
      method: body ? "POST" : "GET",
      headers: { "Content-Type": "application/json", "X-AQIL": "1" },
      body: JSON.stringify(body),
      cache: "no-store",
    });
    if (r.status === 401) {
      onExpired();
      throw Error("Session expired");
    }
    if (!r.ok)
      throw Error(
        r.status === 409
          ? "Review blocked. Check the baseline, expiry and current decision."
          : "Exercise unavailable. Refresh before trying again.",
      );
    return r.json();
  }
  async function load(next, path, body) {
    wait(true);
    fail("");
    try {
      if (body) await request(path, body);
      set(await request("?offset=" + next));
      move(next);
    } catch (e) {
      set(null);
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    load(0);
  }, []);
  return (
    <>
      {phase >= 11 && phase <= 13 && (
        <Review phase={phase} me={me} onExpired={onExpired} />
      )}
      <div className="bar">
        <p>Offline exercise · Synthetic records · No operational authority</p>
        <button disabled={busy} onClick={() => load(0)}>
          Refresh exercises
        </button>
      </div>
      {phase === 10 && <ReportReview />}
      {phase === 10 && me.role !== "Auditor" && (
        <article className="card exercise">
          <h2>New assessment exercise</h2>
          <p>
            Choose a simulated assessment. The demo rules contain no licensed
            benchmark content.
          </p>
          <div className="grid">
            {Object.entries(fields)
              .filter(([k]) => k !== "provider" || form.kind === "vm")
              .map(([k, values]) => (
                <label key={k}>
                  {title(k)}
                  <select
                    aria-label={title(k)}
                    value={form[k]}
                    onChange={(e) => edit({ ...form, [k]: e.target.value })}
                  >
                    {values.map((v) => (
                      <option key={v}>{v}</option>
                    ))}
                  </select>
                </label>
              ))}
          </div>
          <button disabled={busy} onClick={() => load(0, "", form)}>
            Create exercise
          </button>
        </article>
      )}
      {error && <p role="alert">{error}</p>}
      {page && !page.items.length && (
        <p>
          No visible exercises. Admins and analysts can start in CIS
          Assessments.
        </p>
      )}
      {page?.items.map((item) => {
        const { request: q, state, report: r, review } = item;
        const opts = q.payload.options;
        const canReview =
          phase === 14 &&
          state === "pending" &&
          me.role === "Admin" &&
          me.username !== q.actor;
        return (
          <article className="card exercise" key={q.id}>
            <small>
              {q.actor} · {new Date(q.created * 1000).toLocaleString()} · {q.id}
            </small>
            <h2>
              {opts.product} ·{" "}
              {opts.kind === "vm" ? opts.provider + " VM" : "Container"} ·{" "}
              {opts.scenario}
            </h2>
            <div className="grid">
              <div>
                Baseline
                <strong>
                  {r.checkpoints.baseline.join(", ") || "Fixture complete"}
                </strong>
              </div>
              <div>
                Advisory<strong>{r.advisory.status}</strong>
              </div>
              <div>
                Review<strong>{state}</strong>
              </div>
              <div>
                Live release<strong>{r.release}</strong>
              </div>
            </div>
            {phase >= 14 && phase <= 19 && (
              <Factory
                phase={phase}
                item={item}
                busy={busy}
                advance={(stage, decision, binding) =>
                  load(offset, "/" + q.id + "/factory", {
                    stage,
                    decision,
                    binding,
                  })
                }
              />
            )}
            {phase >= 20 && <Assurance phase={phase} data={r.assurance} />}
            {sections[phase].map((k) => (
              <details open key={k}>
                <summary>{title(k)}</summary>
                <pre>
                  {r[k] === null
                    ? "No candidate manifest"
                    : JSON.stringify(r[k], null, 2)}
                </pre>
              </details>
            ))}
            {phase === 14 && (
              <p>
                Rebuild exercise only · Expires{" "}
                {new Date(q.payload.expires * 1000).toLocaleString()} ·{" "}
                {review
                  ? "Reviewed by " + review.actor
                  : "Independent admin required"}
              </p>
            )}
            <div className="bar">
              {canReview && (
                <>
                  <button
                    disabled={busy || !!r.checkpoints.baseline.length}
                    onClick={() =>
                      load(offset, "/" + q.id + "/decision", {
                        decision: "approve",
                        binding: r.binding,
                      })
                    }
                  >
                    Approve exercise
                  </button>
                  <button
                    disabled={busy}
                    onClick={() =>
                      load(offset, "/" + q.id + "/decision", {
                        decision: "reject",
                        binding: r.binding,
                      })
                    }
                  >
                    Reject exercise
                  </button>
                </>
              )}
              <a href={"/api/v1/exercises/" + q.id + "/export"} download>
                Download signed exercise JSON
              </a>
            </div>
          </article>
        );
      })}
      {page && (offset > 0 || page.more) && (
        <div className="bar">
          <button
            disabled={busy || offset === 0}
            onClick={() => load(offset - 10)}
          >
            Newer
          </button>
          <button
            disabled={busy || !page.more}
            onClick={() => load(offset + 10)}
          >
            Older
          </button>
        </div>
      )}
    </>
  );
}
