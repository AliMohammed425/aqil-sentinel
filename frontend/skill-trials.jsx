import { useState, useEffect } from "react";

export default function SkillTrials({ catalog = [], request, onExpired }) {
  const methods = catalog.filter(
    (s) => s.review_state === "pending" && !s.tools.length,
  );
  const [selected, select] = useState("");
  const method = methods.find((s) => s.id === selected) || methods[0];
  const [page, setPage] = useState(null),
    [offset, move] = useState(0),
    [busy, wait] = useState(true),
    [error, fail] = useState(""),
    [saved, show] = useState(null);
  useEffect(() => {
    let current = true;
    request("trials", null, onExpired)
      .then((data) => {
        if (current) setPage(data);
      })
      .catch((e) => {
        if (current) fail(e.message);
      })
      .finally(() => {
        if (current) wait(false);
      });
    return () => {
      current = false;
    };
  }, [request, onExpired]);
  async function load(start, path, body) {
    wait(true);
    fail("");
    show(null);
    try {
      if (path) show(await request(path, body, onExpired));
      const data = await request("trials?offset=" + start, null, onExpired);
      setPage(data);
      move(start);
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  function submit(e) {
    e.preventDefault();
    const { id, version, sha256 } = method;
    load(0, "trials", {
      skill: { id, version, sha256 },
      conditions: new FormData(e.currentTarget).getAll("condition"),
    });
  }
  return (
    <section className="exercise" aria-label="Synthetic review history">
      <h3>Synthetic skill reviews</h3>
      <p>
        Compare example observations only. A second Admin can check the
        comparison. No result activates a method or authorizes an operation.
      </p>
      {method && (
        <form onSubmit={submit}>
          <label>
            Method to simulate
            <select
              value={method.id}
              disabled={busy}
              onChange={(e) => {
                select(e.target.value);
                show(null);
              }}
            >
              {methods.map((s) => (
                <option value={s.id} key={s.sha256}>
                  {s.id} · {s.version}
                </option>
              ))}
            </select>
          </label>
          <fieldset key={method.sha256} disabled={busy} className="grid">
            {method.required_evidence.map((r) => (
              <label key={r}>
                {r}
                <select name="condition" defaultValue="missing">
                  <option value="missing">Missing</option>
                  <option value="matching">Matching</option>
                  <option value="conflicting">Conflicting</option>
                </select>
              </label>
            ))}
          </fieldset>
          <button disabled={busy}>Save synthetic comparison</button>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      {saved && (
        <p role="status">
          {saved.check ? "Review recorded" : "Comparison saved"} ·{" "}
          {saved.trial.record.id}
        </p>
      )}
      <div className="bar">
        <h4>Signed history</h4>
        <button disabled={busy} onClick={() => load(0)}>
          Refresh reviews
        </button>
      </div>
      {page?.items.length === 0 && <p>No saved comparisons in your scope.</p>}
      {page?.items.map((item) => {
        const { actor, id, created, payload: p } = item.trial.record;
        const check = item.check?.record;
        function decide(verdict) {
          load(offset, "trials/" + id + "/check", {
            binding: item.binding,
            verdict,
          });
        }
        return (
          <details key={id} open={id === saved?.trial.record.id}>
            <summary>
              {p.input.skill.id} · {actor} ·{" "}
              {new Date(created * 1000).toLocaleString()} ·{" "}
              {check
                ? check.payload.verdict.replace("_", " ")
                : "Awaiting review"}
            </summary>
            <p>
              Method {p.input.skill.version} · {id}
            </p>
            <ul>
              {p.checks.map((row) => (
                <li key={row.requirement}>
                  {row.requirement} · {row.state} · expected{" "}
                  {JSON.stringify(row.expected)} · observed{" "}
                  {row.state === "missing"
                    ? "unavailable"
                    : JSON.stringify(row.observed)}
                </li>
              ))}
            </ul>
            <h4>Suggested follow-up</h4>
            {p.recommendations.length === 0 && (
              <p>
                All sample values match. Independent validation is still
                required.
              </p>
            )}
            {p.recommendations.map((r) => (
              <p key={r.citation}>
                {r.requirement} · {r.action}
                <br />
                <small>Evidence SHA-256 · {r.citation}</small>
              </p>
            ))}
            {check && (
              <p>
                Checked by {check.actor} ·{" "}
                {new Date(check.created * 1000).toLocaleString()}
              </p>
            )}
            {item.can_check && (
              <div className="bar">
                <button disabled={busy} onClick={() => decide("reproduced")}>
                  Record reproduced result
                </button>
                <button
                  disabled={busy}
                  onClick={() => decide("needs_revision")}
                >
                  Request revision
                </button>
              </div>
            )}
            <a href={"/api/v1/review/trials/" + id + "/export"} download>
              Download signed comparison
            </a>
          </details>
        );
      })}
      {(offset > 0 || page?.more) && (
        <div className="bar">
          <button
            disabled={busy || offset === 0}
            onClick={() => load(offset - 10)}
          >
            Previous reviews
          </button>
          <button
            disabled={busy || !page.more}
            onClick={() => load(offset + 10)}
          >
            More reviews
          </button>
        </div>
      )}
    </section>
  );
}
