import { useEffect, useState } from "react";

export default function Trials({ onExpired, canRun }) {
  const [data, set] = useState(null),
    [busy, wait] = useState(true),
    [error, fail] = useState("");
  const [tools, choose] = useState(["Trivy", "Syft"]),
    [scenario, simulate] = useState("complete"),
    [checkpoint, select] = useState("baseline");
  const [offset, page] = useState(0);
  async function load(next = 0, job = null) {
    wait(true);
    fail("");
    try {
      if (job) {
        const r = await fetch(
          "/api/v1/scanner-trials" + (job.id ? "/" + job.id + "/repeat" : ""),
          {
            method: "POST",
            headers: { "X-AQIL": "1", "Content-Type": "application/json" },
            body: job.id
              ? undefined
              : JSON.stringify({ tools, checkpoint, scenario }),
          },
        );
        if ([401, 403].includes(r.status)) return onExpired();
        if (!r.ok) throw Error();
      }
      const r = await fetch("/api/v1/scanner-trials?offset=" + next, {
        cache: "no-store",
      });
      if ([401, 403].includes(r.status)) return onExpired();
      if (!r.ok) throw Error();
      set(await r.json());
      page(next);
    } catch {
      set(null);
      fail("Unable to confirm trial history. Refresh before repeating.");
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    load();
  }, []);
  return (
    <>
      <div className="bar">
        <p>
          Synthetic image · Offline trials only · No live scanners or compliance
          results
        </p>
        <button disabled={busy} onClick={() => load()}>
          Refresh trials
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      {canRun && data && (
        <article className="card">
          <h2>Choose fixture profiles</h2>
          <div className="grid">
            {Object.entries(data.profiles).map(([name, desc]) => (
              <label key={name}>
                <input
                  type="checkbox"
                  checked={tools.includes(name)}
                  onChange={(e) =>
                    choose(
                      e.target.checked
                        ? [...tools, name]
                        : tools.filter((t) => t !== name),
                    )
                  }
                />{" "}
                {name} · {desc}
                {name === "Clair" ? " (unavailable)" : ""}
              </label>
            ))}
          </div>
          <div className="bar">
            <label>
              Checkpoint{" "}
              <select
                value={checkpoint}
                onChange={(e) => select(e.target.value)}
              >
                {["baseline", "candidate", "post-deployment"].map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <label>
              Trial scenario{" "}
              <select
                value={scenario}
                onChange={(e) => simulate(e.target.value)}
              >
                {[
                  "complete",
                  "stale",
                  "partial",
                  "interrupted",
                  "missing-manifest",
                ].map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <button
              disabled={busy || !tools.length}
              onClick={() => load(0, {})}
            >
              Run offline trial
            </button>
          </div>
        </article>
      )}
      {busy && <p role="status">Loading trials…</p>}
      {data && !data.items.length && <p>No personal trial history.</p>}
      {data?.items.map((t) => (
        <article className="card trial" key={t.id}>
          <div className="bar">
            <h2>
              {t.status} · {t.selection.checkpoint} · {t.selection.scenario}
            </h2>
            {canRun && (
              <button disabled={busy} onClick={() => load(0, t)}>
                Repeat trial
              </button>
            )}
          </div>
          <p>
            {new Date(t.started).toLocaleString()} · {t.operator} · {t.id}
          </p>
          {t.parent && <p>Repeat of {t.parent}</p>}
          <small>Fixture {t.image}</small>
          {t.results.map((r) => (
            <details key={r.tool}>
              <summary>
                {r.tool} · {r.coverage} ·{" "}
                <strong>{r.error || "fixture complete"}</strong>
              </summary>
              <p>
                {r.version} · {r.feed || "No feed"} · {r.freshness}
              </p>
              <p>Raw fixture report · SHA-256 {r.sha256}</p>
              <code>{r.raw}</code>
            </details>
          ))}
        </article>
      ))}
      {data && (offset > 0 || data.more) && (
        <div className="bar">
          <button disabled={busy || !offset} onClick={() => load(offset - 20)}>
            Newer
          </button>
          <button
            disabled={busy || !data.more}
            onClick={() => load(offset + 20)}
          >
            Older
          </button>
        </div>
      )}
    </>
  );
}
