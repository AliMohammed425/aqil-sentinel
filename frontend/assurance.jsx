const headings = {
  20: "Fixture control coverage",
  21: "Evidence digest index",
  22: "Observation schedule",
  23: "Open exercise risks",
  24: "Rehearsal checkpoints",
  25: "Production blocked",
};
export default function Assurance({ phase, data: a }) {
  if (!a) return <p>Assurance evidence unavailable</p>;
  const watch = a.monitoring;
  const review = a.oversight;
  return (
    <section>
      <h3>{headings[phase]}</h3>
      {phase === 20 && (
        <>
          <p>
            Illustrative coverage only. External framework mapping and
            certification are outside this exercise.
          </p>
          {Object.entries(a.frameworks).map(([name, r]) => (
            <p key={name}>
              <strong>
                {name} · {r.percent}%
              </strong>{" "}
              · {r.supported.length} of {r.applicable} applicable controls
              supported
            </p>
          ))}
          <ul>
            {a.controls.map((c) => (
              <li key={c.id}>
                {c.id} · {c.applicable ? a.results[c.id] : "out of scope"}
              </li>
            ))}
          </ul>
        </>
      )}
      {phase === 21 && (
        <>
          <p>
            SHA-256 of canonical JSON sections in the signed exercise. Verify
            the download using the independently pinned key.
          </p>
          {a.manifest.map((m) => (
            <p key={m.section}>
              {m.section} ·{" "}
              <code style={{ overflowWrap: "anywhere" }}>{m.sha256}</code>
            </p>
          ))}
        </>
      )}
      {phase === 22 && (
        <>
          <p>
            Drift · {watch.drift} ·{" "}
            {watch.due ? "Review due" : "Within daily review window"}
          </p>
          {watch.next_review && (
            <p>
              Next review ·{" "}
              {new Date(watch.next_review * 1000).toLocaleString()}
            </p>
          )}
          <ul>
            {watch.alerts.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
          {watch.matches.map((m) => (
            <p key={m.advisory} style={{ overflowWrap: "anywhere" }}>
              {m.advisory} · {m.image} ·{" "}
              {m.instances.join(", ") || "No running instance linked"}
            </p>
          ))}
          <p>Calculated on refresh. No background scans or notifications.</p>
        </>
      )}
      {phase === 23 && (
        <>
          <p>
            Model evaluation · {review.evaluation} · Citations{" "}
            {review.citations_verified ? "verified" : "unverified"}
          </p>
          <p>
            Simulated exception · {review.exception.state} · expires{" "}
            {new Date(review.exception.expires * 1000).toLocaleString()} · no
            waiver granted
          </p>
          <ul>
            {review.risks.map((r) => (
              <li key={r.id}>
                {r.owner_role} · {r.reason}
              </li>
            ))}
          </ul>
        </>
      )}
      {phase === 24 && (
        <ul>
          {Object.entries(a.integration).map(([k, v]) => (
            <li key={k}>
              {k} · {v ? "Recorded successfully" : "Missing, failed or overdue"}
            </li>
          ))}
        </ul>
      )}
      {phase === 25 && (
        <>
          <p>
            Local exercise checks{" "}
            {a.pilot.local_checks_complete ? "complete" : "incomplete"}.
            Independent acceptance remains required.
          </p>
          <ul>
            {Object.entries(a.pilot.required).map(([k, v]) => (
              <li key={k}>
                {k} · {v}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
