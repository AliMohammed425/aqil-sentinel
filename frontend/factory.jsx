const names = {
  prepare: "Prepare fixture",
  validate: "Run candidate checks",
  release: "Release review",
  deployment: "Deployment review",
  runtime: "Check runtime fixture",
  rollback: "Record simulated rollback",
  revoke: "Revoke rebuild approval",
};
const tabs = {
  prepare: [15, 16],
  validate: [18],
  release: [19],
  deployment: [19],
  runtime: [19],
  rollback: [19],
  revoke: [14],
};
function Results({ label, checks }) {
  if (!checks) return null;
  return (
    <section>
      <h3>{label}</h3>
      <ul className="check-list">
        {Object.entries(checks).map(([key, ok]) => (
          <li key={key} className={ok ? "" : "gap"}>
            {key} · {ok ? "Pass" : "Failed"}
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function Factory({ phase, item, busy, advance }) {
  const { factory: f, request: q, report: r } = item;
  const spec = r.plan.recipe;
  const kind = q.payload.options.kind;
  const targetTab = kind === "vm" ? 16 : 15;
  const visible = f.actions.filter(
    (a) => tabs[a].includes(phase) && (a !== "prepare" || phase === targetTab),
  );
  return (
    <section className="factory">
      <h3>Offline rehearsal · {names[f.state] || f.state}</h3>
      <p>
        Test case · {spec?.test_case || "Earlier exercise"} · No image published
        or deployed
      </p>
      {spec && (
        <p>
          {spec.platform} · {spec.format} · {spec.product} {spec.version}
        </p>
      )}
      {phase === 14 && spec && (
        <p>
          Approval binds the recipe, parameters, source and evidence. Revoking
          stops further rehearsal steps.
        </p>
      )}
      {phase === targetTab && spec && (
        <>
          <p>
            {kind === "vm"
              ? "Produces a provider-specific JSON plan only."
              : "Produces a non-runnable OCI archive containing synthetic evidence only."}
          </p>
          <p>Distroless disabled · {spec.distroless_reason}</p>
        </>
      )}
      {f.candidate && (
        <>
          <p>Candidate · {f.candidate.candidate}</p>
          <p>File SHA-256 · {f.candidate.file_sha256}</p>
          <a href={"/api/v1/exercises/" + q.id + "/candidate"} download>
            Download {kind === "vm" ? "VM plan" : "OCI fixture"}
          </a>
        </>
      )}
      {phase === 17 && spec && (
        <>
          <h3>Required configuration checks</h3>
          <p>{[...spec.system_checks, ...spec.product_checks].join(" · ")}</p>
          <p>
            {f.validation
              ? f.validation.hardening.unverified.length + " checks unverified"
              : "No observed fixture results yet"}
          </p>
        </>
      )}
      {phase === 18 && (
        <>
          <p>
            Baseline gaps ·{" "}
            {r.checkpoints.baseline.join(", ") || "None in fixture"}
          </p>
          <Results label="Candidate checks" checks={f.validation?.checks} />
          {f.validation && (
            <details>
              <summary>Comparison and hardening evidence</summary>
              <pre>{JSON.stringify(f.validation, null, 2)}</pre>
            </details>
          )}
        </>
      )}
      {phase === 19 && (
        <>
          <p>
            Separate release and deployment decisions apply to the displayed
            candidate and isolated fixture target. Each requires its own
            assigned administrator.
          </p>
          <Results label="Runtime checks" checks={f.runtime?.checks} />
          <p>Rollback target · {r.plan.source.digest}</p>
        </>
      )}
      {f.events.length > 0 && (
        <details>
          <summary>Signed rehearsal history ({f.events.length})</summary>
          {f.events.map(({ record: e, signature }) => (
            <div key={e.sequence}>
              <p>
                {e.sequence} · {names[e.stage]} · {e.decision} · {e.actor} ·{" "}
                {new Date(e.created * 1000).toLocaleString()}
              </p>
              <pre>{JSON.stringify({ record: e, signature }, null, 2)}</pre>
            </div>
          ))}
        </details>
      )}
      {visible.length > 0 && (
        <div className="bar">
          {visible.flatMap((stage) => {
            const approval = ["release", "deployment"].includes(stage);
            return (approval ? ["approve", "reject"] : ["record"]).map(
              (decision) => (
                <button
                  disabled={busy}
                  key={stage + decision}
                  onClick={() => advance(stage, decision, f.binding)}
                >
                  {approval
                    ? (decision === "approve" ? "Approve " : "Reject ") +
                      stage +
                      " rehearsal"
                    : names[stage]}
                </button>
              ),
            );
          })}
        </div>
      )}
      {names[f.state] && !visible.includes(f.state) && (
        <p>
          {f.state === "prepare"
            ? kind === "vm"
              ? "Open VM Factory"
              : "Open Image Factory"
            : f.state === "validate"
              ? "Open Validation"
              : "Open Deployment"}{" "}
          · Only the current authorized reviewer can advance.
        </p>
      )}
    </section>
  );
}
