import Coverage, { coverage } from "./coverage";
import { useMemo, useRef, useState } from "react";
import { compareReports, readReport } from "./xccdf";

function FilePicker({ label, onRead, onSelect }) {
  const sequence = useRef(0);
  const [message, show] = useState("");
  async function select(event) {
    const ticket = ++sequence.current;
    const file = event.target.files[0];
    onSelect(!!file);
    onRead(null);
    show(file ? "Reading…" : "");
    if (!file) return;
    try {
      const result = await readReport(file);
      if (ticket === sequence.current) {
        onRead(result);
        show("");
      }
    } catch (e) {
      if (ticket === sequence.current) show(e.message);
    }
  }
  return (
    <label>
      {label}
      <input
        type="file"
        accept=".xml,application/xml,text/xml"
        onChange={select}
      />
      <span role="status">{message}</span>
    </label>
  );
}
function Metadata({ label, report }) {
  return (
    <div>
      <h3>{label}</h3>
      {report.container && (
        <p>
          {report.container.format} ·{" "}
          {report.container.reportId || "No report ID"}
        </p>
      )}
      <p>
        {report.benchmark || "No benchmark ID"} ·{" "}
        {report.version || "Version missing"} ·{" "}
        {report.profile || "Profile missing"}
      </p>
      <p>
        {report.target || "Target missing"} ·{" "}
        {report.system || "Engine unknown"} ·{" "}
        {report.finished || "Time missing"}
      </p>
      {(!report.benchmark ||
        !report.version ||
        !report.profile ||
        !report.target) && <p>Incomplete metadata · comparison unavailable</p>}
      <small>SHA-256 {report.sha256}</small>
      <p>
        {report.rows.length} recorded ·{" "}
        {report.rows.filter((r) => r.status !== "pass").length} require review
      </p>
    </div>
  );
}
function exportSummary(first, last, checks) {
  const lines = [
    "AQIL Sentinel · Local assessment review",
    "Unsigned · Verify original evidence independently",
  ];
  for (const [label, report, review] of [
    ["Baseline", first, checks?.baseline],
    ["Follow-up", last, checks?.followUp],
  ]) {
    if (!report) continue;
    lines.push("", label, "SHA-256 " + report.sha256);
    for (const key of [
      "resultId",
      "benchmark",
      "version",
      "profile",
      "system",
      "target",
      "finished",
    ])
      lines.push(key + " · " + JSON.stringify(report[key] || null));
    lines.push("Recorded rules");
    for (const row of report.rows)
      lines.push(
        JSON.stringify(row.id) +
          " · " +
          row.status +
          " · reported " +
          JSON.stringify(row.raw),
      );
    if (review) {
      lines.push(
        "Checklist SHA-256 " + checks.checklistSha256,
        "Expected rules requiring review",
      );
      for (const row of review.rules.filter((r) => r.review))
        lines.push(
          JSON.stringify(row.id) +
            " · " +
            row.kind +
            " · " +
            row.status +
            " · " +
            (row.evidence || "no manual check"),
        );
    }
  }
  const url = URL.createObjectURL(
    new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "assessment-summary.txt";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function save(data, filename = "xccdf-local-review.json") {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export default function ReportReview() {
  const [first, setFirst] = useState(null),
    [last, setLast] = useState(null);
  const active = useRef(0);
  const revision = useRef(0);
  const [checks, update] = useState(null);
  const [checking, hold] = useState(false);
  function invalidate() {
    revision.current++;
    update(null);
    hold(false);
  }
  const current = revision.current;

  const [pending, block] = useState(false);
  const [offset, move] = useState(0),
    [query, filter] = useState(""),
    [generation, reset] = useState(0);
  const comparison = useMemo(
    () => (first && last ? compareReports(first, last) : null),
    [first, last],
  );
  const rows = (comparison?.rows || first?.rows || []).filter((r) =>
    [r.id, r.previous, r.current, r.status]
      .join(" ")
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  return (
    <details className="card exercise local-review">
      <summary>Review local XCCDF reports</summary>
      <p>
        Use authorized, sanitized XCCDF or ARF 1.1 UTF-8 XML files up to 8 MiB.
        Files stay in this browser. This unsigned preview cannot approve an
        exercise or establish compliance.
      </p>
      <div key={generation} className="grid">
        <FilePicker
          label="Baseline XML"
          onSelect={() => {
            invalidate();
            filter("");
          }}
          onRead={(r) => {
            if (generation !== active.current) return;
            move(0);
            setFirst(r);
          }}
        />
        <FilePicker
          label="Follow-up XML"
          onSelect={(loading) => {
            filter("");
            invalidate();
            block(loading);
          }}
          onRead={(r) => {
            if (generation !== active.current) return;
            if (r) block(false);
            move(0);
            setLast(r);
          }}
        />
      </div>
      <div className="grid">
        {first && <Metadata label="Baseline" report={first} />}
        {last && <Metadata label="Follow-up" report={last} />}
      </div>
      {comparison?.blocked && <p role="alert">{comparison.blocked}</p>}
      {first && !pending && !comparison?.blocked && (
        <>
          <p>
            {comparison
              ? "Changes and all follow-up results other than pass. Missing rows are unresolved."
              : "Reported rule outcomes. Manual checks and overrides require separate evidence."}
          </p>
          <Coverage
            key={current}
            first={first}
            last={last}
            save={save}
            result={checks}
            onChange={(list, hashes, loading) => {
              if (current !== revision.current) return;
              hold(loading);
              update(coverage(list, first, last, new Set(hashes)));
            }}
          />
          <div className="bar">
            <label>
              Filter rules
              <input
                type="search"
                value={query}
                onChange={(e) => {
                  filter(e.target.value);
                  move(0);
                }}
              />
            </label>
            <button
              disabled={checking}
              onClick={() =>
                save({
                  format: "local-xccdf-review-v1",
                  verified: false,
                  coverage: checks,
                  first,
                  last,
                  comparison,
                })
              }
            >
              Download local review
            </button>
            <button
              disabled={checking}
              onClick={() => exportSummary(first, last, checks)}
            >
              Download assessment summary
            </button>
          </div>
          <p>
            Downloads include all rule rows and target metadata, even when
            filtered.
          </p>
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Baseline</th>
                {comparison && <th>Follow-up</th>}
              </tr>
            </thead>
            <tbody>
              {rows.slice(offset, offset + 25).map((r, i) => (
                <tr key={i}>
                  <td>{r.id}</td>
                  <td>{r.status || r.previous}</td>
                  {comparison && <td>{r.current}</td>}
                </tr>
              ))}
            </tbody>
          </table>
          <div className="bar">
            <button disabled={!offset} onClick={() => move(offset - 25)}>
              Previous rules
            </button>
            <span>{rows.length} matching rows</span>
            <button
              disabled={offset + 25 >= rows.length}
              onClick={() => move(offset + 25)}
            >
              Next rules
            </button>
          </div>
        </>
      )}
      <button
        onClick={() => {
          reset(++active.current);
          invalidate();
          block(false);
          setFirst(null);
          setLast(null);
          filter("");
          move(0);
        }}
      >
        Clear local files
      </button>
    </details>
  );
}
