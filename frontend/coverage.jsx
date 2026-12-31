import { useRef, useState } from "react";
import { sha256 } from "./xccdf";

const fields = ["benchmark", "version", "profile", "target"];
function validText(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 512 &&
    value === value.trim() &&
    !/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/u.test(value)
  );
}
async function load(file, report, last) {
  if (!file.size || file.size > 1024 * 1024)
    throw Error("Choose a UTF-8 checklist up to 1 MiB.");
  const bytes = await file.arrayBuffer();
  let data;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw Error("Invalid checklist JSON.");
  }
  if (
    data?.format !== "aqil-checklist-v1" ||
    !Array.isArray(data.rules) ||
    !data.rules.length ||
    data.rules.length > 10000
  )
    throw Error("Expected aqil-checklist-v1 with 1 to 10,000 rules.");
  for (const k of fields)
    if (!validText(data[k]) || data[k] !== report[k])
      throw Error("Missing or mismatched checklist " + k + ".");
  if (
    data.baselineSha256 !== report.sha256 ||
    (last && data.followUpSha256 !== last.sha256) ||
    (!last && data.followUpSha256 !== undefined)
  )
    throw Error("Checklist does not match the selected report digests.");
  const ids = new Set();
  const rules = data.rules.map((rule) => {
    if (
      !validText(rule?.id) ||
      !["automated", "manual"].includes(rule.kind) ||
      ids.has(rule.id)
    )
      throw Error("Missing, invalid or duplicate checklist rule.");
    ids.add(rule.id);
    const hashes = {};
    for (const side of ["baseline", "followUp"]) {
      if (!(side in rule)) continue;
      if (
        rule.kind !== "manual" ||
        (side === "followUp" && !last) ||
        typeof rule[side] !== "string" ||
        !/^[a-f0-9]{64}$/.test(rule[side])
      )
        throw Error("Expected lowercase SHA-256 for manual evidence.");
      hashes[side] = rule[side];
    }
    return { id: rule.id, kind: rule.kind, ...hashes };
  });
  return { sha256: await sha256(bytes), rules };
}

export function coverage(checklist, first, last, files) {
  if (!checklist) return null;
  function assess(report, side) {
    const outcomes = new Map(report.rows.map((row) => [row.id, row.status]));
    const rules = checklist.rules.map((rule) => {
      const status = outcomes.get(rule.id) || "missing";
      const expected = rule[side];
      const evidence =
        rule.kind !== "manual"
          ? null
          : !expected
            ? "no digest"
            : files.has(expected)
              ? "digest matched"
              : "file missing";
      return {
        id: rule.id,
        kind: rule.kind,
        status,
        expected,
        evidence,
        review: rule.kind === "manual" || status !== "pass",
      };
    });
    return {
      reportSha256: report.sha256,
      rules,
      missing: rules.filter((r) => r.status === "missing").length,
      review: rules.filter((r) => r.review).length,
    };
  }
  return {
    checklistSha256: checklist.sha256,
    baseline: assess(first, "baseline"),
    followUp: last ? assess(last, "followUp") : null,
  };
}

export default function Coverage({ first, last, result, onChange, save }) {
  const seq = useRef(0);
  const [checklist, set] = useState(null);
  const [message, show] = useState("");
  const [busy, wait] = useState(false);
  const [generation, reset] = useState(0);
  const [offset, move] = useState(0);
  const [only, setOnly] = useState(true);
  async function select(event) {
    const ticket = ++seq.current;
    const file = event.target.files[0];
    set(null);
    show("");
    move(0);
    onChange(null, [], !!file);
    if (!file) return;
    try {
      const data = await load(file, first, last);
      if (ticket === seq.current) {
        set(data);
        onChange(data, [], false);
      }
    } catch (e) {
      if (ticket === seq.current) show(e.message);
    }
  }
  async function verify(event) {
    const ticket = ++seq.current;
    const files = Array.from(event.target.files);
    show("");
    onChange(checklist, [], true);
    wait(true);
    try {
      if (
        files.length > 100 ||
        files.reduce((n, f) => n + f.size, 0) > 32 * 1024 * 1024 ||
        files.some((f) => !f.size)
      )
        throw Error("Select up to 100 nonempty files totaling at most 32 MiB.");
      const hashes = [];
      for (const file of files) {
        if (ticket !== seq.current) return;
        hashes.push(await sha256(await file.arrayBuffer()));
      }
      if (ticket === seq.current) onChange(checklist, hashes, false);
    } catch {
      if (ticket === seq.current)
        show(
          "Could not read evidence. Choose up to 100 nonempty files totaling at most 32 MiB.",
        );
    } finally {
      if (ticket === seq.current) wait(false);
    }
  }
  const rows = (result?.baseline.rules || [])
    .map((r, i) => [r, result.followUp?.rules[i]])
    .filter(([a, b]) => !only || a.review || b?.review);
  return (
    <section className="coverage">
      <h3>Expected rules and manual evidence</h3>
      <p>
        Optional · Match an independently prepared checklist to this report. A
        digest match confirms file identity only. Manual checks always require
        review.
      </p>
      <div className="bar">
        <button
          disabled={fields.some((k) => !first[k])}
          onClick={() =>
            save(
              {
                format: "aqil-checklist-v1",
                benchmark: first.benchmark,
                version: first.version,
                profile: first.profile,
                target: first.target,
                baselineSha256: first.sha256,
                followUpSha256: last?.sha256,
                rules: [],
              },
              "checklist-template.json",
            )
          }
        >
          Download blank checklist
        </button>
        <button
          onClick={() => {
            seq.current++;
            reset(generation + 1);
            set(null);
            show("");
            wait(false);
            onChange(null, [], false);
          }}
        >
          Clear checklist
        </button>
      </div>
      <p>
        Add expected rule IDs from your authorized profile to the blank
        checklist. Use kind “automated” or “manual”. For manual rules you can
        include lowercase SHA-256 values in baseline and followUp.
      </p>
      <div key={generation} className="grid">
        <label>
          Checklist JSON
          <input type="file" accept=".json" onChange={select} disabled={busy} />
        </label>
        {checklist?.rules.some((r) => r.kind === "manual") && (
          <label>
            Evidence files
            <input type="file" multiple onChange={verify} disabled={busy} />
          </label>
        )}
      </div>
      {message && <p role="alert">{message}</p>}
      {busy && <p role="status">Checking files…</p>}
      {result && (
        <>
          <p>
            Baseline · {result.baseline.missing} missing ·{" "}
            {result.baseline.review} require review
          </p>
          {result.followUp && (
            <p>
              Follow-up · {result.followUp.missing} missing ·{" "}
              {result.followUp.review} require review
            </p>
          )}
          <button
            onClick={() => {
              setOnly(!only);
              move(0);
            }}
          >
            {only ? "Show all expected rules" : "Show review items"}
          </button>
          <table>
            <thead>
              <tr>
                <th>Expected rule</th>
                <th>Baseline</th>
                {result.followUp && <th>Follow-up</th>}
              </tr>
            </thead>
            <tbody>
              {rows.slice(offset, offset + 25).map(([a, b]) => (
                <tr key={a.id}>
                  <td>
                    {a.id} · {a.kind}
                  </td>
                  {[a, b].map(
                    (row, index) =>
                      row && (
                        <td key={index}>
                          {row.status}
                          {row.evidence && <strong>{row.evidence}</strong>}
                        </td>
                      ),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          <div className="bar">
            <button disabled={!offset} onClick={() => move(offset - 25)}>
              Previous checks
            </button>
            <span>{rows.length} checks</span>
            <button
              disabled={offset + 25 >= rows.length}
              onClick={() => move(offset + 25)}
            >
              Next checks
            </button>
          </div>
        </>
      )}
    </section>
  );
}
