import { useEffect, useState } from "react";
import { ArrowLeft, RefreshCw, Layers } from "lucide-react";

const sections = {
  versions: "Family versions",
  lineage: "Parent and child images",
  observations: "Observations",
  scans: "Scan attempts",
  findings: "CIS and CVE findings",
  sboms: "SBOMs",
  software: "Software",
  evidence: "Evidence",
  approvals: "Approvals",
  builds: "Builds",
  releases: "Releases",
  deployments: "Deployments",
};
const labels = {
  id: "Artifact ID",
  native_id: "Native ID",
  family_id: "Family ID",
  version_id: "Version ID",
  account_ref: "Account",
  os_name: "Operating system",
  source_ref: "Source",
  owner_ref: "Owner",
  content_digest: "Digest",
  last_attempt_at: "Last scan attempt",
  last_completed_at: "Last completed scan",
  last_build_at: "Last build record",
  last_updated_at: "Provider updated",
  created_at: "Version created",
  discovered_at: "Discovered",
};
function label(key) {
  return (
    labels[key] ||
    key
      .replaceAll("_", " ")
      .replace(/^./, (s) => s.toUpperCase())
      .replace(/ id$/, " ID")
  );
}
function value(key, v) {
  if (v == null) return "Not recorded";
  if (key.endsWith("_at")) return new Date(v).toLocaleString();
  return String(v);
}
function Details({ item }) {
  const fields = [
    "id",
    "native_id",
    "provider",
    "account_ref",
    "location",
    "kind",
    "os_name",
    "content_digest",
    "source_ref",
    "owner_ref",
    "technology",
    "intended_use",
    "family_id",
    "version_id",
    "created_at",
    "discovered_at",
    "last_updated_at",
    "last_attempt_at",
    "last_completed_at",
    "last_build_at",
  ];
  return (
    <article className="card">
      <small>Image family · {item.family}</small>
      <h2>
        {item.native_id} · {item.version_label}
      </h2>
      <dl className="image-details">
        {fields.map((k) => (
          <div key={k}>
            <dt>{label(k)}</dt>
            <dd>{value(k, item[k])}</dd>
          </div>
        ))}
      </dl>
    </article>
  );
}
export default function Inventory({ onExpired }) {
  const [view, go] = useState({ id: null, section: "versions", offset: 0 });
  const [response, set] = useState(null);
  const [error, fail] = useState("");
  const [listOffset, remember] = useState(0);
  const { id, section, offset } = view;
  useEffect(() => {
    const controller = new AbortController();
    fail("");
    const path = id ? "/" + id + "?section=" + section + "&" : "?";
    async function load() {
      try {
        const r = await fetch("/api/v1/inventory" + path + "offset=" + offset, {
          signal: controller.signal,
          cache: "no-store",
        });
        if (controller.signal.aborted) return;
        if (r.status === 401) {
          onExpired();
          return;
        }
        if (!r.ok)
          throw new Error(
            r.status === 404
              ? "This image is unavailable in your scope."
              : "Inventory unavailable. Check PostgreSQL readiness and access.",
          );
        const data = await r.json();
        if (!controller.signal.aborted) set({ view, data });
      } catch (e) {
        if (!controller.signal.aborted) fail(e.message);
      }
    }
    load();
    return () => controller.abort();
  }, [view]);
  const data = response?.view === view ? response.data : null;
  function open(next) {
    if (!id) remember(offset);
    go({ id: next, section: "versions", offset: 0 });
  }
  const rows = data?.items || [];
  const keys = id
    ? Object.keys(rows[0] || {})
    : [
        "family",
        "version_label",
        "native_id",
        "kind",
        "provider",
        "location",
        "discovered_at",
      ];
  return (
    <>
      <div className="bar">
        {id && (
          <button
            onClick={() =>
              go({ id: null, section: "versions", offset: listOffset })
            }
          >
            <ArrowLeft />
            All images
          </button>
        )}
        <p>Read-only · Assigned artifacts only · Local time</p>
        <button onClick={() => go({ ...view })}>
          <RefreshCw />
          Refresh
        </button>
      </div>
      {error ? (
        <p role="alert">{error}</p>
      ) : !data ? (
        <p role="status">Loading inventory…</p>
      ) : (
        <>
          {id && (
            <>
              <Details item={data.artifact} />
              <div className="bar">
                <label>
                  History{" "}
                  <select
                    value={section}
                    onChange={(e) =>
                      go({ id, section: e.target.value, offset: 0 })
                    }
                  >
                    {Object.entries(sections).map(([key, name]) => (
                      <option key={key} value={key}>
                        {name}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            </>
          )}
          {rows.length === 0 ? (
            <article className="card">
              <Layers />
              <h2>
                {id
                  ? "No visible records in this section"
                  : "No images in your scope"}
              </h2>
              <p>
                {id
                  ? "Missing history does not establish a successful check."
                  : "Only assigned PostgreSQL artifacts appear here. Adapter fixtures do not populate inventory."}
              </p>
            </article>
          ) : (
            <div className="card table">
              <table aria-label={id ? sections[section] : "Assigned images"}>
                <thead>
                  <tr>
                    {keys.map((k) => (
                      <th key={k}>{label(k)}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row, index) => (
                    <tr key={offset + index}>
                      {keys.map((k) => {
                        const link =
                          (!id && k === "native_id") ||
                          (k === "native_id" && row.artifact_id !== id) ||
                          (k === "candidate_id" && row[k]);
                        return (
                          <td key={k}>
                            {link ? (
                              <button
                                className="link"
                                onClick={() =>
                                  open(row.artifact_id || row.id || row[k])
                                }
                              >
                                {row[k]}
                              </button>
                            ) : (
                              value(k, row[k])
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(offset > 0 || data.next_offset !== null) && (
            <div className="bar">
              {offset > 0 && (
                <button onClick={() => go({ ...view, offset: offset - 50 })}>
                  Previous
                </button>
              )}
              <p>Page {offset / 50 + 1}</p>
              {data.next_offset !== null && (
                <button
                  onClick={() => go({ ...view, offset: data.next_offset })}
                >
                  Next
                </button>
              )}
            </div>
          )}
        </>
      )}
    </>
  );
}
