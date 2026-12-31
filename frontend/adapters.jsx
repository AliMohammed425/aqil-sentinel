import { useEffect, useState } from "react";
import { CheckCircle2, LockKeyhole, Play, RefreshCw } from "lucide-react";

const scenarios = {
  complete: "Two pages · VM and OCI",
  empty: "Empty discovery",
  interrupted: "Interrupted after page one",
};
const labels = {
  discover: "Discovery",
  scan: "Scanning",
  build: "Build",
  release: "Release",
  deploy: "Deployment",
};

export default function Adapters({ onExpired }) {
  const [info, set] = useState(null);
  const [scenario, choose] = useState("complete");
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);
  const [retry, save] = useState(null);
  const [last, show] = useState(null);
  const [results, setResults] = useState({});
  async function checkFixtures(family) {
    wait(true);
    fail("");
    setResults((old) => ({ ...old, [family]: null }));
    try {
      const result = await request({}, `/${family}/checks`);
      if (result) setResults((old) => ({ ...old, [family]: result.services }));
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  async function request(job, path = job ? "/checks" : "") {
    const response = await fetch("/api/v1/adapters" + path, {
      method: job ? "POST" : "GET",
      cache: "no-store",
      headers: { "X-AQIL": "1", "Content-Type": "application/json" },
      body: JSON.stringify(job),
    });
    if (response.status === 401 || response.status === 403) {
      onExpired();
      return;
    }
    if (!response.ok)
      throw new Error(
        response.status === 429
          ? "Check limit reached. Retry in a minute."
          : "Unable to load the adapter response.",
      );
    return response.json();
  }
  async function refresh() {
    wait(true);
    fail("");
    try {
      set(await request());
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    refresh();
  }, []);
  async function run() {
    const job = retry || { job_id: crypto.randomUUID(), scenario };
    wait(true);
    fail("");
    show(null);
    save(job);
    try {
      const result = await request(job);
      if (!result) return;
      save(null);
      show(result);
      set((prev) => ({
        ...prev,
        jobs: [
          result,
          ...prev.jobs.filter((r) => r.job_id !== result.job_id),
        ].slice(0, 20),
      }));
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <div className="bar">
        <p>Infrastructure adapters · Phase 7</p>
        <button onClick={refresh} disabled={busy}>
          <RefreshCw />
          Refresh
        </button>
      </div>
      <div className="notice">
        Synthetic data only. Checks run locally without cloud credentials or
        inventory changes.
      </div>
      {error && <p role="alert">{error}</p>}
      {info && (
        <>
          <FixturePanel
            title="Private cloud and on-premises"
            description="Check template, image and virtual disk metadata from six local samples. No infrastructure is contacted."
            button="Run private fixture checks"
            busy={busy}
            rows={results.private}
            onCheck={() => checkFixtures("private")}
          />
          <FixturePanel
            title="Public cloud adapters"
            description="Live cloud validation is deferred. Test the eight local service samples."
            button="Run cloud fixture checks"
            busy={busy}
            rows={results.cloud}
            onCheck={() => checkFixtures("cloud")}
          />
          <article className="card">
            <h2>Mock adapter · Contract {info.revision}</h2>
            <div className="bar">
              {Object.entries(info.capabilities).map(([key, enabled]) => (
                <span className="bar" key={key}>
                  {enabled ? (
                    <CheckCircle2 size={16} />
                  ) : (
                    <LockKeyhole size={14} />
                  )}
                  {labels[key]} · {enabled ? "Simulated" : "Locked"}
                </span>
              ))}
            </div>
            <label>
              Discovery scenario
              <select
                disabled={busy}
                value={scenario}
                onChange={(e) => {
                  choose(e.target.value);
                  save(null);
                  show(null);
                  fail("");
                }}
              >
                {Object.entries(scenarios).map(([id, name]) => (
                  <option value={id} key={id}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <div className="bar">
              <button className="primary" disabled={busy} onClick={run}>
                <Play />
                {busy ? "Checking…" : retry ? "Retry check" : "Run mock check"}
              </button>
            </div>
            {last && (
              <p role="status">
                {last.status === "succeeded"
                  ? "Discovery succeeded · " +
                    last.item_count +
                    " synthetic items"
                  : last.error_code === "denied"
                    ? "Discovery denied by policy."
                    : "Discovery failed · Partial results discarded."}
              </p>
            )}
          </article>
          <h2>Your recent mock checks</h2>
          {!info.jobs.length ? (
            <p>No checks recorded.</p>
          ) : (
            <div className="card table">
              <table>
                <thead>
                  <tr>
                    <th>Finished</th>
                    <th>Scenario</th>
                    <th>Outcome</th>
                    <th>Items</th>
                  </tr>
                </thead>
                <tbody>
                  {info.jobs.map((job) => (
                    <tr key={job.job_id}>
                      <td>
                        {new Date(job.finished_at * 1000).toLocaleString()}
                      </td>
                      <td>{scenarios[job.scenario]}</td>
                      <td>{job.status}</td>
                      <td>{job.item_count ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}

function FixturePanel({ title, description, button, busy, rows, onCheck }) {
  return (
    <article className="card">
      <h2>{title}</h2>
      <p>{description}</p>
      <button className="primary" disabled={busy} onClick={onCheck}>
        <Play /> {button}
      </button>
      {rows && (
        <>
          <p role="status">
            {rows.filter((row) => row.passed).length} of {rows.length} fixture
            checks passed
          </p>
          <div className="table">
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Service</th>
                  <th>Image type</th>
                  <th>Fixture result</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.provider + row.kind}>
                    <td>
                      {
                        {
                          vmware: "VMware",
                          openstack: "OpenStack",
                          proxmox: "Proxmox",
                          nutanix: "Nutanix",
                          hyperv: "Hyper-V",
                          registry: "Local OCI registry",
                          aws: "AWS",
                          azure: "Azure",
                          gcp: "GCP",
                          oci: "Oracle Cloud",
                        }[row.provider]
                      }
                    </td>
                    <td>{row.service}</td>
                    <td>{row.kind.toUpperCase()}</td>
                    <td>{row.passed ? "Passed" : "Failed"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </article>
  );
}
