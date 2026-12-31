import { useEffect, useState } from "react";
import { Plug, ShieldCheck } from "lucide-react";
import { Field } from "./api";

export default function Gateway({ me, onExpired }) {
  const [catalog, set] = useState({ profiles: [], servers: [] });
  const [error, fail] = useState(""),
    [message, tell] = useState(""),
    [busy, wait] = useState(false),
    [token, save] = useState(null);
  const admin = me.role === "Admin" && me.kind !== "emergency";
  const available = catalog.profiles.filter(
    (p) => !catalog.servers.some((s) => s.profile === p.profile),
  );
  async function request(path, body, method = "POST") {
    const response = await fetch("/api/v1/mcp/" + path, {
      method: body ? method : "GET",
      headers: { "Content-Type": "application/json", "X-AQIL": "1" },
      body: JSON.stringify(body),
    });
    if (response.status === 401) {
      onExpired();
      throw new Error("Session expired.");
    }
    if (!response.ok)
      throw new Error(
        {
          403: "Policy denied this request.",
          409: "Name or profile already registered.",
          422: "Check the name, role and limits.",
          429: "Request limit reached. Retry in a minute.",
          502: "Transport or tool validation failed.",
        }[response.status] || "Gateway unavailable.",
      );
    return response.json();
  }
  async function refresh() {
    set(await request("servers"));
  }
  useEffect(() => {
    if (admin) refresh().catch((e) => fail(e.message));
  }, []);
  async function run(action) {
    wait(true);
    fail("");
    tell("");
    save(null);
    try {
      await action();
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  function register(e) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    run(async () => {
      await request("servers", {
        name: form.get("name"),
        profile: form.get("profile"),
        roles: form.getAll("roles"),
        timeout_s: Number(form.get("timeout")),
        rpm: Number(form.get("rpm")),
      });
      await refresh();
      tell("Registered disabled. Review the target before enabling it.");
    });
  }
  function command(s, action) {
    run(async () => {
      const path = "servers/" + s.name;
      if (action === "remove") {
        await request(path, {}, "DELETE");
        await refresh();
      } else if (action === "toggle") {
        await request(path, { enabled: !s.enabled }, "PUT");
        await refresh();
      } else {
        const response = await request(path + "/" + action, {});
        tell(
          s.name +
            " · " +
            (response.status || "Discovered: " + response.tools.join(", ")),
        );
      }
    });
  }
  function grant(e) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => save(await request("grants", body)));
  }
  const assets = me.assets.filter((s) =>
    /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(s),
  );
  return (
    <>
      <p>Read-only access · Privileged operations disabled</p>
      {error && <p role="alert">{error}</p>}
      {message && (
        <div className="notice" role="status">
          {message}
        </div>
      )}
      {admin && (
        <>
          <h2>Server registry</h2>
          {!catalog.servers.length && <p>No servers registered.</p>}
          {catalog.servers.map((s) => {
            const target = catalog.profiles.find(
              (p) => p.profile === s.profile,
            );
            return (
              <article key={s.name} className="card">
                <div className="bar">
                  <Plug />
                  <strong>{s.name}</strong>
                  <small>
                    {!s.approved
                      ? "Policy changed"
                      : s.enabled
                        ? "Enabled"
                        : "Disabled"}
                  </small>
                </div>
                <p>
                  {s.approved ? target?.endpoint : "Unavailable"} ·{" "}
                  {s.roles.join(", ")} · {s.rpm}/min · {s.timeout_s}s
                </p>
                <div className="bar">
                  <button
                    disabled={busy || (!s.enabled && !s.approved)}
                    onClick={() => command(s, "toggle")}
                  >
                    {s.enabled ? "Disable" : "Enable"}
                  </button>
                  {!s.enabled && (
                    <button
                      disabled={busy}
                      onClick={() => {
                        if (
                          window.confirm(
                            "Remove disabled server " +
                              s.name +
                              " from the registry?",
                          )
                        )
                          command(s, "remove");
                      }}
                    >
                      Remove
                    </button>
                  )}
                  {s.approved && s.enabled && s.roles.includes(me.role) && (
                    <>
                      <button
                        disabled={busy}
                        onClick={() => command(s, "discover")}
                      >
                        Discover tools
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => command(s, "status")}
                      >
                        Check status
                      </button>
                    </>
                  )}
                </div>
              </article>
            );
          })}
          {available.length > 0 && (
            <form className="card" onSubmit={register}>
              <h2>Register server</h2>
              <div className="grid">
                <Field
                  name="name"
                  label="Server name"
                  pattern="[a-z][a-z0-9_\-]{1,47}"
                  placeholder="local-diagnostic"
                />
                <label>
                  Approved target
                  <select name="profile">
                    {available.map((p) => (
                      <option key={p.profile} value={p.profile}>
                        {p.profile} · {p.transport} · {p.scope} · {p.endpoint}
                      </option>
                    ))}
                  </select>
                </label>
                <Field
                  label="Timeout in seconds"
                  name="timeout"
                  type="number"
                  min="1"
                  max="15"
                  defaultValue="5"
                />
                <Field
                  label="Requests per minute"
                  name="rpm"
                  type="number"
                  min="1"
                  max="60"
                  defaultValue="10"
                />
              </div>
              <p>Allowed tool: status · Public status only · No arguments</p>
              <div className="bar">
                {["Admin", "Analyst", "Auditor"].map((role) => (
                  <label className="bar" key={role}>
                    <input
                      type="checkbox"
                      name="roles"
                      defaultChecked={role === "Admin"}
                      value={role}
                    />
                    {role}
                  </label>
                ))}
              </div>
              <button className="primary" disabled={busy}>
                Register disabled
              </button>
            </form>
          )}
        </>
      )}
      <h2>Inbound access</h2>
      {assets.length && me.kind !== "emergency" ? (
        <form className="card" onSubmit={grant}>
          <label>
            Assigned artifact
            <select name="artifact">
              {assets.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          </label>
          <label>
            Read-only tool
            <select name="tool">
              {["inventory.get", "cat.list", "cve.list", "evidence.list"].map(
                (t) => (
                  <option key={t}>{t}</option>
                ),
              )}
            </select>
          </label>
          <button disabled={busy}>
            <ShieldCheck />
            Issue limited token
          </button>
          {token && (
            <div>
              Keep private. Expires at{" "}
              {new Date(token.expires * 1000).toLocaleTimeString()} or on
              sign-out.<code>{token.token}</code>
              <button type="button" onClick={() => save(null)}>
                Hide token
              </button>
            </div>
          )}
        </form>
      ) : (
        <p>No eligible artifacts assigned to this account.</p>
      )}
    </>
  );
}
