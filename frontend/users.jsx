import { useEffect, useState } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { api, Field } from "./api";
const assets = (value) =>
  value
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
const labels = {
  disable: "Disable account",
  reset: "Reset enrollment",
  scope: "Edit scope",
  revoke: "Revoke sessions",
  create: "Create user",
};
export default function Users({ me, audit, onExpired, mode }) {
  const [rows, set] = useState([]),
    [error, fail] = useState(""),
    [task, edit] = useState(null),
    [busy, wait] = useState(false),
    [token, show] = useState(""),
    [notice, tell] = useState("");
  function report(e) {
    if (e.status === 401) onExpired();
    else fail(e.message);
  }
  async function load() {
    try {
      fail("");
      set(await api(audit ? "audit" : "users"));
    } catch (e) {
      report(e);
    }
  }
  useEffect(() => {
    load();
  }, []);
  function open(action, row) {
    tell("");
    fail("");
    show("");
    edit({ action, row });
  }
  async function submit(e) {
    e.preventDefault();
    const form = Object.fromEntries(new FormData(e.currentTarget));
    const { action, row } = task;
    wait(true);
    fail("");
    try {
      const payload =
        action === "create"
          ? {
              ...form,
              expires: form.expires
                ? Math.floor(new Date(form.expires).getTime() / 1000)
                : null,
              assets: assets(form.assets),
            }
          : { action, assets: assets(form.assets || "") };
      const res = await api(
        row ? "users/" + encodeURIComponent(row.username) : "users",
        payload,
      );
      edit(null);
      show(res.enrollment_token || "");
      tell("Saved changes for " + (row?.username || form.username) + ".");
      await load();
    } catch (e) {
      report(e);
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <div className="bar">
        <p>
          {audit
            ? "Latest verified identity events"
            : "Manage local accounts and federated identities."}
        </p>
        <button onClick={load}>
          <RefreshCw />
          Refresh
        </button>
        {!audit && mode !== "sso" && me.kind !== "emergency" && (
          <button className="primary" onClick={() => open("create")}>
            <Plus />
            Create user
          </button>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      {notice && (
        <div className="notice" role="status">
          {notice}
          {token && (
            <>
              <p>
                One-time enrollment password · save privately before dismissing.
              </p>
              <code>{token}</code>
            </>
          )}
          <button
            onClick={() => {
              tell("");
              show("");
            }}
          >
            Dismiss
          </button>
        </div>
      )}
      {task && (
        <form
          method="post"
          className="card edit"
          key={task.action + task.row?.username}
          onSubmit={submit}
        >
          <h2>
            {labels[task.action]} {task.row?.username}
          </h2>
          {task.action === "create" ? (
            <>
              <Field
                label="Username"
                name="username"
                pattern="[a-z][a-z0-9_\-]{2,47}"
                title="3–48 lowercase letters, numbers, underscores or hyphens, starting with a letter"
              />
              <Field label="Email" name="email" type="email" />
              <label>
                Role
                <select name="role">
                  <option>Auditor</option>
                  <option>Analyst</option>
                  <option>Admin</option>
                </select>
              </label>
              <Field
                label="Expires · optional"
                name="expires"
                type="datetime-local"
                required={false}
              />
            </>
          ) : (
            <p>
              This will end all sessions for this account.{" "}
              {task.action === "disable"
                ? "There is no automated reactivation."
                : task.action === "reset"
                  ? "The existing password and MFA will be removed."
                  : ""}
            </p>
          )}
          {["scope", "create"].includes(task.action) && (
            <Field
              label="Asset IDs · comma separated"
              name="assets"
              required={false}
              defaultValue={
                task.row ? JSON.parse(task.row.assets).join(", ") : ""
              }
              placeholder="No asset access"
            />
          )}
          <div className="bar">
            <button className="primary" disabled={busy}>
              {task.action === "create" ? "Save user" : "Confirm"}
            </button>
            <button type="button" disabled={busy} onClick={() => edit(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}
      <div className="table card">
        <table>
          <thead>
            <tr>
              {(audit
                ? ["Time", "Actor", "Event", "Target"]
                : ["Account", "Role", "Status", "Assets", "Actions"]
              ).map((v) => (
                <th key={v}>{v}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) =>
              audit ? (
                <tr key={r.nonce}>
                  <td>{new Date(r.at * 1000).toLocaleString()}</td>
                  <td>{r.actor}</td>
                  <td>{r.action}</td>
                  <td>{r.target || "—"}</td>
                </tr>
              ) : (
                <tr key={r.username}>
                  <td>
                    <strong>{r.username}</strong>
                    <small>{r.email}</small>
                  </td>
                  <td>{r.role}</td>
                  <td>
                    {r.expires && r.expires <= Date.now() / 1000
                      ? "expired"
                      : r.state}
                  </td>
                  <td>{JSON.parse(r.assets).join(", ") || "None"}</td>
                  <td>
                    {r.username === me.username ? (
                      "You"
                    ) : r.state === "disabled" ? (
                      "—"
                    ) : (
                      <div className="bar">
                        {["scope", "revoke", "reset", "disable"]
                          .filter(
                            (a) =>
                              !(
                                a === "reset" &&
                                (r.kind !== "local" || mode === "sso")
                              ) &&
                              !(a === "scope" && r.kind === "emergency") &&
                              (me.kind !== "emergency" ||
                                (r.role !== "Admin" &&
                                  ["revoke", "disable"].includes(a))),
                          )
                          .map((a) => (
                            <button
                              key={a}
                              disabled={busy}
                              onClick={() => open(a, r)}
                            >
                              {labels[a]}
                            </button>
                          ))}
                      </div>
                    )}
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
