import Head from "next/head";
import { useEffect, useRef, useState } from "react";
import {
  LockKeyhole,
  Plug,
  Layers,
  Boxes,
  LayoutDashboard,
  UsersRound,
  ShieldCheck,
  ScrollText,
  Map,
  LogOut,
  RefreshCw,
  Menu,
} from "lucide-react";
import Exercises from "../exercises";
import Trials from "../scanners";
import Inventory from "../inventory";
import Adapters from "../adapters";
import Gateway from "../gateway";
import Auth, { Brand } from "../auth";
import Users from "../users";
import { groups, phases } from "../navigation";
import { api } from "../api";

const icons = {
  Overview: LayoutDashboard,
  "Image Inventory": Layers,
  "Scan Center": ShieldCheck,
  "MCP Gateway": Plug,
  "Infrastructure Integrations": Boxes,
  "Development Roadmap": Map,
  "Identity & Access": ShieldCheck,
  "Local Users": UsersRound,
  "Audit log": ScrollText,
};
function Overview() {
  const [status, set] = useState({});
  const pending = useRef(null);
  async function refresh() {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    set({});

    const results = await Promise.all(
      ["health", "ready", "version"].map((path) =>
        fetch("/api/v1/" + path, {
          signal: controller.signal,
          cache: "no-store",
        })
          .then(async (r) => {
            const data = await r.json();
            if (
              !r.ok &&
              !(
                path === "ready" &&
                r.status === 503 &&
                data?.status === "not_ready"
              )
            )
              return {};
            return data ?? {};
          })
          .catch(() => ({})),
      ),
    );
    if (controller.signal.aborted) return;
    set({
      health: results[0].status === "ok" ? "Online" : "Unavailable",
      db:
        results[1].status === "ready"
          ? "Ready"
          : results[1].database === "not_configured"
            ? "Not configured"
            : "Not ready",
      version: results[2].version || "Unavailable",
    });
  }
  useEffect(() => {
    refresh();
    return () => pending.current?.abort();
  }, []);
  return (
    <>
      <p>Local service health and database readiness</p>
      <div className="grid">
        {Object.entries({
          health: "API health",
          db: "Database readiness",
          version: "Application version",
        }).map(([k, name]) => (
          <article key={k} className="card">
            <small>{name}</small>
            <h2 id={k}>{status[k] || "Checking…"}</h2>
          </article>
        ))}
      </div>
      <div className="bar">
        <button onClick={refresh}>
          <RefreshCw />
          Refresh status
        </button>
        <a href="/openapi.json">OpenAPI contract</a>
      </div>
      <div className="notice">
        Live cloud validation is deferred. Adapter checks use synthetic data
        only. Infrastructure and security operations are locked.
      </div>
    </>
  );
}

export default function Home() {
  const [me, set] = useState(null),
    [view, go] = useState(["Sign in", 0]),
    [mode, configure] = useState("local"),
    [menu, expand] = useState(false),
    [error, fail] = useState("");
  const [name, phase] = view;
  function navigate(v) {
    go(v);
    expand(false);
    fail("");
  }
  function clear() {
    set(null);
    navigate(["Sign in", 0]);
  }
  async function enter() {
    set(await api("me"));
    navigate(["Overview", 1]);
  }
  useEffect(() => {
    fetch("/api/v1/status")
      .then((r) => r.json())
      .then((r) => configure(r.auth_mode))
      .catch(() => {});
    enter().catch(() => {});
  }, []);
  useEffect(() => {
    if (!me) return;
    let active = true;
    const check = async () => {
      try {
        const user = await api("me");
        if (
          active &&
          (user.username !== me.username ||
            user.role !== me.role ||
            user.kind !== me.kind ||
            JSON.stringify(user.assets) !== JSON.stringify(me.assets))
        )
          clear();
      } catch {
        if (active) clear();
      }
    };
    const end = setTimeout(clear, Math.max(0, me.expires * 1000 - Date.now()));
    const timer = setInterval(check, 15000);
    window.addEventListener("focus", check);
    return () => {
      active = false;
      clearTimeout(end);
      clearInterval(timer);
      window.removeEventListener("focus", check);
    };
  }, [me]);
  async function logout() {
    try {
      await api("logout", {});
      clear();
    } catch {
      fail("Sign out failed. Check your connection and retry.");
    }
  }
  const admin = me?.role === "Admin";
  const adaptersAllowed = admin && me.kind !== "emergency";
  return (
    <>
      <Head>
        <title>AQIL Sentinel · Offline lifecycle</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </Head>
      {name === "Sign in" ? (
        <Auth
          mode={mode}
          enter={enter}
          overview={() => navigate(["Overview", 1])}
        />
      ) : (
        <div className="workspace">
          <aside className={menu ? "open" : ""}>
            <Brand />
            <button
              className="mobile"
              onClick={() => expand(!menu)}
              aria-label="Toggle navigation"
            >
              <Menu />
            </button>
            <nav>
              {Object.entries(groups).map(([section, items]) => (
                <div key={section}>
                  <h3>{section}</h3>
                  {[
                    ...items,
                    ...(admin && section === "Identity"
                      ? [["Audit log", 2]]
                      : []),
                  ].map(([title, n]) => {
                    if (n >= 10 && (!me || me.kind === "emergency")) return null;
                    if (n === 8 && (!me || me.kind === "emergency"))
                      return null;
                    if (n === 5 && !adaptersAllowed) return null;
                    if (title === "Local Users" && !admin) return null;
                    if (title === "MCP Gateway" && !me) return null;
                    const Icon = icons[title] || (n >= 10 ? Layers : LockKeyhole);
                    return (
                      <button
                        key={title}
                        aria-current={title === name ? "page" : undefined}
                        onClick={() => navigate([title, n])}
                      >
                        <Icon />
                        {title}
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>
          </aside>
          <main>
            <header>
              <small>Development workspace · Phases 10–25</small>
              <div className="bar">
                {me && (
                  <span>
                    {me.username} · {me.role}
                  </span>
                )}
                <button onClick={me ? logout : clear}>
                  {me && <LogOut />}
                  {me ? "Sign out" : "Sign in"}
                </button>
              </div>
            </header>
            <section id="content">
              <h1>{name}</h1>
              {error && <p role="alert">{error}</p>}
              {name === "Overview" ? (
                <Overview />
              ) : name === "Development Roadmap" ? (
                <article className="card">
                  {phases.map((p, i) => (
                    <div className="step" key={p}>
                      <span>
                        {String(i).padStart(2, "0")} · {p}
                      </span>
                      <small>
                        {i < 10 ? "Approved" : "Development authorized"}
                      </small>
                    </div>
                  ))}
                </article>
              ) : name === "Identity & Access" ? (
                me ? (
                  <article className="card">
                    <h2>{me.username}</h2>
                    <p>
                      {me.role} · {me.method} · Tenant {me.tenant}
                    </p>
                    <p>Assets: {me.assets.join(", ") || "None"}</p>
                    <p>
                      Session ends{" "}
                      {new Date(me.expires * 1000).toLocaleString()}
                    </p>
                    {admin && (
                      <button onClick={() => navigate(["Local Users", 2])}>
                        Manage users
                      </button>
                    )}
                  </article>
                ) : (
                  <button onClick={clear}>Sign in to view identity</button>
                )
              ) : name === "MCP Gateway" && me ? (
                <Gateway me={me} onExpired={clear} />
              ) : phase >= 10 && me && me.kind !== "emergency" ? (
                <Exercises key={phase} me={me} phase={phase} onExpired={clear} />
              ) : name === "Scan Center" && me && me.kind !== "emergency" ? (
                <Trials onExpired={clear} canRun={admin || me.role === "Analyst"} />
              ) : name === "Image Inventory" &&
                me &&
                me.kind !== "emergency" ? (
                <Inventory onExpired={clear} />
              ) : phase === 5 && adaptersAllowed ? (
                <Adapters onExpired={clear} />
              ) : phase === 2 && admin ? (
                <Users
                  key={name}
                  me={me}
                  mode={mode}
                  onExpired={clear}
                  audit={name === "Audit log"}
                />
              ) : (
                <article className="card">
                  <LockKeyhole />
                  <h2>
                    Phase {phase} · {phases[phase]}
                  </h2>
                  <p>
                    This module is intentionally locked until its phase is
                    approved.
                  </p>
                </article>
              )}
            </section>
            <footer> AQIL Sentinel · Local development only</footer>
          </main>
        </div>
      )}
    </>
  );
}
