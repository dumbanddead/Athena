import { useCallback, useEffect, useMemo, useState } from "react";
import { get, post } from "./api.js";
import { can } from "./util.js";
import { Clock, HELMET, Toasts } from "./ui.jsx";
import {
  ActionLog, Compare, Findings, Overview, Policies, ProductDetail,
  Products, Reports, Scan, Team,
} from "./pages.jsx";

const TITLES = {
  "/": "Command Centre",
  "/products": "Products",
  "/findings": "Findings",
  "/compare": "Portfolio",
  "/scan": "Scan URL",
  "/reports": "Reports",
  "/policies": "Policies",
  "/action-log": "Action Log",
  "/team": "Team",
};

function useRoute() {
  const [path, setPath] = useState(window.location.pathname);
  useEffect(() => {
    const onPop = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const go = useCallback((p) => {
    if (p !== window.location.pathname) window.history.pushState({}, "", p);
    setPath(p);
  }, []);
  return [path, go];
}

function Login({ onOk }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  const [demo, setDemo] = useState(false);

  useEffect(() => {
    get("/api/auth/me").then((r) => setDemo(!!r.data?.demo_mode));
  }, []);

  async function submit(e) {
    e.preventDefault();
    const r = await post("/api/auth/login", { username: user, password: pass });
    if (r.ok) onOk(r.data);
    else setErr(r.data?.error || "Invalid credentials");
  }

  return (
    <div id="login-overlay">
      <form className="login-card" onSubmit={submit}>
        <div className="login-logo">
          <div className="login-logo-icon">{HELMET}</div>
          <div className="login-logo-text">
            <h1>Athena</h1>
            <p>Strategic defence · product security</p>
          </div>
        </div>
        {err && <div className="login-err">{err}</div>}
        <label>Username</label>
        <input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" placeholder="Enter username" />
        <label>Password</label>
        <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="current-password" placeholder="Enter password" />
        <button className="login-submit" type="submit">Sign in</button>
        {demo && <div className="login-demo">Demo credentials — <strong>admin</strong> / <strong>admin</strong></div>}
        <div className="login-firm">Confidential · Security operations</div>
      </form>
    </div>
  );
}

const NAV = [
  { section: "Monitor", items: [
    { to: "/", label: "Overview" },
    { to: "/products", label: "Products" },
    { to: "/findings", label: "Findings", badge: true },
    { to: "/compare", label: "Compare" },
  ]},
  { section: "Assess", items: [
    { to: "/scan", label: "Scan URL" },
    { to: "/reports", label: "Reports" },
  ]},
  { section: "Automation", items: [
    { to: "/policies", label: "Policies" },
    { to: "/action-log", label: "Action Log" },
    { to: "/team", label: "Team", admin: true },
  ]},
];

function active(path, to) {
  if (to === "/") return path === "/";
  return path === to || path.startsWith(to + "/");
}

function Shell({ me, onLogout }) {
  const [path, go] = useRoute();
  const [live, setLive] = useState(false);
  const [stats, setStats] = useState({});
  const [openCount, setOpenCount] = useState(0);
  const [tick, setTick] = useState(0);
  const [toasts, setToasts] = useState([]);
  const role = me.role || "viewer";

  const toast = useCallback((msg, type = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, msg, type }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3000);
  }, []);

  useEffect(() => {
    get("/api/stats").then((r) => r.ok && setStats(r.data));
    get("/api/findings?resolved=false").then((r) => setOpenCount((r.data || []).length));
  }, [tick]);

  useEffect(() => {
    const es = new EventSource("/api/stream");
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (e) => {
      const d = JSON.parse(e.data);
      if (d.type === "stats") setStats(d);
      if (d.type === "finding" || d.type === "product_update") setTick((n) => n + 1);
    };
    return () => es.close();
  }, []);

  const title = useMemo(() => {
    if (path.startsWith("/products/") && path !== "/products") return path.split("/")[2];
    return TITLES[path] || "Athena";
  }, [path]);

  let page;
  const common = { go, role, toast, tick, me: me.user };
  if (path === "/" || path === "") page = <Overview {...common} />;
  else if (path === "/products") page = <Products {...common} />;
  else if (path.startsWith("/products/")) page = <ProductDetail pid={decodeURIComponent(path.split("/")[2])} {...common} />;
  else if (path === "/findings") page = <Findings {...common} />;
  else if (path === "/compare") page = <Compare {...common} />;
  else if (path === "/scan") page = <Scan {...common} />;
  else if (path === "/reports") page = <Reports {...common} />;
  else if (path === "/policies") page = <Policies {...common} />;
  else if (path === "/action-log") page = <ActionLog {...common} />;
  else if (path === "/team") page = <Team {...common} />;
  else page = <Overview {...common} />;

  return (
    <>
      <div className="class-banner">
        <span>Confidential · Security operations</span>
        <span>Athena · Product security monitoring</span>
      </div>
      <div className="workspace">
      <div id="sidebar">
        <div id="brand">
          <div className="logo-row">
            <div className="logo-icon">{HELMET}</div>
            <div>
              <div className="logo-text">Athena</div>
              <div className="logo-sub">Product Security</div>
            </div>
          </div>
        </div>
        <nav>
          {NAV.map((g) => (
            <div key={g.section}>
              <div className="nav-section">{g.section}</div>
              {g.items.filter((i) => !i.admin || can(role, "admin")).map((i) => (
                <a key={i.to} href={i.to} className={active(path, i.to) ? "active" : ""} onClick={(e) => { e.preventDefault(); go(i.to); }}>
                  {i.label}
                  {i.badge && openCount > 0 && <span className="badge-count">{openCount}</span>}
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div id="sidebar-footer">
          <div className="user-pill">
            <div className="user-avatar">{(me.user || "?")[0].toUpperCase()}</div>
            <div>
              <div className="user-name">{me.user}</div>
              <div className="user-role">{role}</div>
            </div>
          </div>
          <button id="btn-logout" type="button" onClick={onLogout}>Sign out</button>
        </div>
      </div>
      <div id="main">
        <div id="topbar">
          <div className="topbar-left"><h2>{title}</h2></div>
          <div className="topbar-right">
            <div className={`live-pill ${live ? "" : "offline"}`}>
              <div className={`live-dot ${live ? "pulse" : ""}`} />
              <span>{live ? "Live" : "Reconnecting"}</span>
            </div>
            <Clock />
          </div>
        </div>
        <div id="ticker">
          <div className="t-item"><span>Products</span><b>{stats.total_products ?? "—"}</b></div>
          <div className="t-sep" />
          <div className="t-item"><span>Open findings</span><b>{stats.open_findings ?? "—"}</b></div>
          <div className="t-sep" />
          <div className="t-item crit"><span>Critical</span><b>{stats.critical_findings ?? "—"}</b></div>
          <div className="t-sep" />
          <div className="t-item"><span>Avg risk</span><b>{(stats.avg_risk_score ?? 0).toFixed?.(1) ?? stats.avg_risk_score ?? "—"}</b></div>
          <div className="t-sep" />
          <div className="t-item ok"><span>Quarantined</span><b>{stats.quarantined ?? "—"}</b></div>
        </div>
        <div id="content">{page}</div>
      </div>
      </div>
      <Toasts items={toasts} />
    </>
  );
}

export function App() {
  const [me, setMe] = useState(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    get("/api/auth/me").then((r) => {
      if (r.ok && r.data?.logged_in) setMe({ user: r.data.user, role: r.data.role, demo_mode: r.data.demo_mode });
      setReady(true);
    }).catch(() => setReady(true));
  }, []);

  async function logout() {
    await post("/api/auth/logout");
    setMe(null);
    window.history.replaceState({}, "", "/login");
  }

  if (!ready) return null;
  if (!me) return <Login onOk={(d) => { setMe({ user: d.user, role: d.role, demo_mode: d.demo_mode }); window.history.replaceState({}, "", "/"); }} />;
  return <Shell me={me} onLogout={logout} />;
}
