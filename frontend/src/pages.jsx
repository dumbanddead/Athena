import { useEffect, useState } from "react";
import { del, get, post } from "./api.js";
import { can, policyActions, relTime, riskColor, round1, SEV_ORDER } from "./util.js";
import {
  Badge, CveLink, Empty, EnvBadge, FindingMeta, Modal, RiskBar,
  Sparkline, StatusBadge, Trend,
} from "./ui.jsx";

export function Overview({ go, role, toast, tick }) {
  const [stats, setStats] = useState(null);
  const [products, setProducts] = useState([]);
  const [findings, setFindings] = useState([]);
  const [ti, setTi] = useState({});

  useEffect(() => {
    Promise.all([
      get("/api/stats"), get("/api/products"), get("/api/findings?resolved=false"), get("/api/threat-intel/status"),
    ]).then(([s, p, f, t]) => {
      setStats(s.data || {});
      setProducts(p.data?.items || []);
      setFindings(f.data || []);
      setTi(t.data || {});
    });
  }, [tick]);

  const crit = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;
  const quar = products.filter((p) => p.quarantined).length;
  const top = [...products].sort((a, b) => b.risk_score - a.risk_score).slice(0, 6);

  async function syncIntel() {
    const r = await post("/api/threat-intel/sync");
    toast(r.ok ? "NVD sync started — this takes a minute or two" : r.data?.error || "Sync failed", r.ok ? "ok" : "err");
  }

  if (!stats) return <Empty>Loading command centre…</Empty>;

  return (
    <>
      <div className="kpi-row">
        <div className={`kpi rainbow-trace ${crit ? "crit" : "ok"}`}><div className="kpi-label">Critical</div><div className="kpi-value">{crit}</div><div className="kpi-sub">Open critical findings</div></div>
        <div className={`kpi rainbow-trace ${high ? "high" : "ok"}`}><div className="kpi-label">High Severity</div><div className="kpi-value">{high}</div><div className="kpi-sub">Open high findings</div></div>
        <div className="kpi rainbow-trace accent"><div className="kpi-label">Products</div><div className="kpi-value">{products.length}</div><div className="kpi-sub">Monitored products</div></div>
        <div className={`kpi rainbow-trace ${quar ? "crit" : "ok"}`}><div className="kpi-label">Quarantined</div><div className="kpi-value">{quar}</div><div className="kpi-sub">Access suspended</div></div>
        <div className="kpi rainbow-trace purple"><div className="kpi-label">Total Findings</div><div className="kpi-value">{stats.total_findings || 0}</div><div className="kpi-sub">All time</div></div>
      </div>
      <div className="panels-row panels-2col" style={{ marginBottom: 16 }}>
        <div className="panel rainbow-trace">
          <div className="panel-head"><h3>Products by Risk</h3><span className="count-badge">{products.length}</span></div>
          <div className="tbl-wrap"><table>
            <thead><tr><th>Product</th><th>Env</th><th>Risk Score</th><th>Status</th></tr></thead>
            <tbody>
              {top.length ? top.map((p) => (
                <tr key={p.product_id} className="click-row" onClick={() => go(`/products/${p.product_id}`)}>
                  <td><div style={{ fontWeight: 600 }}>{p.name}</div><span className="pid">{p.product_id}</span></td>
                  <td><EnvBadge env={p.environment} /></td>
                  <td><RiskBar score={p.risk_score} /></td>
                  <td><StatusBadge p={p} /></td>
                </tr>
              )) : <tr><td colSpan={4}><Empty>No products registered</Empty></td></tr>}
            </tbody>
          </table></div>
        </div>
        <div className="panel rainbow-trace">
          <div className="panel-head"><h3>Recent Findings</h3><span className="count-badge">{findings.length}</span></div>
          <div className="tbl-wrap"><table>
            <thead><tr><th>Product</th><th>Severity</th><th>Summary</th></tr></thead>
            <tbody>
              {findings.slice(0, 8).map((f) => (
                <tr key={f.id}>
                  <td className="muted">{f.product_id}</td>
                  <td><Badge kind={f.severity}>{f.severity}</Badge></td>
                  <td className="ellipsis">{f.title}</td>
                </tr>
              ))}
              {!findings.length && <tr><td colSpan={3}><Empty>No open findings</Empty></td></tr>}
            </tbody>
          </table></div>
        </div>
      </div>
      <div className="panel rainbow-trace">
        <div className="panel-head">
          <h3>Threat Intel</h3>
          <button className={`btn btn-sm ${ti.running ? "btn-ghost" : "btn-primary"}`} disabled={ti.running || !can(role, "operator")} onClick={syncIntel}>
            {ti.running ? "Syncing…" : "Sync from NVD"}
          </button>
        </div>
        <div className="pad" style={{ display: "flex", gap: 28, flexWrap: "wrap", fontSize: 12.5 }}>
          <div><span className="muted">Cached CVEs:</span> <strong>{ti.cached_cves ?? "—"}</strong></div>
          <div><span className="muted">Actively exploited (KEV):</span> <strong style={{ color: "var(--crit)" }}>{ti.cached_kev || 0}</strong></div>
          <div><span className="muted">Last synced:</span> {ti.last_synced ? relTime(ti.last_synced) : "never"}</div>
          <div className="muted" style={{ flex: 1, minWidth: 200 }}>Pulls live CVE data from NVD to enrich findings without a CVSS score, and cross-references CISA KEV for CVEs under active attack.</div>
        </div>
      </div>
    </>
  );
}

export function Products({ go, role, toast, tick }) {
  const [products, setProducts] = useState([]);
  const [modal, setModal] = useState(false);
  useEffect(() => { get("/api/products").then((r) => setProducts(r.data?.items || [])); }, [tick]);

  async function quarantine(pid, on) {
    const r = await post(`/api/products/${pid}/${on ? "quarantine" : "unquarantine"}`);
    toast(r.ok ? `${on ? "Quarantined" : "Released"} ${pid}` : "Action failed", r.ok ? "ok" : "err");
    if (r.ok) get("/api/products").then((x) => setProducts(x.data?.items || []));
  }
  async function remove(pid) {
    if (!confirm(`Delete product "${pid}" and all its findings?`)) return;
    const r = await del(`/api/products/${pid}`);
    toast(r.ok ? "Product deleted" : "Delete failed", r.ok ? "ok" : "err");
    if (r.ok) setProducts((ps) => ps.filter((p) => p.product_id !== pid));
  }

  return (
    <>
      <div className="row-end">
        <button className="btn btn-primary" disabled={!can(role, "operator")} onClick={() => setModal(true)}>+ Add Product</button>
      </div>
      <div className="panel">
        <div className="panel-head"><h3>All Products</h3><span className="count-badge">{products.length}</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>Product</th><th>Language</th><th>Environment</th><th>Risk Score</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            {products.length ? products.map((p) => (
              <tr key={p.product_id}>
                <td className="click-row" onClick={() => go(`/products/${p.product_id}`)}>
                  <div style={{ fontWeight: 600 }}>{p.name} <span className="a-accent">→</span></div>
                  <span className="pid">{p.product_id}</span>
                  {p.repo_url && <div className="muted">{p.repo_url}</div>}
                </td>
                <td className="muted">{p.language || "—"}</td>
                <td><EnvBadge env={p.environment} /></td>
                <td><RiskBar score={p.risk_score} /></td>
                <td><StatusBadge p={p} /></td>
                <td className="nowrap">
                  <button className="btn btn-xs btn-ghost" onClick={() => go(`/products/${p.product_id}`)}>Dashboard</button>{" "}
                  {p.quarantined
                    ? <button className="btn btn-xs btn-ghost" disabled={!can(role, "operator")} onClick={() => quarantine(p.product_id, false)}>Unquarantine</button>
                    : <button className="btn btn-xs btn-warn" disabled={!can(role, "operator")} onClick={() => quarantine(p.product_id, true)}>Quarantine</button>}{" "}
                  <button className="btn btn-xs btn-danger" disabled={!can(role, "admin")} onClick={() => remove(p.product_id)}>Delete</button>
                </td>
              </tr>
            )) : <tr><td colSpan={6}><Empty>No products yet. Add one to start monitoring.</Empty></td></tr>}
          </tbody>
        </table></div>
      </div>
      {modal && <AddProductModal onClose={() => setModal(false)} toast={toast} onAdded={(p) => { setProducts((x) => [...x, p]); setModal(false); }} />}
    </>
  );
}

function AddProductModal({ onClose, toast, onAdded }) {
  const [form, setForm] = useState({ product_id: "", name: "", language: "python", environment: "prod", repo_url: "" });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  async function submit() {
    if (!form.product_id || !form.name) { toast("Product ID and name are required", "err"); return; }
    const r = await post("/api/products", form);
    if (r.ok) { toast("Product registered", "ok"); onAdded(r.data.product); }
    else toast(r.data?.error || "Registration failed", "err");
  }
  return (
    <Modal title="Register New Product" onClose={onClose} footer={<>
      <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
      <button className="btn btn-primary" onClick={submit}>Register Product</button>
    </>}>
      <div className="modal-field"><label>Product ID</label><input value={form.product_id} onChange={set("product_id")} placeholder="my-service" /></div>
      <div className="modal-field"><label>Display Name</label><input value={form.name} onChange={set("name")} placeholder="My Service" /></div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
        <div className="modal-field"><label>Language</label>
          <select value={form.language} onChange={set("language")}>{["python","typescript","javascript","go","java","rust"].map((l) => <option key={l}>{l}</option>)}</select>
        </div>
        <div className="modal-field"><label>Environment</label>
          <select value={form.environment} onChange={set("environment")}>{["prod","staging","dev"].map((l) => <option key={l}>{l}</option>)}</select>
        </div>
      </div>
      <div className="modal-field"><label>Repository URL</label><input value={form.repo_url} onChange={set("repo_url")} placeholder="https://github.com/org/repo" /></div>
    </Modal>
  );
}

export function ProductDetail({ pid, go, role, toast, tick }) {
  const [d, setD] = useState(null);
  const [findings, setFindings] = useState([]);
  const [history, setHistory] = useState([]);
  const [err, setErr] = useState(null);
  const [why, setWhy] = useState(null);

  async function load() {
    const r = await get(`/api/products/${encodeURIComponent(pid)}`);
    if (!r.ok) { setErr(pid); return; }
    setD(r.data);
    const [f, h] = await Promise.all([
      get(`/api/findings?product_id=${encodeURIComponent(pid)}&resolved=false`),
      get(`/api/products/${encodeURIComponent(pid)}/history`),
    ]);
    setFindings(f.data || []);
    setHistory(h.data || []);
  }
  useEffect(() => { load(); }, [pid, tick]);

  if (err) return <Empty>Could not load {err}. <button className="btn btn-ghost" onClick={() => go("/products")}>Back</button></Empty>;
  if (!d) return <Empty>Loading…</Empty>;

  const p = d.product;
  const total = d.risk_breakdown.total;
  const band = total >= 75 ? "crit" : total >= 50 ? "high" : total >= 25 ? "med" : "ok";
  const ringColor = { crit: "var(--crit)", high: "var(--high)", med: "var(--med)", ok: "var(--ok)" }[band];
  const SEG = { dependency: "var(--crit)", sast: "var(--purple)", secret: "var(--high)", auth: "var(--med)" };
  const sorted = SEV_ORDER.flatMap((s) => findings.filter((f) => f.severity === s));
  const histScores = history.map((h) => h.risk_score);

  async function resolve(id) {
    const r = await post(`/api/findings/${id}/resolve`);
    toast(r.ok ? "Finding resolved" : "Failed", r.ok ? "ok" : "err");
    if (r.ok) load();
  }
  async function quarantine(on) {
    const r = await post(`/api/products/${pid}/${on ? "quarantine" : "unquarantine"}`);
    toast(r.ok ? (on ? "Quarantined" : "Released") : "Failed", r.ok ? "ok" : "err");
    if (r.ok) load();
  }
  async function remove() {
    if (!confirm(`Delete product "${pid}"?`)) return;
    const r = await del(`/api/products/${pid}`);
    if (r.ok) go("/products");
    toast(r.ok ? "Deleted" : "Failed", r.ok ? "ok" : "err");
  }
  async function showWhy(id) {
    const r = await get(`/api/findings/${id}/policies`);
    setWhy(r.data || []);
  }

  return (
    <>
      <button className="pd-back" onClick={() => go("/products")}>← All Products</button>
      <div className="pd-hero">
        <div className="pd-ring" style={{ background: `conic-gradient(${ringColor} ${total * 3.6}deg, var(--border) 0deg)` }}>
          <div className="pd-ring-inner">
            <div className="pd-ring-num" style={{ color: ringColor }}>{total}</div>
            <div className="pd-ring-lbl">Risk</div>
          </div>
        </div>
        <div className="pd-title">
          <h2>{p.name}</h2>
          <span className="pid">{p.product_id}</span>
          <div className="pd-badges">
            <EnvBadge env={p.environment} />
            <StatusBadge p={p} />
            {SEV_ORDER.map((s) => <Badge key={s} kind={s}>{d.findings_by_severity[s] || 0} {s}</Badge>)}
          </div>
        </div>
        <div className="pd-actions">
          {p.quarantined
            ? <button className="btn btn-ghost" disabled={!can(role, "operator")} onClick={() => quarantine(false)}>Unquarantine</button>
            : <button className="btn btn-warn" disabled={!can(role, "operator")} onClick={() => quarantine(true)}>Quarantine</button>}
          <a className="btn btn-ghost" href={`/api/report?product_id=${encodeURIComponent(pid)}&download=1`}>Download Report</a>
          <button className="btn btn-danger" disabled={!can(role, "admin")} onClick={remove}>Delete Product</button>
        </div>
      </div>
      {history.length >= 2 && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-head"><h3>Risk Trend</h3><span className="count-badge">{history.length} recorded scans</span></div>
          <div className="pad" style={{ display: "flex", alignItems: "center", gap: 22 }}>
            <div style={{ flex: 1 }}><Sparkline history={history} width={640} height={56} /></div>
            <div style={{ display: "flex", gap: 22, fontSize: 12 }}>
              <div><div className="muted">Low</div><b>{Math.min(...histScores)}</b></div>
              <div><div className="muted">High</div><b>{Math.max(...histScores)}</b></div>
              <div><div className="muted">Change</div><Trend trend={round1(histScores.at(-1) - histScores[0])} /></div>
            </div>
          </div>
        </div>
      )}
      <div className="panels-row panels-2col" style={{ marginBottom: 16 }}>
        <div className="panel">
          <div className="panel-head"><h3>Risk Breakdown</h3></div>
          <div className="pd-breakdown">
            {d.risk_breakdown.components.map((c) => (
              <div className="pd-seg-row" key={c.key}>
                <div className="pd-seg-label">{c.label}</div>
                <div className="pd-seg-track"><div className="pd-seg-fill" style={{ width: `${Math.min(100, c.value / c.cap * 100)}%`, background: SEG[c.key] }} /></div>
                <div className="pd-seg-val"><b>{c.value}</b> / {c.cap}</div>
              </div>
            ))}
          </div>
        </div>
        <div className="panel">
          <div className="panel-head"><h3>Recent Activity</h3><span className="count-badge">{d.recent_actions.length}</span></div>
          <div className="pd-timeline">
            {d.recent_actions.length ? d.recent_actions.map((a, i) => (
              <div className="pd-tl-item" key={i}>
                <div className={`pd-tl-dot ${String(a.action_type).endsWith("_stub") ? "stub" : ""}`} />
                <div className="pd-tl-body">
                  <div className="pd-tl-action">{a.action_type.replace(/_/g, " ")}</div>
                  <div className="pd-tl-detail">{a.detail || ""}</div>
                </div>
                <div className="pd-tl-time">{relTime(a.created_at)}</div>
              </div>
            )) : <Empty>No actions recorded for this product yet</Empty>}
          </div>
        </div>
      </div>
      <div className="panel">
        <div className="panel-head"><h3>Findings for this product</h3><span className="count-badge">{findings.length} open</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>Severity</th><th>Source</th><th>CVSS</th><th>Identifier</th><th>Title</th><th>Age</th><th /></tr></thead>
          <tbody>
            {sorted.length ? sorted.map((f) => (
              <tr key={f.id}>
                <td><Badge kind={f.severity}>{f.severity}</Badge></td>
                <td><Badge kind={f.source}>{f.source}</Badge></td>
                <td>{f.cvss || "—"}</td>
                <td><CveLink id={f.cve_id} /></td>
                <FindingMeta f={f} />
                <td className="muted nowrap">{relTime(f.created_at)}</td>
                <td className="nowrap">
                  <button className="btn btn-xs btn-ghost" disabled={!can(role, "operator")} onClick={() => resolve(f.id)}>Resolve</button>{" "}
                  <button className="btn btn-xs btn-ghost" onClick={() => showWhy(f.id)}>Why?</button>
                </td>
              </tr>
            )) : <tr><td colSpan={7}><Empty>No open findings for this product</Empty></td></tr>}
          </tbody>
        </table></div>
      </div>
      {why && (
        <Modal title="Matching Policies" onClose={() => setWhy(null)} footer={<button className="btn btn-ghost" onClick={() => setWhy(null)}>Close</button>}>
          {why.length ? why.map((pol) => (
            <div key={pol.id || pol.name} className="hint-box" style={{ marginBottom: 8 }}>
              <div style={{ fontWeight: 600, color: "var(--text)" }}>{pol.name}</div>
              <div className="a-accent" style={{ marginTop: 4 }}>→ {policyActions(pol)}</div>
            </div>
          )) : <p className="muted">No enabled policy currently matches this finding.</p>}
        </Modal>
      )}
    </>
  );
}

export function Findings({ role, toast, tick }) {
  const [findings, setFindings] = useState([]);
  const [why, setWhy] = useState(null);
  useEffect(() => { get("/api/findings?resolved=false").then((r) => setFindings(r.data || [])); }, [tick]);
  const sorted = SEV_ORDER.flatMap((s) => findings.filter((f) => f.severity === s));

  async function resolve(id) {
    const r = await post(`/api/findings/${id}/resolve`);
    toast(r.ok ? "Finding resolved" : "Failed", r.ok ? "ok" : "err");
    if (r.ok) setFindings((fs) => fs.filter((f) => f.id !== id));
  }
  async function triage(id) {
    const r = await post(`/api/findings/${id}/triage`);
    if (r.ok) {
      toast("AI triage complete", "ok");
      setFindings((fs) => fs.map((f) => f.id === id ? { ...f, ai_summary: r.data.ai_summary } : f));
    } else toast(r.data?.error || "AI triage failed", "err");
  }
  async function showWhy(id) {
    const r = await get(`/api/findings/${id}/policies`);
    setWhy(r.data || []);
  }

  return (
    <>
      <div className="panel">
        <div className="panel-head"><h3>Open Findings</h3><span className="count-badge">{findings.length} open</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>Severity</th><th>Source</th><th>Product</th><th>CVSS</th><th>Identifier</th><th>Title</th><th>Location</th><th>Age</th><th /></tr></thead>
          <tbody>
            {sorted.length ? sorted.map((f) => (
              <tr key={f.id}>
                <td><Badge kind={f.severity}>{f.severity}</Badge></td>
                <td><Badge kind={f.source}>{f.source}</Badge></td>
                <td><span className="pid">{f.product_id}</span></td>
                <td style={{ color: riskColor((f.cvss || 0) * 10), fontWeight: 600 }}>{f.cvss || "—"}</td>
                <td><CveLink id={f.cve_id} /></td>
                <FindingMeta f={f} />
                <td className="mono muted">{f.file_path ? f.file_path + (f.line_num ? ":" + f.line_num : "") : "—"}</td>
                <td className="muted nowrap">{relTime(f.created_at)}</td>
                <td className="nowrap">
                  <button className="btn btn-xs btn-ghost" disabled={!can(role, "operator")} onClick={() => resolve(f.id)}>Resolve</button>{" "}
                  <button className="btn btn-xs btn-ghost" onClick={() => showWhy(f.id)}>Why?</button>{" "}
                  {!f.ai_summary && <button className="btn btn-xs btn-ghost" disabled={!can(role, "operator")} onClick={() => triage(f.id)}>AI Assess</button>}
                </td>
              </tr>
            )) : <tr><td colSpan={9}><Empty>No open findings — all clear</Empty></td></tr>}
          </tbody>
        </table></div>
      </div>
      {why && (
        <Modal title="Matching Policies" onClose={() => setWhy(null)} footer={<button className="btn btn-ghost" onClick={() => setWhy(null)}>Close</button>}>
          {why.length ? why.map((pol) => (
            <div key={pol.id || pol.name} className="hint-box" style={{ marginBottom: 8 }}>
              <div style={{ fontWeight: 600, color: "var(--text)" }}>{pol.name}</div>
              <div className="a-accent" style={{ marginTop: 4 }}>→ {policyActions(pol)}</div>
            </div>
          )) : <p className="muted">No enabled policy currently matches this finding.</p>}
        </Modal>
      )}
    </>
  );
}

export function Scan({ go, role, toast }) {
  const [url, setUrl] = useState("");
  const [env, setEnv] = useState("prod");
  const [allow, setAllow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [err, setErr] = useState(null);

  async function run() {
    if (!url.trim()) { toast("Enter a URL to scan", "err"); return; }
    setBusy(true); setErr(null); setResult(null);
    const r = await post("/api/scan", { url: url.trim(), environment: env, allow_internal: allow });
    setBusy(false);
    if (!r.ok) { setErr(r.data?.error || "Scan failed"); toast(r.data?.error || "Scan failed", "err"); return; }
    toast(`Scan complete — ${r.data.findings_total} finding(s)`, "ok");
    setResult(r.data);
  }

  const i = result?.info || {};
  const tls = i.tls || {};

  return (
    <>
      <div className="panel" style={{ maxWidth: 760, marginBottom: 16 }}>
        <div className="panel-head"><h3>Scan a URL</h3></div>
        <div className="pad">
          <div className="field-row">
            <div className="grow"><label className="field">Target URL</label>
              <input className="ctl" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" /></div>
            <div style={{ width: 130 }}><label className="field">Environment</label>
              <select className="ctl" value={env} onChange={(e) => setEnv(e.target.value)}><option>prod</option><option>staging</option><option>dev</option></select></div>
            <button className="btn btn-primary" disabled={busy || !can(role, "operator")} onClick={run}>{busy ? "Scanning…" : "Run Scan"}</button>
          </div>
          <label className="check"><input type="checkbox" checked={allow} onChange={(e) => setAllow(e.target.checked)} /> Target is on my own network (localhost / private IP)</label>
          <p className="muted" style={{ marginTop: 10 }}>Passive assessment only — headers, TLS, cookies, well-known paths. No fuzzing. <strong style={{ color: "var(--text2)" }}>Only scan sites you own or are authorised to test.</strong></p>
        </div>
      </div>
      {busy && <div className="panel" style={{ maxWidth: 760 }}><div className="pad muted" style={{ textAlign: "center" }}>Running passive checks against {url} — this takes up to a minute.</div></div>}
      {err && <div className="panel" style={{ maxWidth: 760 }}><div className="pad" style={{ color: "var(--crit)" }}>{err}</div></div>}
      {result && (
        <>
          <div className="kpi-row" style={{ maxWidth: 760 }}>
            <div className={`kpi ${result.risk_score >= 50 ? "crit" : result.risk_score >= 25 ? "med" : "ok"}`}><div className="kpi-label">Risk Score</div><div className="kpi-value">{result.risk_score}</div><div className="kpi-sub">of 100</div></div>
            <div className="kpi accent"><div className="kpi-label">Findings</div><div className="kpi-value">{result.findings_total}</div><div className="kpi-sub">{result.findings_added} new</div></div>
            <div className="kpi purple"><div className="kpi-label">TLS</div><div className="kpi-value" style={{ fontSize: 17, paddingTop: 8 }}>{tls.protocol || "n/a"}</div><div className="kpi-sub">{tls.expires_in_days != null ? `${tls.expires_in_days} days left` : ""}</div></div>
          </div>
          <div className="panel" style={{ maxWidth: 760 }}>
            <div className="panel-head"><h3>Scan Detail</h3>
              <div className="actions">
                <a className="btn btn-ghost btn-sm" href={`/api/report?product_id=${encodeURIComponent(result.product_id)}`} target="_blank" rel="noreferrer">Open Report</a>
                <button className="btn btn-primary btn-sm" onClick={() => go("/findings")}>View Findings</button>
              </div>
            </div>
            <div className="tbl-wrap"><table><tbody>
              <tr><td className="muted" style={{ width: 170 }}>Product</td><td><span className="pid">{result.product_id}</span></td></tr>
              <tr><td className="muted">URL</td><td>{result.url}</td></tr>
              <tr><td className="muted">HTTP status</td><td>{i.status ?? "—"}</td></tr>
              <tr><td className="muted">Server</td><td>{i.server || "—"}</td></tr>
              <tr><td className="muted">TLS issuer</td><td>{tls.issuer || "—"}</td></tr>
              <tr><td className="muted">Soft-404 fallback</td><td>{i.soft_404 ? <Badge kind="medium">Yes — path checks filtered</Badge> : <Badge kind="ok">No</Badge>}</td></tr>
              <tr><td className="muted">Exposed paths</td><td>{(i.exposed_paths || []).length ? <Badge kind="crit">{i.exposed_paths.join(", ")}</Badge> : <Badge kind="ok">None found</Badge>}</td></tr>
            </tbody></table></div>
          </div>
        </>
      )}
    </>
  );
}

export function Reports({ toast, tick }) {
  const [reports, setReports] = useState([]);
  const [products, setProducts] = useState([]);
  const [scope, setScope] = useState("");
  useEffect(() => {
    Promise.all([get("/api/reports"), get("/api/products")]).then(([r, p]) => {
      setReports(r.data || []);
      setProducts(p.data?.items || []);
    });
  }, [tick]);
  const qs = scope ? `?product_id=${encodeURIComponent(scope)}` : "";
  async function save() {
    const r = await get("/api/report" + qs);
    toast(r.ok ? "Report saved to reports/" : "Report generation failed", r.ok ? "ok" : "err");
    if (r.ok) get("/api/reports").then((x) => setReports(x.data || []));
  }
  return (
    <>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-head"><h3>Generate Report</h3></div>
        <div className="pad field-row">
          <div className="grow"><label className="field">Scope</label>
            <select className="ctl" value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="">All products</option>
              {products.map((p) => <option key={p.product_id} value={p.product_id}>{p.name}</option>)}
            </select>
          </div>
          <a className="btn btn-ghost" href={"/api/report" + qs} target="_blank" rel="noreferrer">Preview</a>
          <a className="btn btn-ghost" href={"/api/report" + (qs ? qs + "&download=1" : "?download=1")}>Download</a>
          <button className="btn btn-primary" onClick={save}>Generate & Save</button>
        </div>
      </div>
      <div className="panel">
        <div className="panel-head"><h3>Saved Reports</h3><span className="count-badge">{reports.length}</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>File</th><th>Generated</th><th>Size</th><th /></tr></thead>
          <tbody>
            {reports.length ? reports.map((r) => (
              <tr key={r.name}>
                <td className="mono">{r.name}</td>
                <td className="muted">{relTime(r.created)}</td>
                <td>{(r.size / 1024).toFixed(1)} KB</td>
                <td className="nowrap">
                  <a className="btn btn-xs btn-ghost" href={`/api/reports/${encodeURIComponent(r.name)}`} target="_blank" rel="noreferrer">Open</a>{" "}
                  <a className="btn btn-xs btn-ghost" href={`/api/reports/${encodeURIComponent(r.name)}?download=1`}>Download</a>
                </td>
              </tr>
            )) : <tr><td colSpan={4}><Empty>No reports generated yet</Empty></td></tr>}
          </tbody>
        </table></div>
      </div>
    </>
  );
}

export function Policies({ role, toast, tick }) {
  const [policies, setPolicies] = useState([]);
  const [modal, setModal] = useState(false);
  useEffect(() => { get("/api/policies").then((r) => setPolicies(r.data || [])); }, [tick]);
  async function remove(id) {
    if (!confirm("Delete this policy?")) return;
    const r = await del(`/api/policies/${id}`);
    toast(r.ok ? "Policy deleted" : "Failed", r.ok ? "ok" : "err");
    if (r.ok) setPolicies((ps) => ps.filter((p) => p.id !== id));
  }
  return (
    <>
      <div className="row-end">
        <button className="btn btn-primary" disabled={!can(role, "admin")} onClick={() => setModal(true)}>+ Add Policy</button>
      </div>
      <div className="panel">
        <div className="panel-head"><h3>Automation Policies</h3><span className="count-badge">{policies.length}</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>Policy Name</th><th>Condition</th><th>Actions</th><th>State</th><th /></tr></thead>
          <tbody>
            {policies.length ? policies.map((p) => (
              <tr key={p.id}>
                <td style={{ fontWeight: 600 }}>{p.name}</td>
                <td><code className="cell">{typeof p.condition_json === "string" ? p.condition_json : JSON.stringify(p.condition_json)}</code></td>
                <td><code className="cell acts">{typeof p.action_json === "string" ? p.action_json : JSON.stringify(p.action_json)}</code></td>
                <td><Badge kind={p.enabled ? "ok" : "info"}>{p.enabled ? "Enabled" : "Disabled"}</Badge></td>
                <td><button className="btn btn-xs btn-danger" disabled={!can(role, "admin")} onClick={() => remove(p.id)}>Delete</button></td>
              </tr>
            )) : <tr><td colSpan={5}><Empty>No policies configured</Empty></td></tr>}
          </tbody>
        </table></div>
      </div>
      {modal && <AddPolicyModal onClose={() => setModal(false)} toast={toast} onAdded={() => { setModal(false); get("/api/policies").then((r) => setPolicies(r.data || [])); }} />}
    </>
  );
}

function AddPolicyModal({ onClose, toast, onAdded }) {
  const [name, setName] = useState("");
  const [cond, setCond] = useState('{"finding.source":"secret"}');
  const [acts, setActs] = useState('["block_deploy","slack_notify"]');
  async function submit() {
    let condition, actions;
    try { condition = JSON.parse(cond); actions = JSON.parse(acts); }
    catch { toast("Invalid JSON in condition or actions", "err"); return; }
    if (!name.trim()) { toast("Policy name is required", "err"); return; }
    const r = await post("/api/policies", { name: name.trim(), condition_json: condition, action_json: actions });
    if (r.ok) { toast("Policy created", "ok"); onAdded(); }
    else toast(r.data?.error || "Failed", "err");
  }
  return (
    <Modal title="Create Automation Policy" onClose={onClose} footer={<>
      <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
      <button className="btn btn-primary" onClick={submit}>Create Policy</button>
    </>}>
      <div className="modal-field"><label>Policy Name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Block deploys on secret leak" /></div>
      <div className="modal-field"><label>Condition JSON</label><textarea value={cond} onChange={(e) => setCond(e.target.value)} /></div>
      <div className="modal-field"><label>Actions JSON</label><textarea value={acts} onChange={(e) => setActs(e.target.value)} /></div>
      <div className="hint-box"><strong className="a-accent">Available actions:</strong> quarantine_product, block_deploy, slack_notify, open_github_issue</div>
    </Modal>
  );
}

export function ActionLog({ tick }) {
  const [log, setLog] = useState([]);
  useEffect(() => { get("/api/action-log").then((r) => setLog(r.data || [])); }, [tick]);
  return (
    <div className="panel">
      <div className="panel-head"><h3>Audit Trail</h3><span className="count-badge">{log.length} actions</span></div>
      <div className="tbl-wrap"><table>
        <thead><tr><th>Timestamp</th><th>Product</th><th>Action</th><th>Detail</th><th>Triggered By</th></tr></thead>
        <tbody>
          {log.length ? log.map((l) => (
            <tr key={l.id || l.created_at + l.action_type}>
              <td className="muted nowrap">{relTime(l.created_at)}</td>
              <td><span className="pid">{l.product_id}</span></td>
              <td><Badge kind="info">{l.action_type}</Badge></td>
              <td className="ellipsis">{l.detail || ""}</td>
              <td className="muted">{l.triggered_by || "—"}</td>
            </tr>
          )) : <tr><td colSpan={5}><Empty>No actions recorded yet</Empty></td></tr>}
        </tbody>
      </table></div>
    </div>
  );
}

export function Compare({ go, tick }) {
  const [rows, setRows] = useState([]);
  const [sort, setSort] = useState({ key: "risk_score", dir: -1 });
  useEffect(() => { get("/api/products/compare").then((r) => setRows(r.data || [])); }, [tick]);
  const sorted = [...rows].sort((a, b) => {
    const av = sort.key === "name" ? a.name.toLowerCase() : (a[sort.key] || 0);
    const bv = sort.key === "name" ? b.name.toLowerCase() : (b[sort.key] || 0);
    if (av < bv) return -1 * sort.dir;
    if (av > bv) return sort.dir;
    return 0;
  });
  const th = (key, label) => (
    <th style={{ cursor: "pointer" }} onClick={() => setSort((s) => ({ key, dir: s.key === key ? -s.dir : -1 }))}>
      {label}{sort.key === key ? (sort.dir === 1 ? " ↑" : " ↓") : ""}
    </th>
  );
  return (
    <div className="panel">
      <div className="panel-head"><h3>Portfolio Comparison</h3><span className="count-badge">{rows.length} products</span></div>
      <div className="tbl-wrap"><table>
        <thead><tr>{th("name", "Product")}{th("environment", "Env")}{th("risk_score", "Risk")}<th>7-scan trend</th><th>Findings</th>{th("open_findings", "Open")}<th>Status</th></tr></thead>
        <tbody>
          {sorted.length ? sorted.map((p) => (
            <tr key={p.product_id} className="click-row" onClick={() => go(`/products/${p.product_id}`)}>
              <td><div style={{ fontWeight: 600 }}>{p.name}</div><span className="pid">{p.product_id}</span></td>
              <td><EnvBadge env={p.environment} /></td>
              <td><RiskBar score={p.risk_score} /></td>
              <td><div style={{ display: "flex", alignItems: "center", gap: 8 }}><Sparkline history={p.history} width={64} height={22} /><Trend trend={p.trend} /></div></td>
              <td>{SEV_ORDER.filter((s) => p.findings_by_severity?.[s] > 0).map((s) => <Badge key={s} kind={s}>{p.findings_by_severity[s]}</Badge>) || <span className="muted">none</span>}</td>
              <td>{p.open_findings}</td>
              <td><StatusBadge p={p} /></td>
            </tr>
          )) : <tr><td colSpan={7}><Empty>No products to compare yet</Empty></td></tr>}
        </tbody>
      </table></div>
    </div>
  );
}

export function Team({ me, role, toast, tick }) {
  const [users, setUsers] = useState([]);
  const [modal, setModal] = useState(false);
  useEffect(() => { get("/api/users").then((r) => setUsers(Array.isArray(r.data) ? r.data : [])); }, [tick]);
  if (!can(role, "admin")) return <Empty>Only admins can manage team members.</Empty>;

  async function changeRole(id, next) {
    const r = await post(`/api/users/${id}/role`, { role: next });
    toast(r.ok ? "Role updated" : r.data?.error || "Failed", r.ok ? "ok" : "err");
    if (!r.ok) get("/api/users").then((x) => setUsers(x.data || []));
  }
  async function remove(u) {
    if (!confirm(`Remove ${u.username} from the team?`)) return;
    const r = await del(`/api/users/${u.id}`);
    toast(r.ok ? "Team member removed" : r.data?.error || "Failed", r.ok ? "ok" : "err");
    if (r.ok) setUsers((xs) => xs.filter((x) => x.id !== u.id));
  }

  return (
    <>
      <div className="row-end"><button className="btn btn-primary" onClick={() => setModal(true)}>+ Add Team Member</button></div>
      <div className="panel">
        <div className="panel-head"><h3>Team</h3><span className="count-badge">{users.length}</span></div>
        <div className="tbl-wrap"><table>
          <thead><tr><th>Username</th><th>Role</th><th>Joined</th><th /></tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td style={{ fontWeight: 600 }}>{u.username}{u.username === me && <span className="muted"> (you)</span>}</td>
                <td>
                  <select className="ctl" style={{ padding: "4px 8px" }} disabled={u.username === me} value={u.role} onChange={(e) => changeRole(u.id, e.target.value)}>
                    {["viewer", "operator", "admin"].map((r) => <option key={r}>{r}</option>)}
                  </select>
                </td>
                <td className="muted">{relTime(u.created_at)}</td>
                <td><button className="btn btn-xs btn-danger" disabled={u.username === me} onClick={() => remove(u)}>Remove</button></td>
              </tr>
            ))}
          </tbody>
        </table></div>
      </div>
      {modal && <AddUserModal onClose={() => setModal(false)} toast={toast} onAdded={() => { setModal(false); get("/api/users").then((r) => setUsers(r.data || [])); }} />}
    </>
  );
}

function AddUserModal({ onClose, toast, onAdded }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("operator");
  async function submit() {
    if (!username || !password) { toast("Username and password are required", "err"); return; }
    const r = await post("/api/users", { username, password, role });
    if (r.ok) { toast("Team member added", "ok"); onAdded(); }
    else toast(r.data?.error || "Failed to add member", "err");
  }
  return (
    <Modal title="Add Team Member" onClose={onClose} footer={<>
      <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
      <button className="btn btn-primary" onClick={submit}>Add Member</button>
    </>}>
      <div className="modal-field"><label>Username</label><input value={username} onChange={(e) => setUsername(e.target.value)} /></div>
      <div className="modal-field"><label>Password</label><input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="At least 8 characters" /></div>
      <div className="modal-field"><label>Role</label>
        <select value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="viewer">Viewer — read-only</option>
          <option value="operator">Operator — scan, quarantine, resolve</option>
          <option value="admin">Admin — full control</option>
        </select>
      </div>
    </Modal>
  );
}
