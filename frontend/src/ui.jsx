import { useEffect, useState } from "react";
import { riskColor, relTime } from "./util.js";

export const HELMET = (
  <svg viewBox="0 0 32 32" aria-hidden="true">
    <path fill="currentColor" fillRule="evenodd" d="M16 2.2C9 2.2 3.4 7.9 3.4 14.8v10.9c0 1.9 1.6 3.5 3.5 3.5h1.8c1.9 0 3.5-1.6 3.5-3.5v-3.1c0-.5.4-.9.9-.9h5.8c.5 0 .9.4.9.9v3.1c0 1.9 1.6 3.5 3.5 3.5h1.8c1.9 0 3.5-1.6 3.5-3.5V14.8C28.6 7.9 23 2.2 16 2.2ZM14 11.6H9.2c-.7 0-1.2.5-1.2 1.2v2.6c0 .7.5 1.2 1.2 1.2H14c.7 0 1.2-.5 1.2-1.2v-2.6c0-.7-.5-1.2-1.2-1.2ZM22.8 11.6H18c-.7 0-1.2.5-1.2 1.2v2.6c0 .7.5 1.2 1.2 1.2h4.8c.7 0 1.2-.5 1.2-1.2v-2.6c0-.7-.5-1.2-1.2-1.2Z" />
  </svg>
);

export function Badge({ kind, children }) {
  return <span className={`badge ${kind || ""}`}>{children}</span>;
}

export function EnvBadge({ env }) {
  const e = env || "prod";
  return <Badge kind={e}>{e}</Badge>;
}

export function StatusBadge({ p }) {
  if (p.quarantined) return <Badge kind="quarantined">Quarantined</Badge>;
  if (p.deploy_blocked) return <Badge kind="blocked">Deploy Blocked</Badge>;
  return <Badge kind="clean">Clean</Badge>;
}

export function RiskBar({ score }) {
  const c = riskColor(score);
  return (
    <div className="risk-wrap">
      <span className="risk-num" style={{ color: c }}>{score}</span>
      <div className="risk-track">
        <div className="risk-fill" style={{ width: `${Math.min(100, score)}%`, background: c }} />
      </div>
    </div>
  );
}

export function Sparkline({ history, width = 100, height = 30 }) {
  const vals = (history || []).map((h) => (typeof h === "number" ? h : h.risk_score));
  if (vals.length < 2) {
    return (
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
        <line x1="4" y1={height / 2} x2={width - 4} y2={height / 2} stroke="var(--border2)" strokeWidth="1.5" strokeDasharray="3,3" />
      </svg>
    );
  }
  const min = Math.min(...vals), max = Math.max(...vals);
  const range = max - min || 1, pad = 3;
  const stepX = (width - pad * 2) / (vals.length - 1);
  const c = riskColor(vals[vals.length - 1]);
  const pts = vals.map((v, i) => {
    const x = pad + i * stepX;
    const y = pad + (height - pad * 2) * (1 - (v - min) / range);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const last = pts[pts.length - 1].split(",");
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
      <polyline points={pts.join(" ")} fill="none" stroke={c} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={last[0]} cy={last[1]} r="2.2" fill={c} />
    </svg>
  );
}

export function Trend({ trend }) {
  if (trend > 0.5) return <span style={{ color: "var(--crit)", fontSize: 11, fontWeight: 700 }}>▲ +{trend}</span>;
  if (trend < -0.5) return <span style={{ color: "var(--ok)", fontSize: 11, fontWeight: 700 }}>▼ {trend}</span>;
  return <span style={{ color: "var(--text3)", fontSize: 11 }}>— flat</span>;
}

export function Empty({ children }) {
  return <div className="empty-state"><p>{children}</p></div>;
}

export function Modal({ title, onClose, children, footer }) {
  return (
    <div className="modal-backdrop" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal">
        <h3>{title}</h3>
        {children}
        {footer && <div className="modal-actions">{footer}</div>}
      </div>
    </div>
  );
}

export function Toasts({ items }) {
  return (
    <div id="toast-root">
      {items.map((t) => (
        <div key={t.id} className={`toast ${t.type}`}>{t.msg}</div>
      ))}
    </div>
  );
}

export function Clock() {
  const fmt = () => new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const [t, setT] = useState(fmt);
  useEffect(() => {
    const id = setInterval(() => setT(fmt()), 1000);
    return () => clearInterval(id);
  }, []);
  return <div className="topbar-time">{t}</div>;
}

export function FindingMeta({ f }) {
  return (
    <td>
      <div className="ellipsis">{f.title}</div>
      {f.detail && <div className="muted ellipsis">{f.detail}</div>}
      {f.standard_ref && <div className="std-ref">{f.standard_ref}</div>}
      {f.ai_summary && <div className="ai-sum">{f.ai_summary}</div>}
    </td>
  );
}

export function CveLink({ id }) {
  if (!id) return "—";
  return <a className="a-accent mono" href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer">{id}</a>;
}

export { relTime };
