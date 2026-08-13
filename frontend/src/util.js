export const RANK = { viewer: 0, operator: 1, admin: 2 };

export function can(role, min) {
  return (RANK[role] || 0) >= RANK[min];
}

export function round1(n) {
  return Math.round(n * 10) / 10;
}

export function relTime(iso) {
  if (!iso) return "—";
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/.test(iso);
  const d = new Date(hasZone ? iso : iso + "Z");
  if (isNaN(d)) return "—";
  const s = Math.floor((Date.now() - d) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}

export function riskColor(v) {
  if (v >= 75) return "var(--crit)";
  if (v >= 50) return "var(--high)";
  if (v >= 25) return "var(--med)";
  return "var(--ok)";
}

export function parseJsonField(v) {
  if (v == null) return v;
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v);
  } catch {
    return v;
  }
}

export function policyActions(p) {
  const raw = parseJsonField(p.actions ?? p.action_json);
  if (Array.isArray(raw)) return raw.map((a) => (typeof a === "string" ? a : a.type)).join(", ");
  return String(raw || "");
}

export const SEV_ORDER = ["critical", "high", "medium", "low"];
