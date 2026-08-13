# Athena

**Product Security Monitoring, Watched and Enforced**

Technical whitepaper · Version 0.1.0 · 14 August 2026  
Classification: Internal / partner technical use  
Status: As-built description of the open-source system

---

## Abstract

Athena is a self-hosted product-security operations system. It ingests findings from agents and passive URL scans, scores each product with a deterministic 0–100 risk model, evaluates operator-defined policies, and records enforcement state (quarantine, deploy-block) that a CI/CD pipeline can honour before release.

It is designed for teams that already run software at production scale and need a single, auditable view of posture — not a replacement for a penetration test, SAST platform, or SIEM. There are no required SaaS dependencies. Optional Slack, GitHub, NVD, CISA KEV, and OpenRouter integrations degrade to honest stubs when credentials are absent.

This paper describes the problem, the operating model, the architecture, the risk and policy engines, the security of Athena itself, and the limits of the current release.

---

## 1. Problem

Enterprise product security fails in three predictable ways:

1. **Signal without consequence.** Scanners and dependency bots produce findings. Deploys continue. Quarantine is a conversation, not a gate.
2. **Opaque scores.** Vendor “risk” numbers cannot be recomputed, so two reviews of the same backlog disagree, and auditors cannot reconstruct why a product was allowed to ship.
3. **Tool sprawl with no product axis.** CVE feeds, header scans, secret scanners, and auth anomalies live in different consoles. Executives ask “is billing-api safe to deploy?” and nobody has a single answer with an audit trail.

Athena’s unit of account is the **product** (a service, site, or repository in an environment). Everything else — findings, scores, policies, reports, deploy gates — hangs off that axis.

---

## 2. Design principles

| Principle | Implication |
|---|---|
| Deterministic scoring | Same open findings always produce the same score. No model, no training data. |
| Fail closed on secrets | Outside `DEMO_MODE`, missing production credentials refuse process start. |
| Honest stubs | Unconfigured Slack/GitHub/AI never pretends to have acted. The audit log records the stub. |
| Passive by default | URL assessment is GET-and-read. No fuzzing, no exploit attempts. |
| Advisory enforcement | Athena records `quarantined` / `deploy_blocked`. The pipeline must poll and stop. |
| Cite only real mappings | Standard references (CWE, OWASP API, RFCs) attach only where the fit is genuine. |
| Self-hardening | Athena’s own HTTP responses carry the headers its scanner would flag if missing. |

---

## 3. Operating model

### 3.1 Objects

- **Product** — slug identifier (`api-gateway`), display name, language, environment (`prod` / `staging` / `dev`), optional repo URL, risk score, quarantine and deploy-block flags.
- **Finding** — one open issue: source (`dependency`, `sast`, `secret`, `auth`), severity, title, optional CVE/CVSS, path, line, standard citation, optional AI summary. Deduplicated on ingest and scan.
- **Policy** — AND-matched condition object plus an action list. Evaluated on every new finding, against a score that already includes that finding.
- **Action log** — append-only record of quarantines, notifies, stubs, user administration, and threat-intel syncs, attributed to the real user or agent path.

### 3.2 Roles

| Role | Authority |
|---|---|
| Viewer | Read products, findings, policies, reports, audit log. No mutations. |
| Operator | Viewer plus scan, quarantine/unquarantine, resolve, AI triage, NVD/KEV sync. |
| Admin | Operator plus delete products, manage policies, manage users. Last-admin and self-delete are refused. |

Passwords are PBKDF2-SHA256 (200k iterations, per-password salt, constant-time verify). The first admin is bootstrapped once from `DASH_USER` / `DASH_PASS`; restart does not reset existing accounts.

### 3.3 Control loop

```
Agent ingest (HMAC) ──┐
                      ├──► Finding (dedup) ──► Risk recompute ──► Policy evaluate
Passive URL scan ─────┘                              │                    │
                                                     ▼                    ▼
                                              Product score         Actions + audit
                                                     │
                                                     ▼
                                         GET /api/products/<id>/status
                                         (CI deploy gate, unauthenticated read)
```

Live dashboard clients subscribe to `/api/stream` (SSE). A five-second ticker broadcasts aggregate stats while at least one client is connected.

---

## 4. Architecture

Athena is a single-node process:

| Layer | Implementation |
|---|---|
| HTTP API and sessions | Flask (`dashboard.py`) |
| Persistence | SQLite, WAL, foreign keys (`db.py`) |
| Passive scanner | stdlib HTTP + DNS-over-HTTPS (`web_scanner.py`) |
| Risk | Pure functions (`risk_scorer.py`) |
| Policy | JSON conditions (`policy_engine.py`) |
| Reports | Self-contained HTML (`report.py`) |
| Dashboard | React SPA (Vite), served from `frontend/dist` |
| Agents | HMAC helper + optional NVD/KEV sync + demo simulator |

Python runtime dependency is Flask only. The dashboard build requires Node for `npm run build`; the running server does not.

### 4.1 Ingest authentication

Agents do not use bearer tokens. A captured request expires:

```
token = HMAC-SHA256(SECRET_KEY, "{product_id}:{timestamp}:{body_hash}")
```

`body_hash` is SHA-256 of the JSON payload with sorted keys and no whitespace. Timestamp skew tolerance is 60 seconds. Comparison is constant-time. `SECRET_KEY` is shared by all agents on an instance and must be treated as a credential.

### 4.2 Deploy gate

`GET /api/products/<id>/status` is intentionally unauthenticated so CI can poll without embedding a dashboard session. It returns only `quarantined`, `deploy_blocked`, and `risk_score`. Enforcement is the pipeline’s job:

```json
{ "product_id": "api-gateway", "quarantined": true,
  "deploy_blocked": true, "risk_score": 82.0 }
```

### 4.3 Scan safety

`POST /api/scan` is an SSRF primitive if unguarded. Athena resolves the target and rejects loopback, private, link-local, and other non-routable addresses unless the operator sets `allow_internal: true` on that request. Scans are rate-limited (5/minute/IP). Scope is the root URL only — no crawl.

Soft-404 handling: many SPAs return HTTP 200 and `index.html` for unknown paths. Athena fingerprints the catch-all body first and suppresses “exposed file” findings whose body is byte-identical to that fallback.

---

## 5. Risk model

Score range 0–100. Bands: Low &lt; 25 · Moderate 25–49 · High 50–74 · Critical ≥ 75.

| Component | Rule | Cap |
|---|---|---|
| Dependency CVEs | Σ `cvss × severity_weight` | 60 |
| Static (SAST / scan) | critical 15 · high 6 · medium 2 · low 0.5 | 25 |
| Secret leak | 40 if any open secret finding | 40 |
| Auth anomalies | Σ `severity_weight × 20` | 20 |
| CISA KEV | +30 if any open finding’s CVE is in KEV; +45 if ransomware-linked | (bonus, not a replacement for CVSS) |

Medium and low static findings are intentionally non-zero. An earlier formula that scored only critical/high reported `0.0` for products carrying dozens of medium issues.

Threat intel: optional NVD cache enriches dependency events that arrive with a CVE id but no CVSS. KEV membership boosts urgency for confirmed exploitation, which CVSS does not encode.

---

## 6. Policy automation

Conditions are AND across keys. Numeric fields accept a `_gte` suffix. `finding.severity_gte` compares ordinals (`low < medium < high < critical`), not strings.

Default policies (seeded by name, idempotent):

1. Critical CVE in production → quarantine + notify  
2. Secret leak → block deploy + notify + GitHub issue  
3. Critical SAST in production → notify + GitHub issue  
4. High-or-worse in production → notify  
5. Auth anomaly in production → quarantine + notify  
6. Product risk ≥ 75 in production → block deploy + notify  

Actions: `quarantine_product`, `block_deploy`, `slack_notify`, `open_github_issue`, and a generic webhook object. Missing integration credentials write `*_stub` audit rows.

---

## 7. Operator interface

The dashboard is a session-authenticated React application: command-centre overview, product list and per-product risk dashboard, findings (resolve, policy trace, optional AI triage), portfolio compare, URL scan, HTML reports, policies, audit log, and admin team management.

Server-sent events keep the header ticker and open views current. Role gating in the UI disables controls the API would 403; the server remains the authority.

Reports are self-contained HTML with print styles (browser print-to-PDF). There is no separate PDF engine.

---

## 8. Security of Athena itself

Documented in full in [security-protocol.md](security-protocol.md). Summary:

- Session cookies: `HttpOnly`, `SameSite=Lax`, `Secure` except documented demo mode  
- Login rate limit: 10 attempts/minute/IP  
- Security headers on every response (CSP, frame denial, nosniff, COOP, CORP, Permissions-Policy)  
- SSRF guard on scan  
- Unauthenticated surface limited to health, ingest (HMAC), deploy-gate status, and the SPA shell  

`DEMO_MODE=1` uses `admin`/`admin` and fixed secrets. It is for localhost evaluation only.

---

## 9. Limitations (normative)

A security product that over-claims is itself a risk. Athena 0.1.0 does **not**:

- Crawl beyond the scanned root URL  
- Analyse JavaScript bundles for client-side secrets  
- Perform authenticated application testing, fuzzing, or business-logic review  
- Enforce deploys by itself — CI must poll `/status`  
- Scale horizontally; storage is a single SQLite file  
- Substitute for a penetration test or a compliance attestation  

A clean Athena score means “no open findings of the classes we measure,” not “this product is safe.”

---

## 10. Fit

Athena fits a security or platform team that:

- Owns a defined set of products and can require a deploy gate in CI  
- Wants one number and one audit log per product, recomputable from stored findings  
- Prefers running the control plane on their own host  

It is a poor fit as a sole AppSec programme, as a multi-tenant SaaS control plane, or as an offensive testing platform.

---

## References (in-repo)

- [README.md](../README.md) — operator guide  
- [PRD.md](PRD.md) — product requirements  
- [FOC.md](FOC.md) — full operational capability (go-live checklist)  
- [security-protocol.md](security-protocol.md) — mechanisms  
- [SECURITY.md](../SECURITY.md) — vulnerability disclosure for Athena itself  
- [CHANGELOG.md](../CHANGELOG.md) — 0.1.0 scope  

License: MIT.
