# Full Operational Capability (FOC)

**System:** Athena  
**Document type:** FOC declaration criteria and operating concept  
**Version:** 1.0  
**Date:** 14 August 2026  
**Classification:** Internal — security operations  
**Related:** [PRD.md](PRD.md) · [WHITEPAPER.md](WHITEPAPER.md) · [security-protocol.md](security-protocol.md) · [README.md](../README.md)

---

## 1. Purpose

This file defines when Athena is **fully operational** as a product-security control plane for a firm — not when the GitHub repo builds, and not when `DEMO_MODE=1` shows a dashboard.

**IOC (Initial Operational Capability)** is a named subset: Athena is running, operators can log in, findings can be recorded, reports can be produced. **FOC** is IOC plus production hardening, CI honour of the deploy gate, named owners, and a tested restore.

Athena **0.1.0 software** can support FOC. Shipping the binary/source does **not** by itself constitute FOC. FOC is an organisational declaration against the checklist in §7.

---

## 2. Capability levels

| Level | Name | Meaning |
|---|---|---|
| **Lab** | Evaluation | `DEMO_MODE=1`, `admin`/`admin`, localhost only. Not a control. |
| **IOC** | Initial operational capability | Production secrets set; TLS; real users; at least one product scored; reports generated. CI gate **not** required. |
| **FOC** | Full operational capability | IOC plus: every in-scope production pipeline polls `/status` and fails closed; backups restored in drill; on-call; policies reviewed; demo mode off. |

In-scope products are listed in the FOC register (§5). Products not on that list are out of FOC even if they exist in the database.

---

## 3. Mission (operational)

In FOC, Athena is the **system of record** for:

1. Open security findings against in-scope products  
2. The deterministic risk score used in release decisions  
3. Quarantine and deploy-block state  
4. The audit trail of who changed that state  

It is **not** the system of record for: penetration-test evidence, vulnerability management of employee laptops, or SIEM/SOC detection.

Enforcement remains **advisory inside Athena**. FOC requires the **pipeline** to treat `/api/products/<id>/status` as authoritative for ship/no-ship.

---

## 4. Operating environment (FOC baseline)

| Item | FOC requirement |
|---|---|
| Host | Dedicated VM or container; not a laptop; not shared with untrusted tenants |
| Bind | Not `0.0.0.0` on the public internet unless TLS + network ACL + (recommended) reverse proxy |
| TLS | Terminated at reverse proxy; `SESSION_COOKIE_SECURE` on (`DEMO_MODE` unset) |
| `DEMO_MODE` | Unset / false |
| `AUTH_DISABLED` | Unset / false |
| Secrets | `DASH_USER`, `DASH_PASS` used only for first bootstrap; then rotated. `DASHBOARD_SECRET` and `SECRET_KEY` unique, ≥ 48 bytes entropy, not in git |
| Database | `ATHENA_DB_PATH` on encrypted volume; filesystem ACLs limited to the Athena service account |
| Backups | SQLite file (+ WAL) copied on a schedule; restore tested at least once before FOC sign-off |
| Integrations | Slack/GitHub/OpenRouter optional; if unused, operators accept stub rows in the action log |
| NVD/KEV | Sync run on a defined cadence (e.g. weekly) **or** explicitly waived in the FOC register |

---

## 5. FOC register (fill per deployment)

Copy this table into the firm’s change record. Empty cells mean FOC is **not** declared.

| Field | Value |
|---|---|
| Instance URL | |
| Environment | production / staging-control-plane |
| Software version | e.g. 0.1.0 / git SHA |
| In-scope product slugs | |
| CI systems that poll `/status` | |
| Athena administrator (named) | |
| Security operations owner | |
| Platform/SRE owner (CI gate) | |
| Backup owner | |
| On-call rotation | |
| Data retention (findings/reports) | |
| FOC target date | |
| FOC declared date / by | *unsigned until §7 is complete* |

---

## 6. Organisation and hours

| Function | FOC minimum |
|---|---|
| Admin | One named human who can recover access (not only a shared `admin` password) |
| Operator coverage | Business hours at IOC; FOC requires a documented path for “product blocked, who unblocks?” including after hours if you ship 24/7 |
| Viewer seats | Leadership/audit as needed; no shared logins |
| Change control | Policy add/delete is admin-only; treated as a production change |

---

## 7. FOC declaration checklist

All boxes required. Lab/demo ticks do not count.

### 7.1 Software and access

- [ ] Built SPA served (`frontend/dist` present); process run from current release  
- [ ] `DEMO_MODE` off; process starts only with explicit secrets  
- [ ] TLS on the dashboard URL; cookies `Secure`  
- [ ] At least two accounts: one admin, one non-admin (viewer or operator)  
- [ ] Last-admin protections verified (cannot delete sole admin)  
- [ ] Default demo products removed or clearly labelled non-production  

### 7.2 Control effectiveness

- [ ] Every in-scope **prod** pipeline calls `GET /api/products/<slug>/status` before deploy and **fails the job** if `quarantined` or `deploy_blocked` is true  
- [ ] Drill: quarantine a non-critical staging product; confirm CI refuses; unquarantine; confirm CI proceeds  
- [ ] HMAC ingest working from at least one real agent **or** scan-only FOC with waiver signed (scan-only FOC still requires the CI gate on scanned product slugs)  
- [ ] Default policies reviewed; disabled or edited if they do not match the firm’s appetite  
- [ ] Action log retained according to the register  

### 7.3 Resilience and abuse

- [ ] Database backup restore drill completed (file recovered, Athena starts, data present)  
- [ ] Scan SSRF: unauthenticated and viewer cannot scan; operator cannot hit link-local without `allow_internal`  
- [ ] `SECRET_KEY` rotation procedure written (all agents updated in lockstep)  
- [ ] Host patching and Athena upgrade owner named  

### 7.4 Evidence

- [ ] One HTML report generated for an in-scope product and stored in the evidence archive  
- [ ] Whitepaper + PRD + this FOC filed with the security programme  
- [ ] Limitations of 0.1.0 acknowledged (no crawl, no pentest, SQLite single-node)  

**Sign-off:** Security operations owner _____________  Platform owner _____________  Date _____________

---

## 8. IOC vs FOC — what you may claim

| Claim | Allowed at IOC | Allowed at FOC |
|---|---|---|
| “We have a product security dashboard” | Yes | Yes |
| “Deploys are blocked when Athena says so” | No | Yes, for in-scope products only |
| “We are pentested / SOC 2 because of Athena” | No | No |
| “All company products are covered” | No | Only if the register lists them all |

---

## 9. Operations (steady state)

| Cadence | Activity |
|---|---|
| Continuous | SSE dashboard; CI polls `/status` |
| Daily | Operators clear or quarantine new critical/high on in-scope prod |
| Weekly | Threat-intel sync (or waiver); review stub actions (failed Slack/GitHub) |
| Monthly | Policy review; user access recertification |
| Quarterly | Restore drill; HMAC key rotation consideration |
| On incident | Quarantine; do not “fix” by deleting findings without a ticket |

Unblock path: operator or admin **unquarantine** only with a ticket ID in the action rationale (use the log detail / process outside Athena until exceptions exist in software — PRD POL-6).

---

## 10. Exit from FOC

FOC is **withdrawn** (revert to IOC or lab) if:

- `DEMO_MODE` is turned on against the production URL  
- CI pipelines are changed to ignore `/status`  
- Backup restore fails and is not repaired  
- The only admin account is lost and recovery is undocumented  

Record withdrawal in the same register.

---

## 11. Mapping to 0.1.0 software

| FOC need | Athena mechanism |
|---|---|
| Identity | `/api/auth/*`, roles |
| Gate | `GET /api/products/<id>/status` |
| Ingest | `POST /api/ingest` HMAC |
| Scan | `POST /api/scan` + SSRF guard |
| Score | `risk_scorer.compute_risk` |
| Policy | `policy_engine.evaluate` |
| Evidence | `/api/report`, action log |
| Live ops | `/api/stream`, React SPA |

Gaps that block **some** FOC claims until P1: SSO (IAM-5), official CI templates (POL-5), break-glass expiry (POL-6), HA (PLT-4). A firm can still declare FOC for a **single-node, password-account, curl-based CI** deployment if §7 is complete.

---

*End of FOC.*
