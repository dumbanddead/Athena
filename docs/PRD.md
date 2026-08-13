# Product Requirements Document

**Product:** Athena  
**Document type:** PRD (as-built 0.1.0 + near-term requirements)  
**Version:** 1.0  
**Date:** 14 August 2026  
**Owner:** Product Security  
**Status:** Approved for 0.1.0; backlog items marked P1/P2 are not committed to a date  
**Audience:** Engineering, security operations, engineering leadership  
**Related:** [WHITEPAPER.md](WHITEPAPER.md), [FOC.md](FOC.md), [README.md](../README.md), [security-protocol.md](security-protocol.md)

---

## 1. Document control

| Field | Value |
|---|---|
| Product name | Athena |
| Codename / brand | Strategic defence; verdigris / bronze UI; Corinthian-helmet mark |
| Current release | 0.1.0 (2026-08-13) |
| License | MIT |
| Primary surfaces | Dashboard SPA (React), JSON API, HMAC ingest, CI status endpoint, HTML reports |

This PRD describes **what the product must do**. Implementation notes are included only where they constrain the requirement (e.g. deterministic scoring, advisory enforcement).

---

## 2. Problem statement

Security findings arrive from scanners, dependency bots, and humans. They are not bound to a **product** that a release manager can gate. Scores from vendors cannot be recomputed. Quarantine is informal. Leadership cannot answer, with an audit trail: *what is the risk of shipping this product, and who changed that state?*

### 2.1 Opportunity

A self-hosted control plane that (1) records findings against products, (2) scores them deterministically, (3) applies explicit policies, (4) exposes a deploy gate, and (5) shows operators a live, role-aware console — without mandatory third-party SaaS.

### 2.2 Success looks like

A production service cannot be deployed by a standard pipeline while Athena reports `deploy_blocked` or `quarantined`, and an auditor can reconstruct score, findings, and actions from SQLite plus the action log without vendor APIs.

---

## 3. Goals and non-goals

### 3.1 Goals (0.1.0 — shipped)

| ID | Goal | Measure |
|---|---|---|
| G1 | Product-centric posture | Every finding, score, and action is keyed to a product slug |
| G2 | Deterministic risk | Identical open findings → identical 0–100 score |
| G3 | Policy with audit | New findings evaluate policies; every action (or stub) is logged |
| G4 | CI-consumable gate | Unauthenticated `GET /status` returns quarantine, block, score |
| G5 | Passive authorised scanning | Root-URL GET assessment; SSRF blocked unless explicit opt-in |
| G6 | Least-privilege operators | viewer / operator / admin enforced on the API |
| G7 | Live operations UI | Session SPA; SSE for findings and stats |
| G8 | Fail closed | Missing prod secrets prevent process start |

### 3.2 Non-goals

| ID | Non-goal | Rationale |
|---|---|---|
| NG1 | Penetration testing / exploit | Out of charter; passive only |
| NG2 | Full-site crawl | Scope and SSRF complexity |
| NG3 | Multi-tenant SaaS | Single-node SQLite |
| NG4 | Built-in pipeline plugin that *stops* deploys | Enforcement stays in the customer’s CI |
| NG5 | Replacing SAST/SCA platforms | Athena *ingests* those classes; it is not a compiler-level analyser |
| NG6 | Guaranteed compliance certification (SOC 2, ISO) as a product claim | Athena can *support* evidence; it does not certify the customer |

---

## 4. Personas

| Persona | Need | Role in Athena |
|---|---|---|
| **CISO / Head of Product Security** | Portfolio risk, exceptions, evidence for leadership | Viewer (or admin); Overview, Compare, Reports |
| **Product security engineer** | Triage findings, scan owned properties, quarantine | Operator |
| **Platform / SRE** | Deploy gate in CI, HMAC agents in build | Operator + pipeline consumer of `/status` |
| **Application owner** | Why is my service blocked? | Viewer; product dashboard, “Why?” policy trace |
| **Athena administrator** | Users, policies, destructive cleanup | Admin |

---

## 5. User journeys (must work)

1. **Sign in** with a real account; demo credentials only when `DEMO_MODE=1`.
2. **Register or auto-register a product** (manual, scan, or demo seed).
3. **Scan an authorised URL**; see new findings and updated score; internal hosts require an explicit checkbox.
4. **Ingest a dependency/SAST/secret/auth event** via HMAC; duplicates do not multiply.
5. **Open a product dashboard**; see ring score, breakdown, trend, timeline, findings.
6. **Resolve a finding**; score drops on next compute; audit remains.
7. **Hit a policy**; product quarantined or deploy blocked; action log names the user or system path.
8. **CI polls `/status`** and fails the job when blocked.
9. **Generate a report** (all products or one) for an exec or auditor.
10. **Admin adds a viewer** who cannot scan or quarantine.

---

## 6. Functional requirements

Priority: **P0** = 0.1.0 must (shipped unless noted). **P1** = next meaningful increment. **P2** = later.

### 6.1 Identity and access

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| IAM-1 | Session login with rate limiting (10/min/IP) | P0 | Yes |
| IAM-2 | Roles viewer &lt; operator &lt; admin | P0 | Yes |
| IAM-3 | Cannot delete/demote last admin; cannot delete self | P0 | Yes |
| IAM-4 | PBKDF2-SHA256 passwords, constant-time verify | P0 | Yes |
| IAM-5 | SSO / SAML / OIDC | P1 | No |
| IAM-6 | Per-product RBAC (team A cannot see team B) | P2 | No — instance-wide roles |

### 6.2 Products and findings

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| PRD-1 | CRUD products (delete = admin) | P0 | Yes |
| PRD-2 | Findings: source, severity, CVE/CVSS, path, line, standard_ref, ai_summary | P0 | Yes |
| PRD-3 | Dedup on re-ingest / re-scan | P0 | Yes |
| PRD-4 | Resolve finding (operator+) | P0 | Yes |
| PRD-5 | Risk history snapshots for trend/compare | P0 | Yes |
| PRD-6 | Finding → matching policies (read-only “Why?”) | P0 | Yes |

### 6.3 Scan

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| SCN-1 | Passive checks: headers, TLS, cookies, CORS, paths, DNS SPF/DMARC/CAA, hygiene | P0 | Yes |
| SCN-2 | Soft-404 fingerprint to avoid SPA false leaks | P0 | Yes |
| SCN-3 | SSRF guard; `allow_internal` per request | P0 | Yes |
| SCN-4 | Rate limit 5 scans/min/IP | P0 | Yes |
| SCN-5 | Authorisation reminder in UI: only scan owned/authorised hosts | P0 | Yes |
| SCN-6 | Authenticated crawl / authenticated scan | P2 | No |

### 6.4 Scoring and intel

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| RSK-1 | Deterministic 0–100 with published caps | P0 | Yes |
| RSK-2 | Medium/low static findings contribute | P0 | Yes |
| RSK-3 | Recompute before each policy eval during a scan | P0 | Yes |
| RSK-4 | NVD cache + KEV boost (operator-triggered sync) | P0 | Yes |
| RSK-5 | Score explanation export for auditors (formula dump) | P1 | Partial — UI breakdown + reports |

### 6.5 Policy and enforcement

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| POL-1 | JSON condition + actions; AND semantics; `_gte`; ordinal severity | P0 | Yes |
| POL-2 | Default policy seed, idempotent by name | P0 | Yes |
| POL-3 | Slack / GitHub / webhook; stubs if unconfigured | P0 | Yes |
| POL-4 | Public `/status` for CI | P0 | Yes |
| POL-5 | Native GitHub Actions / GitLab CI templates in-repo | P1 | No (curl documented) |
| POL-6 | Time-boxed exceptions (break-glass with expiry) | P1 | No |

### 6.6 Reporting and UX

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| UX-1 | React SPA: overview, products, detail, findings, compare, scan, reports, policies, audit, team | P0 | Yes |
| UX-2 | SSE live ticker and refresh on finding/product events | P0 | Yes |
| UX-3 | HTML reports + print CSS | P0 | Yes |
| UX-4 | Optional AI triage (OpenRouter); never changes the numeric score | P0 | Yes |
| UX-5 | Accessibility: keyboard login, labels, reduced-motion | P1 | Partial |
| UX-6 | PDF engine | P2 | No — print-to-PDF |

### 6.7 Platform

| ID | Requirement | Pri | 0.1.0 |
|---|---|---|---|
| PLT-1 | SQLite, single process | P0 | Yes |
| PLT-2 | Selftests in CI; security_selftest against live instance | P0 | Yes |
| PLT-3 | Docker / k8s hardened chart | P1 | No |
| PLT-4 | HA / multi-node | P2 | No |

---

## 7. UX requirements

- Visual language: warm dark ground, parchment text, **verdigris** accent (must not collide with red/amber severity).
- Classification cue on the shell: confidential / security operations — not theatrical “hacker” chrome that harms readability.
- Viewer must never be offered a working write control that only fails after click (disable + title); API still 403s.
- Product drill-in is a first-class dashboard (hero risk, breakdown, timeline), not another table clone.
- Scan copy must state passive-only and authorised-use.

---

## 8. Security and compliance requirements

| ID | Requirement |
|---|---|
| SEC-1 | No `unsafe-inline` required in CSP for the production SPA (bundled JS/CSS) |
| SEC-2 | Cookie flags as in security-protocol.md |
| SEC-3 | Demo mode never implied as production-safe in docs or UI |
| SEC-4 | Scan authorisation is organisational, not technical — product copy + SSRF guard |
| SEC-5 | Vulnerability reports for Athena follow SECURITY.md |
| SEC-6 | Do not log `SECRET_KEY` or session secrets |

Regulatory mapping (supportive, not a certification): audit log and reports can evidence *change control* and *vulnerability handling* processes. Athena does not claim SOC 2 / ISO 27001 compliance for the customer’s programme.

---

## 9. Metrics

| Metric | Definition | Target (qualitative for 0.1.0) |
|---|---|---|
| Gate honour rate | % of blocked deploys actually stopped in CI | Customer-owned; Athena cannot observe unless they log it |
| Time to triage | Finding created → resolved or quarantined | Operator workflow exists; not instrumented |
| False-positive rate (scan paths) | Soft-404 suppressed vs reported | Soft-404 fingerprint is the control |
| Score stability | Same DB → same `compute_risk` | Selftest in `risk_scorer.py` |
| Authz defects | Viewer mutating state | Must be zero; API tests |

Instrumenting gate honour rate is **P1** (would need CI callback or log ingest).

---

## 10. Release criteria (0.1.0)

Shipped when:

- Selftest modules and `security_selftest.py` pass in CI  
- Demo path: `DEMO_MODE=1`, built SPA, login, seed products, scan (with allow_internal on localhost), ingest sim, report download  
- README limitations section is accurate  
- No required cloud vendor  

**0.2 candidate (P1 bundle, not scheduled):** SSO, official CI templates, break-glass exceptions, per-team visibility, Docker image with non-root user and documented secrets.

---

## 11. Risks

| Risk | Mitigation |
|---|---|
| Operators treat score as a pentest | Limitations in README, whitepaper, scan UI |
| Demo instance exposed to the internet | Startup warnings; docs; Secure cookie off only in demo |
| Shared HMAC key compromise | Document rotation; treat as credential |
| CI ignores `/status` | Document that enforcement is advisory; P1 templates |
| SQLite file theft | Document data classification; filesystem permissions |

---

## 12. Open questions

1. Should `/status` gain an optional HMAC so it can be internet-exposed safely? (Today: bind to internal network.)
2. Product-level API tokens vs one instance `SECRET_KEY`?
3. Retention / legal hold for findings and reports?

Until decided, 0.1.0 behaviour stands.

---

## 13. Appendix — API surface (normative for clients)

| Method | Path | Auth |
|---|---|---|
| POST | `/api/auth/login` | — |
| GET | `/api/auth/me` | session |
| POST | `/api/auth/logout` | session |
| GET/POST | `/api/products` | session / operator |
| GET | `/api/products/<id>` | session |
| GET | `/api/products/<id>/history` | session |
| GET | `/api/products/compare` | session |
| GET | `/api/products/<id>/status` | none |
| POST | `/api/products/<id>/quarantine` · `unquarantine` | operator |
| DELETE | `/api/products/<id>` | admin |
| GET | `/api/findings` | session |
| POST | `/api/findings/<id>/resolve` · `triage` | operator |
| GET | `/api/findings/<id>/policies` | session |
| POST | `/api/ingest` | HMAC |
| POST | `/api/scan` | operator |
| GET | `/api/policies` | session |
| POST/DELETE | `/api/policies` | admin |
| GET | `/api/action-log` · `/api/stats` · `/api/stream` | session |
| GET | `/api/report` · `/api/reports` | session |
| POST/GET | `/api/threat-intel/sync` · `status` | operator / session |
| GET/POST/DELETE | `/api/users` | admin |
| GET | `/health` | none |

---

*End of PRD.*
