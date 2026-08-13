# Athena

[![Selftests](https://github.com/dumbanddead/Athena/actions/workflows/test.yml/badge.svg)](https://github.com/dumbanddead/Athena/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-informational.svg)](LICENSE)

**Product security monitoring, watched and enforced.**

Athena tracks the security posture of your software products, scores the risk,
and — where you tell it to — acts on what it finds by quarantining a product or
blocking its deploy.

Named for the goddess of *strategic* defence rather than brute force: she was
the protector of the city, and her bronze armour ages to the verdigris this
interface is coloured with. The mark is a Corinthian helmet whose eye slits
read, at small sizes, as the eyes of her owl.

---

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Concepts](#concepts)
- [Scanning a URL](#scanning-a-url)
- [Risk scoring](#risk-scoring)
- [Policies](#policies)
- [Reports](#reports)
- [Agent API](#agent-api)
- [Configuration](#configuration)
- [Security notes](#security-notes)
- [Project layout](#project-layout)
- [Testing](#testing)
- [Limitations](#limitations)

---

## What it does

| Capability | Detail |
|---|---|
| **Passive web scanning** | Security headers, TLS, cookie flags, CORS, exposed paths, DNS (SPF/DMARC/CAA) |
| **Agent ingest** | HMAC-authenticated endpoint for dependency, SAST, secret, and auth findings |
| **Risk scoring** | Deterministic, CVSS-weighted, 0–100 per product |
| **Policy automation** | Condition rules that quarantine products, block deploys, or notify |
| **Reporting** | Self-contained HTML reports with per-finding remediation guidance |
| **Live dashboard** | Server-sent events push findings to the UI as they arrive |

Athena has **no required third-party services**. Slack and GitHub integrations
are optional; when their credentials are absent the policy engine records what
it *would* have done and makes no outbound call.

---

## Quick start

```bash
cd Athena
pip install -r requirements.txt
cd frontend && npm install && npm run build && cd ..
```

```bash
python dashboard.py
```

Open <http://127.0.0.1:5050> and sign in with **admin / admin**.

> Those defaults only exist because `DEMO_MODE=1`. See
> [Security notes](#security-notes) before exposing this anywhere.

On Windows, `start.ps1` sets the demo environment and launches in one step:

```bash
.\start.ps1
```

To generate demo traffic across the four sample products:

```bash
python agents/product_sim.py --interval 15
```

---

## Concepts

**Product** — a thing you monitor. A service, a site, a repository. Identified
by a lowercase slug (`api-gateway`), and carries an environment (`prod`,
`staging`, `dev`) that policies can match on.

**Finding** — one open security issue against one product. Has a `source`
(`dependency`, `sast`, `secret`, `auth`), a severity, and optionally a CVE,
CVSS score, file path, and line number. Findings are deduplicated, so
re-scanning does not pile up copies.

**Policy** — a condition plus a list of actions. Evaluated against every new
finding.

**Action** — something Athena does in response: quarantine the product, block
its deploy, notify Slack, open a GitHub issue. Every action is written to an
audit log.

---

## Scanning a URL

From the **Scan URL** page, or the API:

```bash
curl -X POST http://127.0.0.1:5050/api/scan \
  -H 'Content-Type: application/json' \
  -b cookies.txt \
  -d '{"url":"https://example.com","environment":"prod"}'
```

Athena registers the host as a product if it is new, files the findings, and
recomputes the risk score.

### What it checks

| Category | Checks |
|---|---|
| **Headers** | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Transport** | HSTS presence and quality (`max-age`, `includeSubDomains`, `preload`), TLS version, certificate expiry |
| **Cross-origin** | Wildcard CORS, escalated when combined with `Allow-Credentials` |
| **Cookies** | `Secure`, `HttpOnly`, `SameSite` flags |
| **Disclosure** | Version numbers leaked in `Server` / `X-Powered-By` |
| **Paths** | `.env`, `.git/config`, database dumps, `server-status`, and similar |
| **DNS** | SPF, DMARC policy strength, CAA |
| **Hygiene** | Soft-404 behaviour, missing `security.txt` |

### Why it does not cry wolf

Many single-page applications return **HTTP 200 with `index.html` for every
unknown path**. A naive scanner requests `/.env`, sees 200, and reports a
critical credential leak that does not exist.

Athena fingerprints the catch-all response first, then suppresses any
sensitive-path hit whose body is byte-identical to it. A path is only reported
when its content genuinely differs from the site's fallback page.

The same principle governs DNS: a lookup that *fails* is recorded as
`lookup failed`, never as `record absent`. Athena does not turn an unanswered
question into a finding.

### Scope and authorisation

Scanning is **passive**. Athena sends ordinary GET requests and reads what
comes back. It does not fuzz inputs, brute-force paths, or attempt
exploitation.

**Only scan hosts you own or are explicitly authorised to test.**

---

## Risk scoring

A deterministic 0–100 score per product — no model, no training data, so the
same findings always produce the same number.

| Component | Contribution | Cap |
|---|---|---|
| Dependency CVEs | `cvss × severity_weight`, summed | 60 |
| Static findings | critical 15 · high 6 · medium 2 · low 0.5 | 25 |
| Secret leak | flat 40 if any secret is open | 40 |
| Auth anomalies | `severity_weight × 20`, summed | 20 |

Bands: **Low** < 25 · **Moderate** 25–49 · **High** 50–74 · **Critical** ≥ 75.

Medium and low findings deliberately carry weight. An earlier version scored
only critical and high, which meant a product carrying dozens of medium
findings still reported `0.0` and looked clean.

---

## Policies

A policy is a condition object and an action list. All condition keys must
match (AND logic); a `_gte` suffix compares numerically.

```json
{
  "name": "Critical CVE in production",
  "condition": {
    "finding.source": "dependency",
    "finding.cvss_gte": 9.0,
    "product.environment": "prod"
  },
  "actions": ["quarantine_product", "slack_notify"]
}
```

**Matchable fields** — `finding.severity`, `finding.source`, `finding.cvss`,
`product.environment`, `product.risk_score`, `product.quarantined`. Any field
takes a `_gte` suffix for a numeric ≥ comparison — except
`finding.severity_gte`, which compares *ordinally*
(`low < medium < high < critical`) rather than numerically, so
`"finding.severity_gte": "high"` matches both high and critical in one rule.

**Actions** — `quarantine_product`, `block_deploy`, `slack_notify`,
`open_github_issue`.

Six policies ship by default, added idempotently by name — a database that
already has policies still gets any new default it's missing on next
startup, it isn't a first-run-only seed:

1. Critical CVE in production → quarantine + notify
2. Secret leak detected → block deploy + notify + GitHub issue
3. Critical SAST finding in production → notify + GitHub issue
4. Any high-or-worse finding in production → notify
5. Auth anomaly in production → quarantine + notify
6. Product risk crosses 75 in production → block deploy + notify

### Enforcement

Quarantine and deploy-blocking are advisory: Athena records the state and
exposes it. Your pipeline enforces it by polling before deploying —

```bash
curl -s http://127.0.0.1:5050/api/products/api-gateway/status
```

```json
{ "product_id": "api-gateway", "quarantined": true,
  "deploy_blocked": true, "risk_score": 82.0 }
```

This endpoint needs no authentication, so CI can call it without credentials.

---

## Reports

The **Reports** page generates a self-contained HTML report — executive
verdict, risk band, severity breakdown, findings grouped by severity with
remediation guidance, and the action audit trail. Files are written to
`reports/`.

There is no PDF export. The report carries print styles, so a browser's
print-to-PDF produces a clean document without pulling in a rendering engine.

```bash
python report.py          # writes a report and runs its self-test
```

---

## AI triage (optional)

Every finding still gets a deterministic severity from `risk_scorer.py` —
nothing here changes that. What `ai_triage.py` adds is a plain-language
summary layered on top, via [OpenRouter](https://openrouter.ai)'s
OpenAI-compatible endpoint (default model: `anthropic/claude-haiku-4.5`,
override with `OPENROUTER_MODEL`).

It fires automatically when a policy's `slack_notify` action runs, and
on-demand from the **Findings** page ("AI Assess" on any row). Stubbed like
Slack/GitHub when `OPENROUTER_API_KEY` is unset — `summarize_finding()`
returns `None`, nothing blocks, nothing pretends to have an answer it doesn't.

**Treat the summary as an aid, not a source of truth.** It's grounded only in
the finding fields you pass it — a CVE id, a title, a CVSS score — and it
will confidently describe a version bump or remediation step that sounds
right without that being verified against the actual advisory. Cross-check
before acting on specifics.

## Detection standards

Findings that genuinely map to a published standard carry a `standard_ref`
citation, sourced from the actual current lists rather than asserted from
memory:

- **CWE Top 25 (2024)** — CWE-200 (Exposure of Sensitive Information) for
  version disclosure and exposed sensitive paths
- **OWASP API Security Top 10 (2023)** — API8:2023 (Security Misconfiguration)
  for the header/CORS/cookie findings; this is OWASP's own textbook example
  of the category
- **RFC citations** for DNS findings (SPF = RFC 7208, DMARC = RFC 7489,
  CAA = RFC 8659) — email/PKI hygiene isn't an application weakness in either
  list above, so it cites the mechanism's actual defining document instead

Most rule IDs (soft-404, missing `security.txt`, TLS expiry) genuinely have
no standard mapping and carry none — a citation is only attached where the
fit is real.

## Live threat intelligence

`agents/nvd_sync.py` pulls CVE data from the NVD REST API (free tier, no key
required, rate-limited to ~1 request/6s). Trigger it from the **Overview**
page ("Sync from NVD") or `POST /api/threat-intel/sync` — it runs in a
background thread since a full sync takes a minute or more.

Once cached, dependency findings that arrive with a `cve_id` but no CVSS
score get enriched from the cache automatically (`_process_event` in
`dashboard.py`) — an agent that just reports "this package has CVE-x" no
longer falls back to a generic "medium" severity regardless of how bad the
CVE actually is.

---

## Agent API

Agents authenticate with HMAC-SHA256 rather than a bearer token, so a captured
request cannot be replayed after 60 seconds.

```
token = HMAC-SHA256(SECRET_KEY, "{product_id}:{timestamp}:{body_hash}")
```

`body_hash` is the SHA-256 of the payload serialised with sorted keys and no
whitespace. The server recomputes and compares in constant time.

```bash
POST /api/ingest
{
  "product_id": "api-gateway",
  "agent_type": "dependency",
  "severity": "critical",
  "title": "requests 2.31.0 — CVE-2024-35195",
  "cve_id": "CVE-2024-35195",
  "cvss": 9.1,
  "timestamp": "1755043200",
  "body_hash": "…",
  "token": "…"
}
```

`agent_type` is one of `dependency`, `sast`, `secret`, `auth`.

### Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/ingest` | HMAC | Submit a finding |
| `GET` | `/api/products/<id>/status` | none | Deploy gate for CI |
| `GET` | `/api/products` | session | List products |
| `POST` | `/api/products` | session | Register a product |
| `GET` | `/api/findings` | session | List findings |
| `POST` | `/api/findings/<id>/resolve` | session | Resolve a finding |
| `POST` | `/api/scan` | session | Scan a URL |
| `GET` | `/api/report` | session | Generate a report |
| `GET` | `/api/policies` | session | List policies |
| `GET` | `/api/action-log` | session | Audit trail |
| `GET` | `/api/stream` | session | Live event stream (SSE) |

---

## Configuration

Copy `.env.example` and set values, or export them directly.

| Variable | Required | Purpose |
|---|---|---|
| `DEMO_MODE` | — | `1` fills in demo credentials and seeds sample products |
| `DASH_USER` / `DASH_PASS` | in production | Dashboard login |
| `DASHBOARD_SECRET` | in production | Flask session signing key |
| `SECRET_KEY` | in production | HMAC key shared with agents |
| `ATHENA_HOST` / `ATHENA_PORT` | — | Bind address (default `127.0.0.1:5050`) |
| `ATHENA_DB_PATH` | — | SQLite location (default `data/athena.db`) |
| `AUTH_DISABLED` | — | Bypasses login entirely — local development only |
| `SLACK_WEBHOOK_URL` | optional | Enables `slack_notify` |
| `GITHUB_TOKEN` / `GITHUB_REPO` | optional | Enables `open_github_issue` |
| `NVD_API_KEY` | optional | Raises the NVD rate limit from 5 to 50 req/30s |
| `OPENROUTER_API_KEY` | optional | Enables AI triage summaries — stubbed (returns `None`) when absent |
| `OPENROUTER_MODEL` | optional | Defaults to `anthropic/claude-haiku-4.5` |

Outside `DEMO_MODE`, Athena **refuses to start** if the four production
variables are unset, rather than falling back to weak defaults.

---

## Team & roles

Real accounts, not one shared login. Three roles:

| Role | Can do |
|---|---|
| `viewer` | Read everything, change nothing |
| `operator` | + scan URLs, quarantine/unquarantine, resolve findings, trigger AI triage, sync threat intel |
| `admin` | + delete products, manage policies, manage team members |

The first user is bootstrapped from `DASH_USER`/`DASH_PASS` on first startup
(a one-time thing — restarting the process never resets an existing admin's
password). Manage the rest from the **Team** page (admin-only), or via
`/api/users`. The system won't let you delete or demote the last admin
account, and won't let you delete the account you're currently logged in as.

Passwords are PBKDF2-SHA256 (200k iterations, stdlib `hashlib` — no new
dependency), salted per-password, verified in constant time. Every write
action's audit-log entry now names the real user who did it, not a fixed
`"operator"` placeholder.

## Security notes

Read this before putting Athena anywhere other than localhost.

1. **`DEMO_MODE=1` means `admin` / `admin`** and fixed demo secrets. It is for
   local evaluation only. Never expose a demo-mode instance.
2. **Generate real secrets.** `DASHBOARD_SECRET` and `SECRET_KEY` should be
   long random values, not passphrases:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
3. **`SECRET_KEY` is shared with every agent.** Anyone holding it can submit
   findings as any product. Treat it as a credential and rotate it.
4. **`AUTH_DISABLED=1` removes authentication entirely.** Local development
   only.
5. **Run behind TLS.** Session cookies protect the dashboard; over plaintext
   HTTP they are interceptable.
6. **The database is unencrypted SQLite.** It holds your security posture — a
   useful roadmap to an attacker. Protect the file.
7. **Login is rate-limited** to 10 attempts per minute per IP, and credentials
   are compared in constant time.
8. **Only scan what you are authorised to scan.**

---

## Project layout

```
Athena/
├── dashboard.py          Flask app — routes, auth, SSE, ingest
├── db.py                 SQLite schema and queries
├── web_scanner.py        Passive URL scanner
├── risk_scorer.py        Risk formula
├── policy_engine.py      Condition matching and actions
├── report.py             HTML report generator
├── ai_triage.py          Optional AI finding summaries (OpenRouter)
├── agents/
│   ├── agent_auth.py     Shared HMAC signing
│   ├── product_sim.py    Demo event generator
│   └── nvd_sync.py       NVD CVE cache (free tier)
├── frontend/             React dashboard (Vite) — `npm run build` → dist/
├── docs/
│   ├── WHITEPAPER.md          Technical whitepaper (as-built 0.1.0)
│   ├── PRD.md                 Product requirements
│   ├── FOC.md                 Full operational capability / go-live
│   ├── security-protocol.md   Auth, SSRF, policy evaluation — mechanism by mechanism
│   └── whitepaper.html        Standalone HTML overview (legacy reading copy)
├── data/                 SQLite database
├── reports/              Generated reports
├── SECURITY.md           Vulnerability disclosure for Athena itself
├── CHANGELOG.md
└── LICENSE               MIT
```

Dependencies: **Flask only.** Everything else is standard library —
including DNS, which goes over DNS-over-HTTPS via `urllib` so no resolver
library is needed and behaviour is identical across operating systems.

---

## Testing

Each module carries a self-test — no framework, no fixtures.

```bash
python web_scanner.py                     # URL parsing, DNS logic, SSRF guard (network stubbed)
python risk_scorer.py                     # scoring maths
python report.py                          # rendering and HTML escaping
python ai_triage.py                       # stub path when no API key (no network call)
python policy_engine.py                   # condition matching, incl. ordinal severity_gte
python -c "import db; db._dedup_selftest()"   # NULL-safe deduplication
```

Each guards a bug that actually occurred:

- `ftp://host` was silently rewritten to `https://ftp://host` instead of rejected.
- Medium and low findings scored zero, so a product with dozens of them read as clean.
- Deduplication compared `line_num = 0` against `NULL`; since `NULL = 0` is never
  true in SQL, every re-scan duplicated every finding.
- DNS checks ran against bare IP addresses, reporting SPF/DMARC/CAA "absent"
  for targets where those concepts don't apply.
- A risk-threshold policy evaluated against a stale score: `/api/scan`
  recomputed risk once *after* its finding loop, but evaluated policies
  *inside* it — fixed by recomputing before each evaluation, not after all of them.

---

## Limitations

Stated plainly, because a security tool that overstates its coverage is worse
than one that admits its edges.

- **Scanning is root-URL only.** No crawling, so a subpage serving different
  headers will not be seen.
- **No JavaScript bundle analysis.** For single-page apps, build-time secrets
  leaking into client bundles is a common real vulnerability, and Athena does
  not currently look for it.
- **Passive only.** No authentication testing, input fuzzing, or business-logic
  checks. A clean Athena report is not a penetration test.
- **Enforcement is advisory.** Athena records quarantine state; your pipeline
  must poll and honour it.
- **Single-node SQLite.** Fine for a team; not built for horizontal scale.

---

## Contributing

Every change should keep the selftest suite green — CI runs it on every push
and PR. To check locally before pushing:

```bash
python web_scanner.py && python risk_scorer.py && python report.py
python -c "import db; db._dedup_selftest()"
```

Found a real vulnerability in Athena itself? See [SECURITY.md](SECURITY.md).

For how auth, the policy engine, and the SSRF guard actually work
mechanism-by-mechanism, see [docs/security-protocol.md](docs/security-protocol.md).
The product specification is [docs/PRD.md](docs/PRD.md). The technical overview
is [docs/WHITEPAPER.md](docs/WHITEPAPER.md). Full operational capability
(when a deployment may be called production-ready) is [docs/FOC.md](docs/FOC.md).

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, ship it commercially; just
keep the copyright notice.
