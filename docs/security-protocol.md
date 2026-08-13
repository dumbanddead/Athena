# Athena Security Protocol

This document specifies *how* Athena authenticates, authorizes, evaluates,
and responds — the mechanisms, not the feature list. For what Athena can and
can't detect, see the [README](../README.md#limitations). For reporting a
vulnerability in Athena itself, see [SECURITY.md](../SECURITY.md).

---

## 1. Authentication

### 1.1 Dashboard sessions

- Credentials compared with `hmac.compare_digest` — constant-time, so
  response timing can't be used to guess a password character-by-character.
- Login is rate-limited to 10 attempts/minute per source IP
  (`dashboard.py::_rate_limit`, bucket `"login"`).
- Session cookie carries `HttpOnly` (unreadable by page JavaScript, closing
  the main XSS-to-cookie-theft path) and `SameSite=Lax` (not sent on
  cross-site requests, the primary CSRF mitigation) unconditionally.
  `Secure` (HTTPS-only) is set on every request path except `DEMO_MODE`,
  which is documented as localhost-only.
- `DEMO_MODE=1` is the only condition under which fixed credentials
  (`admin`/`admin`) and fixed secrets are permitted. Outside demo mode,
  startup fails closed — `DASH_USER`, `DASH_PASS`, `DASHBOARD_SECRET`, and
  `SECRET_KEY` must all be explicitly set, or the process refuses to start
  rather than silently falling back to something weak.

### 1.2 Agent ingest (`/api/ingest`)

Agents authenticate with HMAC-SHA256, not a bearer token:

```
token = HMAC-SHA256(SECRET_KEY, "{product_id}:{timestamp}:{body_hash}")
```

- `body_hash` is SHA-256 over the payload serialized with sorted keys and no
  whitespace, so both sides compute an identical digest regardless of key
  order.
- `timestamp` must be within **60 seconds** of server time
  (`agents/agent_auth.py::verify_token`) — a captured request cannot be
  replayed once that window closes.
- The server recomputes the expected token and compares with
  `hmac.compare_digest`.
- `SECRET_KEY` is shared across every agent talking to one Athena instance.
  Anyone holding it can submit findings — including ones that trigger
  quarantine or deploy-block — as any product. It must be handled as a
  credential: not logged, not committed, rotated on suspected exposure.

### 1.3 Deploy-gate endpoint (`/api/products/<id>/status`)

Deliberately **unauthenticated**. A CI pipeline needs to poll this before
every deploy without provisioning a credential into every build. It only
*exposes* `quarantined`/`deploy_blocked`/`risk_score` — read-only, and none
of those three values are sensitive on their own.

---

## 2. Authorization scope (SSRF)

`/api/scan` accepts an arbitrary URL from an authenticated session and
fetches it. Left unguarded, that is a standing SSRF primitive — a logged-in
user could point Athena at `169.254.169.254` (cloud instance metadata) or
any internal-only service and read the response back through scan findings.

**Protocol:** `web_scanner._is_internal_target()` resolves the target host
and rejects it if any resolved address is loopback, private, link-local, or
otherwise non-routable — **before** any request is sent. The caller must
explicitly pass `allow_internal: true` to scan something on Athena's own
network. This is opt-in per request, not a global setting, so it can't be
switched on once and forgotten. Scans are additionally rate-limited to
5/minute per IP.

---

## 3. Data classification

| Data | Sensitivity | Storage |
|---|---|---|
| Session cookie | Credential-equivalent | Signed, `HttpOnly`, client-side only |
| `SECRET_KEY` / `DASHBOARD_SECRET` | Credential | Environment variable / local `.env` (gitignored) |
| `SLACK_WEBHOOK_URL` / `GITHUB_TOKEN` / `OPENROUTER_API_KEY` | Credential | Same — never committed, never logged |
| Findings, risk scores, action log | Operational — describes your own security posture | SQLite, unencrypted at rest |
| Scanned-site response bodies | Transient | Held in memory during a scan only; never persisted verbatim |

**The database itself is the highest-value target in this system.** It is a
structured map of every weakness Athena has found in everything it
monitors. File-system permissions on `data/athena.db` are the actual control
here — Athena has no application-level encryption at rest.

---

## 4. Policy evaluation protocol

A policy is a condition object matched with AND logic against one finding
plus its product's current state (`policy_engine._matches`):

- Exact match on any field (`finding.severity`, `finding.source`,
  `product.environment`, …)
- `_gte` suffix for numeric comparison (`finding.cvss_gte`,
  `product.risk_score_gte`)
- `finding.severity_gte` is the one field compared *ordinally* rather than
  numerically — `low < medium < high < critical` — so "high or worse" is
  one condition instead of enumerating exact severities

**Evaluation is synchronous and per-finding**, called immediately after each
finding is inserted, with the product's risk score already recomputed for
*that* finding. This ordering is load-bearing: a `product.risk_score_gte`
policy must see the score as of this event, not a stale value from before
it. (`dashboard.py` recomputes risk inside the per-finding loop in
`/api/scan` for exactly this reason — see the comment there for the bug this
fixed.)

**Default policies ship idempotently.** `seed_default_policies()` checks
each default by name and inserts only what's missing, so adding a new
default in code reaches every existing installation on next startup instead
of only affecting a database that was empty at first run.

### 4.1 What "quarantine" and "block deploy" actually do

Both are **state, not enforcement**. Athena sets `quarantined=1` or
`deploy_blocked=1` on the product row and exposes it via the status
endpoint (§1.3). Athena does not sit in a network or deploy path — your CI
pipeline or gateway has to check that state and act on it. This is
documented, not accidental: see the README's Limitations section.

### 4.2 Alert integrity

Every alert path — Slack, GitHub, AI triage — degrades to a logged stub
when its credential is absent, and every dispatch (real or stubbed) is
written to `action_log`. There is no code path where a policy "fires" and
nothing is recorded. If an alert never reached Slack, the log says
`slack_notify_stub`, not `slack_notify` — the two are never conflated.

---

## 5. AI triage — trust boundary

`ai_triage.py` calls an external model (via OpenRouter) with finding data
and returns a natural-language summary. This summary is:

- **Never used in condition matching.** Policies evaluate deterministic
  fields only (`_matches` never reads `ai_summary`). A hallucinated
  detail in a summary cannot cause a quarantine or deploy-block.
- **Persisted as an annotation**, not a replacement — the underlying
  finding (severity, CVSS, title) is unchanged by triage.
- **Best-effort and fail-open.** Any failure (no key, timeout, malformed
  response) returns `None` silently; the raw finding and alert still go out
  with no summary attached, never blocked waiting on the AI call.
- Labelled explicitly wherever it's shown (`_AI triage:_` prefix in Slack,
  a distinctly colored block in the report and dashboard) so it's never
  visually confused with a verified fact.

---

## 6. Detection standard citations

Findings carry a `standard_ref` only where a real published standard
applies — sourced from the current CWE Top 25 and OWASP API Security Top
10 (see README § Detection standards for the exact mapping and citations).
No citation is fabricated to make a finding look more authoritative than it
is; most rule IDs (soft-404, missing `security.txt`) have none, by design.

---

## 7. Incident response — what happens when something fires

1. A finding is inserted (via `/api/ingest` or `/api/scan`).
2. Risk score recomputes for that product.
3. Every enabled policy is evaluated against the new finding + current
   product state.
4. Matching policies dispatch their actions in order; each action's outcome
   (success, stub, or failure) is written to `action_log` regardless of
   which it was.
5. A `finding` event broadcasts over SSE (`/api/stream`) to any open
   dashboard.
6. CI/CD systems that poll `/api/products/<id>/status` see the updated
   `quarantined`/`deploy_blocked` state on their next check — there is no
   push notification to a pipeline; polling is the contract.

If you need faster-than-poll response for deploy blocking, that's a gap:
wire a policy action that calls your CI system directly, following the
`_slack_notify` pattern in `policy_engine.py` as a template.
