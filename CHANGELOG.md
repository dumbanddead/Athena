# Changelog

## [0.1.0] — 2026-08-13

Initial release.

### Added
- Passive web scanner — security headers, TLS, cookies, CORS, sensitive
  paths, DNS (SPF/DMARC/CAA), with a soft-404 fingerprint that suppresses
  false "exposed file" hits on single-page apps
- HMAC-authenticated agent ingest API for dependency/SAST/secret/auth findings
- Deterministic CVSS-weighted risk scoring (0–100 per product)
- Policy engine — JSON condition rules that quarantine a product, block a
  deploy, or notify Slack/GitHub, with honest stub logging when no
  credentials are configured
- Self-contained HTML report generator with per-finding remediation guidance
- Live dashboard (SSE) — products, findings, scan, reports, policies, audit log
- SSRF guard on the scan endpoint — loopback/private/internal targets
  blocked by default, explicit opt-in required
- Self-hardening security headers (CSP, X-Frame-Options, COOP, CORP, etc.)
  on Athena's own dashboard
- Session cookie hardening (`HttpOnly`, `SameSite=Lax`, `Secure` outside demo mode)
- Per-endpoint rate limiting (login, scan)
- MIT license, CI running the full selftest suite on every push

### Fixed during development (kept here since each guards a real regression)
- Deduplication silently failed on any omitted field — `NULL = 0` is never
  true in SQL, so every re-scan duplicated every finding
- Risk formula scored only critical/high static findings — a product with
  dozens of medium-severity findings still reported `0.0`
- DNS checks ran against bare IP addresses, reporting SPF/DMARC/CAA as
  "absent" for targets where those concepts don't apply
- `/api/scan` re-queried a 200-row table per finding to find "the newest
  one" instead of fetching it by primary key — both slow and race-prone
