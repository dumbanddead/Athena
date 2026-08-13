# Security Policy

Athena flags missing vulnerability-disclosure channels in the sites it scans
(`MISS-SECURITYTXT`). Having none of its own would be a bit rich, so:

## Reporting a vulnerability

Open a private security advisory on this repository
(**Security → Advisories → New draft advisory**), or open an issue if that's
unavailable — please don't include exploit details in a public issue.

Include: the affected version/commit, steps to reproduce, and what you'd
expect to happen instead.

## Scope

In scope: anything in this repository — the Flask app, the scanner, the
policy engine, the report generator.

Out of scope: sites you scan *with* Athena. Athena is a tool; the security
posture of a target you point it at is between you and that target's owner.
Only scan hosts you own or are explicitly authorised to test.

## Known, deliberate boundaries

These are documented limitations, not bugs — see the README's Limitations
section for the full list:

- Single-node SQLite, unencrypted at rest
- `DEMO_MODE=1` uses fixed credentials (`admin`/`admin`) and is explicitly
  localhost-only
- Passive scanning only — no authentication testing, no exploitation
- `/api/scan` refuses loopback/private/internal targets unless the caller
  explicitly opts in (`allow_internal: true`) — this is intentional SSRF
  protection, not an oversight to report

## Response

This is a small, actively-developed project — no formal SLA, but reports
get read and acknowledged.
