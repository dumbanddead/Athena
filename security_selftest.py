"""
Security self-test — Athena verifying its own hardening, automatically.

Unlike the other *_selftest()s in this repo (pure functions, no network),
this one needs a live Athena instance: it scans Athena with its own scanner
and directly asserts the specific invariants a passive header scan can't
fully characterize (cookie flags, SSRF guard behaviour, rate limiting).

This formalizes what was previously a one-off manual check ("scan Athena
against itself") into something that fails loudly and specifically if any
of these regress, instead of relying on someone remembering to re-check.

Usage:
    python dashboard.py &          # DEMO_MODE=1, some other shell
    python security_selftest.py    # asserts, prints a report, exits 1 on failure
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import web_scanner

FAILURES = []


def check(label, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {label}" + (f" — {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(label)
    return condition


def _request(method, url, body=None, cookie=""):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", "Cookie": cookie})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read()


def run(base_url: str):
    print(f"Security self-test against {base_url}\n")

    # ── 1. Self-scan: Athena's own headers, via its own scanner ────────────
    print("Self-scan (web_scanner.py against Athena's own dashboard):")
    result = web_scanner.scan(base_url, allow_internal=True)
    # NO-TLS is expected and correct for a loopback dev instance — flagging
    # it here would be the same mistake as treating a localhost scan's
    # DNS/TLS findings as real gaps, which this project has already caught
    # itself doing once this session. It only matters once this scan target
    # is the real public deployment, not 127.0.0.1.
    host = urllib.parse.urlsplit(base_url).hostname
    ignorable = {"NO-TLS"} if web_scanner._is_internal_target(host) else set()
    high_or_worse = [f for f in result["findings"]
                     if f["severity"] in ("critical", "high") and f["rule_id"] not in ignorable]
    check("No critical/high findings on Athena's own dashboard",
          len(high_or_worse) == 0,
          "; ".join(f["title"] for f in high_or_worse))
    for f in result["findings"]:
        print(f"    [{f['severity']:<8}] {f['title']}")

    # ── 2. Security headers present on the wire ─────────────────────────────
    print("\nSecurity headers:")
    status, headers, _ = _request("GET", base_url + "/")
    lower = {k.lower(): v for k, v in headers.items()}
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options",
             "referrer-policy", "permissions-policy",
             "cross-origin-opener-policy", "cross-origin-resource-policy"):
        check(f"{h} present", h in lower)

    # ── 3. Session cookie flags ──────────────────────────────────────────────
    print("\nSession cookie:")
    # The rate-limit check below deliberately exhausts the login bucket for
    # this IP. A run within 60s of a previous run's burst inherits that
    # exhaustion — not a regression, just this script being thorough with
    # itself. Back off and retry rather than reporting a false failure.
    for attempt in range(4):
        status, headers, body = _request("POST", base_url + "/api/auth/login",
                                         {"username": "admin", "password": "admin"})
        if status != 429:
            break
        wait = 15 * (attempt + 1)
        print(f"    (rate-limited from a previous run — waiting {wait}s and retrying)")
        time.sleep(wait)
    set_cookie = headers.get("Set-Cookie", "")
    check("Login succeeds with demo credentials", status == 200, f"status={status}")
    check("Cookie has HttpOnly", "HttpOnly" in set_cookie)
    check("Cookie has SameSite", "SameSite" in set_cookie)
    session_cookie = set_cookie.split(";")[0]

    # ── 4. Auth actually gates the API ───────────────────────────────────────
    print("\nAuthentication gate:")
    status, _, _ = _request("GET", base_url + "/api/products")
    check("Unauthenticated request to /api/products is rejected", status == 401, f"status={status}")

    status, _, _ = _request("POST", base_url + "/api/auth/login",
                            {"username": "admin", "password": "definitely-wrong"})
    check("Wrong password is rejected", status == 401, f"status={status}")

    # ── 5. SSRF guard on /api/scan ───────────────────────────────────────────
    print("\nSSRF guard:")
    status, _, body = _request("POST", base_url + "/api/scan",
                               {"url": "http://127.0.0.1:5050"}, cookie=session_cookie)
    check("Internal scan target rejected without allow_internal", status == 400, f"status={status}")
    try:
        err = json.loads(body).get("error", "")
        check("Rejection names the actual reason", "loopback" in err or "private" in err or "internal" in err)
    except Exception:
        check("Rejection body is valid JSON", False)

    # ── 6. Rate limiting on login ─────────────────────────────────────────────
    print("\nRate limiting (11 rapid login attempts):")
    statuses = []
    for _ in range(11):
        s, _, _ = _request("POST", base_url + "/api/auth/login",
                           {"username": "admin", "password": "wrong"})
        statuses.append(s)
    check("At least one attempt in a burst of 11 is rate-limited (429)",
          429 in statuses, f"statuses seen: {sorted(set(statuses))}")

    # ── Summary ───────────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    if FAILURES:
        print(f"FAILED — {len(FAILURES)} check(s) did not pass:")
        for f in FAILURES:
            print(f"  - {f}")
        return False
    print("ALL CHECKS PASSED")
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:5050")
    args = parser.parse_args()

    try:
        urllib.request.urlopen(args.base_url + "/health", timeout=5)
    except Exception as e:
        print(f"Cannot reach {args.base_url} — is dashboard.py running? ({e})")
        sys.exit(2)

    ok = run(args.base_url)
    sys.exit(0 if ok else 1)
