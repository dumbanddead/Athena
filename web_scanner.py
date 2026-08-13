"""
Passive web security scanner.

Sends ordinary GET/HEAD requests and inspects what comes back — response
headers, TLS parameters, cookie flags, and which well-known paths resolve.
It does not fuzz inputs, brute-force, or attempt exploitation; every request
is one a normal browser could make.

Soft-404 handling is the important part: many SPAs return 200 with index.html
for *every* unknown path, which naively reads as "/.env is exposed!". The
scanner fingerprints that fallback first and suppresses those false positives.
"""

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

UA = "Athena-Scanner/1.0 (+passive security header check)"
TIMEOUT = 15

# Paths worth knowing about. Findings from these are only raised when the
# response is genuinely distinct from the site's catch-all page.
SENSITIVE_PATHS = [
    ("/.env",                  "critical", "Environment file exposed"),
    ("/.git/config",           "critical", "Git repository config exposed"),
    ("/.git/HEAD",             "critical", "Git repository metadata exposed"),
    ("/package.json",          "low",      "package.json exposed"),
    ("/composer.json",         "low",      "composer.json exposed"),
    ("/wp-config.php.bak",     "critical", "WordPress config backup exposed"),
    ("/.aws/credentials",      "critical", "AWS credentials file exposed"),
    ("/backup.sql",            "critical", "Database dump exposed"),
    ("/.DS_Store",             "low",      "macOS .DS_Store exposed"),
    ("/server-status",         "medium",   "Apache server-status exposed"),
]

INFO_PATHS = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]

# header -> (severity, title, why it matters)
REQUIRED_HEADERS = {
    "content-security-policy": (
        "high", "Missing Content-Security-Policy header",
        "No CSP is returned, so the browser has no allowlist for script sources. "
        "CSP is the primary defence-in-depth control against cross-site scripting."),
    "x-frame-options": (
        "medium", "Missing X-Frame-Options / frame-ancestors",
        "The page can be embedded in an iframe on an attacker-controlled origin, "
        "enabling clickjacking against any interactive element."),
    "x-content-type-options": (
        "low", "Missing X-Content-Type-Options: nosniff",
        "Browsers may MIME-sniff responses and execute a file as a type other than "
        "the one declared."),
    "referrer-policy": (
        "low", "Missing Referrer-Policy header",
        "Full referrer URLs including path and query string are sent to third-party "
        "origins by default."),
    "permissions-policy": (
        "low", "Missing Permissions-Policy header",
        "Camera, microphone, and geolocation are not explicitly denied, so embedded "
        "third-party frames inherit permission to request them."),
    # Cross-origin isolation headers — both are in OWASP's current Secure
    # Headers set (owasp.org/www-project-secure-headers) but are newer and
    # less universally deployed than CSP/HSTS, so they're rated low rather
    # than medium: their absence is a hardening gap, not an active exposure.
    "cross-origin-opener-policy": (
        "low", "Missing Cross-Origin-Opener-Policy header",
        "Without COOP, this page can share a browsing context group with a "
        "cross-origin popup or opener, which is the precondition for "
        "Spectre-class side-channel attacks that read cross-origin memory."),
    "cross-origin-resource-policy": (
        "low", "Missing Cross-Origin-Resource-Policy header",
        "Without CORP, resources on this origin can be loaded cross-site by "
        "default, which is what enables Spectre-style attacks to pull this "
        "response into an attacker-controlled process in the first place."),
}

DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]

# ── Standard citations ──────────────────────────────────────────────────────
# Sourced from the actual published lists (not asserted from memory):
#   CWE Top 25 2024  — cwe.mitre.org/top25/archive/2024/2024_top25_list.html
#   OWASP API Top 10 — owasp.org/API-Security/editions/2023/en/0x11-t10/
# Only mapped where the fit is real. Header/CORS/cookie misconfiguration is
# OWASP's own textbook example of API8:2023; version/path disclosure is
# CWE-200 by definition. DNS findings (SPF/DMARC/CAA) aren't application
# weaknesses in either list, so they cite the actual defining RFC instead of
# being forced into a standard that doesn't cover them.
_EXACT_STANDARD_REFS = {
    "HDR-CONTENT-SECURITY-P": "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-X-FRAME-OPTIONS":    "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-X-CONTENT-TYPE-OPT": "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-REFERRER-POLICY":    "CWE-200 (Exposure of Sensitive Information); OWASP API8:2023",
    "HDR-PERMISSIONS-POLICY": "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-CROSS-ORIGIN-OPENE": "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-CROSS-ORIGIN-RESOU": "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-HSTS":     "OWASP API8:2023 (Security Misconfiguration)",
    "HDR-HSTSCFG":  "OWASP API8:2023 (Security Misconfiguration)",
    "CORS-WILD":    "OWASP API8:2023 (Security Misconfiguration)",
    "COOKIE-FLAGS": "OWASP API8:2023 (Security Misconfiguration)",
    "INFO-DISCLOSE": "CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)",
    "NO-TLS":     "OWASP API8:2023 (Security Misconfiguration)",
    "TLS-OLD":    "OWASP API8:2023 (Security Misconfiguration)",
    "DNS-SPF":     "RFC 7208 (Sender Policy Framework)",
    "DNS-SPFALL":  "RFC 7208 (Sender Policy Framework)",
    "DNS-DMARC":     "RFC 7489 (DMARC)",
    "DNS-DMARCNONE": "RFC 7489 (DMARC)",
    "DNS-SPFDMARC":  "RFC 7208 + RFC 7489",
    "DNS-CAA": "RFC 8659 (CAA Resource Record)",
}


def _standard_ref_for(rule_id: str):
    if rule_id in _EXACT_STANDARD_REFS:
        return _EXACT_STANDARD_REFS[rule_id]
    if rule_id.startswith("EXPOSE-"):
        return "CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)"
    return None   # no forced citation — most rule_ids (soft-404, security.txt, TLS expiry) genuinely have none


class ScanError(Exception):
    pass


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_internal_target(host: str) -> bool:
    """True if `host` — or anything it resolves to — is loopback, private,
    link-local, or otherwise not a routable public address.

    SSRF guard: /api/scan lets a logged-in user hand Athena an arbitrary URL
    and Athena fetches it. Without this check that's a standing invitation to
    point the server at its own cloud-metadata endpoint or an internal-only
    service and read the response back through the scan results.
    """
    candidates = [host]
    try:
        for info in socket.getaddrinfo(host, None):
            candidates.append(info[4][0])
    except socket.gaierror:
        pass   # unresolvable — not our call to make; scan() will fail on its own
    for c in candidates:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


# ── DNS over HTTPS ────────────────────────────────────────────────────────────
# Python's stdlib has no DNS resolver, and platform tools (nslookup/dig) differ
# in output format. DoH over urllib keeps this dependency-free and identical
# across OSes. Two providers so one being blocked doesn't fail the check.
DOH_ENDPOINTS = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
]


def _dns_query(name: str, rtype: str):
    """Return a list of record strings, or None if every resolver failed.

    None means 'could not determine' and must NOT be reported as 'absent' —
    conflating the two produces confident findings from a failed lookup.
    """
    qs = urllib.parse.urlencode({"name": name, "type": rtype})
    for base in DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                f"{base}?{qs}",
                headers={"Accept": "application/dns-json", "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                import json as _json
                data = _json.loads(r.read().decode())
            out = []
            for ans in data.get("Answer", []):
                val = str(ans.get("data", ""))
                # TXT values arrive quoted and may be split into chunks
                val = "".join(re.findall(r'"([^"]*)"', val)) or val
                out.append(val.strip())
            return out
        except Exception:
            continue
    return None


def _check_dns(host: str, findings: list, info: dict):
    """SPF / DMARC / CAA. Appends findings in place."""
    # Email records live on the registrable domain, not the www label.
    domain = host[4:] if host.lower().startswith("www.") else host
    info["dns_domain"] = domain

    # ── SPF
    txt = _dns_query(domain, "TXT")
    if txt is None:
        info["spf"] = "lookup failed"
    else:
        spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
        info["spf"] = spf or "absent"
        if not spf:
            findings.append({
                "rule_id": "DNS-SPF", "severity": "medium",
                "title": "No SPF record published",
                "detail": f"{domain} publishes no v=spf1 TXT record, so receiving mail "
                          "servers have no list of hosts authorised to send as this "
                          "domain. This makes the domain easier to spoof in phishing "
                          "that appears to come from you.",
            })
        elif re.search(r"[?+]all\s*$", spf):
            findings.append({
                "rule_id": "DNS-SPFALL", "severity": "high",
                "title": "SPF record ends in +all or ?all",
                "detail": f"The SPF record ({spf}) does not restrict senders — "
                          "'+all' authorises every host on the internet to send as this "
                          "domain, which defeats the purpose of publishing SPF. Use "
                          "'-all' (reject) or '~all' (softfail).",
            })

    # ── DMARC
    dmarc_txt = _dns_query(f"_dmarc.{domain}", "TXT")
    if dmarc_txt is None:
        info["dmarc"] = "lookup failed"
    else:
        dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), None)
        info["dmarc"] = dmarc or "absent"
        if not dmarc:
            findings.append({
                "rule_id": "DNS-DMARC", "severity": "medium",
                "title": "No DMARC record published",
                "detail": f"_dmarc.{domain} has no policy, so receivers get no "
                          "instruction on how to treat mail that fails authentication, "
                          "and you receive no reports on abuse of your domain.",
            })
        else:
            pol = re.search(r"\bp\s*=\s*(none|quarantine|reject)", dmarc, re.I)
            policy = pol.group(1).lower() if pol else "none"
            info["dmarc_policy"] = policy
            if policy == "none":
                findings.append({
                    "rule_id": "DNS-DMARCNONE", "severity": "low",
                    "title": "DMARC policy is p=none (monitoring only)",
                    "detail": "A DMARC record exists but its policy is 'none', so "
                              "failing mail is still delivered normally. It reports "
                              "abuse without preventing it. Move to quarantine, then "
                              "reject, once reports look clean.",
                })
            # SPF absent while DMARC enforces => authentication rests on DKIM alone
            if policy in ("quarantine", "reject") and info.get("spf") == "absent":
                findings.append({
                    "rule_id": "DNS-SPFDMARC", "severity": "medium",
                    "title": f"DMARC enforces (p={policy}) but no SPF record exists",
                    "detail": "With SPF absent the SPF half of DMARC can never pass, so "
                              "authentication depends entirely on DKIM. Any legitimate "
                              "mail path that does not sign with DKIM will be "
                              f"{policy}d. Publish SPF to restore both paths.",
                })

    # ── CAA
    caa = _dns_query(domain, "CAA")
    if caa is None:
        info["caa"] = "lookup failed"
    else:
        info["caa"] = caa or "absent"
        if not caa:
            findings.append({
                "rule_id": "DNS-CAA", "severity": "low",
                "title": "No CAA record published",
                "detail": f"{domain} does not restrict which certificate authorities "
                          "may issue for it, so any public CA can. A CAA record limits "
                          "the blast radius if a CA is tricked into mis-issuing.",
            })


def _normalise(url: str) -> str:
    url = url.strip()
    # Reject a non-web scheme outright; only add https:// when none was given,
    # otherwise "ftp://x" silently becomes "https://ftp://x".
    scheme_match = re.match(r"^([a-z][a-z0-9+.\-]*)://", url, re.I)
    if scheme_match:
        if scheme_match.group(1).lower() not in ("http", "https"):
            raise ScanError("Only http and https URLs can be scanned")
    else:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if not parts.netloc:
        raise ScanError("Could not parse a hostname from that URL")
    if parts.scheme not in ("http", "https"):
        raise ScanError("Only http and https URLs can be scanned")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _get(url, method="GET"):
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, dict(r.headers), r.read(200_000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), (e.read(50_000) if e.fp else b"")
    except urllib.error.URLError as e:
        raise ScanError(f"Could not reach the host: {e.reason}")
    except (socket.timeout, TimeoutError):
        raise ScanError("Request timed out")
    except Exception as e:
        raise ScanError(f"Request failed: {e}")


def _tls_info(host, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                not_after = cert.get("notAfter")
                days = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", ())).get(
                    "organizationName", "unknown")
                return {"protocol": ss.version(), "cipher": ss.cipher()[0],
                        "issuer": issuer, "expires_in_days": days}
    except Exception as e:
        return {"error": str(e)}


def scan(url: str, allow_internal: bool = False) -> dict:
    url = _normalise(url)
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname

    if not allow_internal and _is_internal_target(host):
        raise ScanError(
            f"'{host}' resolves to a loopback/private/internal address. "
            "Athena won't fetch it by default — that's the SSRF path where a "
            "logged-in user points the scanner at internal infrastructure or "
            "a cloud metadata endpoint. Pass allow_internal=True (CLI: "
            "--allow-internal) only when you deliberately mean to scan "
            "something on your own network, e.g. Athena's own dev server."
        )

    findings = []
    info = {}

    status, headers, body = _get(url)
    lower = {k.lower(): v for k, v in headers.items()}
    info["status"] = status
    info["server"] = lower.get("server", "unknown")
    info["content_length"] = len(body)

    # ── Fingerprint the catch-all so sensitive-path checks can't false-positive
    probe = f"{parts.scheme}://{parts.netloc}/athena-probe-{'x' * 12}-404"
    try:
        p_status, _, p_body = _get(probe)
    except ScanError:
        p_status, p_body = None, None
    soft404 = p_status == 200
    info["soft_404"] = soft404

    if soft404:
        findings.append({
            "rule_id": "WEB-404", "severity": "low",
            "title": "Soft-404: unknown paths return HTTP 200",
            "detail": "Requests for paths that do not exist return 200 with the "
                      "application shell instead of 404. This masks genuine broken "
                      "links, pollutes search indexing, and makes it harder to tell "
                      "real exposure from routing fallback.",
        })

    # ── Missing security headers
    has_csp = "content-security-policy" in lower
    for hdr, (sev, title, detail) in REQUIRED_HEADERS.items():
        if hdr in lower:
            continue
        # A CSP frame-ancestors directive substitutes for X-Frame-Options
        if hdr == "x-frame-options" and has_csp and "frame-ancestors" in lower.get(
                "content-security-policy", "").lower():
            continue
        findings.append({"rule_id": f"HDR-{hdr[:18].upper()}", "severity": sev,
                         "title": title, "detail": detail})

    # ── HSTS quality (https only)
    if parts.scheme == "https":
        hsts = lower.get("strict-transport-security")
        if not hsts:
            findings.append({
                "rule_id": "HDR-HSTS", "severity": "medium",
                "title": "Missing Strict-Transport-Security header",
                "detail": "Without HSTS a first visit over plaintext HTTP can be "
                          "intercepted and downgraded before the redirect to HTTPS.",
            })
        else:
            info["hsts"] = hsts
            gaps = []
            m = re.search(r"max-age=(\d+)", hsts)
            if m and int(m.group(1)) < 15552000:
                gaps.append(f"max-age is {m.group(1)}s (under the recommended 6 months)")
            if "includesubdomains" not in hsts.lower():
                gaps.append("includeSubDomains is absent, so subdomains stay downgradable")
            if "preload" not in hsts.lower():
                gaps.append("preload is absent")
            if gaps:
                findings.append({
                    "rule_id": "HDR-HSTSCFG", "severity": "low",
                    "title": "HSTS present but incompletely configured",
                    "detail": "HSTS is set (" + hsts + ") but: " + "; ".join(gaps) + ".",
                })

    # ── CORS
    acao = lower.get("access-control-allow-origin")
    if acao == "*":
        creds = lower.get("access-control-allow-credentials", "").lower() == "true"
        findings.append({
            "rule_id": "CORS-WILD",
            "severity": "high" if creds else "medium",
            "title": "Wildcard CORS: Access-Control-Allow-Origin: *",
            "detail": ("Wildcard origin combined with Allow-Credentials: true lets any "
                       "site read authenticated responses — this is directly exploitable."
                       if creds else
                       "Any origin can read responses from this host. Impact is limited "
                       "while the content is public and unauthenticated, but it becomes a "
                       "data-exposure path as soon as an authenticated endpoint shares "
                       "this origin."),
        })

    # ── Cookie flags
    raw_cookies = headers.get("Set-Cookie")
    if raw_cookies:
        c = raw_cookies.lower()
        missing = [flag for flag, tok in
                   (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                   if tok not in c]
        if missing:
            findings.append({
                "rule_id": "COOKIE-FLAGS", "severity": "medium",
                "title": f"Cookie set without {', '.join(missing)}",
                "detail": "Cookies missing Secure can traverse plaintext HTTP; missing "
                          "HttpOnly are readable by JavaScript during an XSS; missing "
                          "SameSite are sent on cross-site requests, enabling CSRF.",
            })

    # ── Version disclosure
    disclosed = {h: lower[h] for h in DISCLOSURE_HEADERS
                 if h in lower and re.search(r"\d+\.\d+", lower[h])}
    if disclosed:
        findings.append({
            "rule_id": "INFO-DISCLOSE", "severity": "low",
            "title": "Software version disclosed in response headers",
            "detail": "Headers reveal exact versions (" +
                      ", ".join(f"{k}: {v}" for k, v in disclosed.items()) +
                      "), letting an attacker match known CVEs without probing.",
        })

    # ── Sensitive paths (suppressed when the site soft-404s)
    exposed = []
    for path, sev, title in SENSITIVE_PATHS:
        try:
            s, _, b = _get(f"{parts.scheme}://{parts.netloc}{path}")
        except ScanError:
            continue
        if s != 200:
            continue
        if soft404 and p_body is not None and b == p_body:
            continue  # identical to the catch-all — routing fallback, not exposure
        exposed.append(path)
        findings.append({
            "rule_id": f"EXPOSE-{path.strip('/').replace('/', '-').upper()[:20]}",
            "severity": sev, "title": f"{title} at {path}",
            "detail": f"GET {path} returned HTTP 200 with content distinct from the "
                      f"site's default page ({len(b)} bytes). Verify manually and "
                      f"block this path at the web server or CDN.",
        })
    info["exposed_paths"] = exposed

    # ── Informational endpoints
    present = []
    for path in INFO_PATHS:
        try:
            s, _, b = _get(f"{parts.scheme}://{parts.netloc}{path}")
        except ScanError:
            continue
        if s == 200 and not (soft404 and p_body is not None and b == p_body):
            present.append(path)
    info["info_endpoints"] = present
    if "/.well-known/security.txt" not in present:
        findings.append({
            "rule_id": "MISS-SECURITYTXT", "severity": "low",
            "title": "No /.well-known/security.txt",
            "detail": "There is no published route for reporting a vulnerability, so "
                      "researchers who find one have no disclosure channel (RFC 9116).",
        })

    # ── TLS
    if parts.scheme == "https":
        tls = _tls_info(host)
        info["tls"] = tls
        proto = tls.get("protocol") or ""
        if proto in ("TLSv1", "TLSv1.1"):
            findings.append({
                "rule_id": "TLS-OLD", "severity": "high",
                "title": f"Obsolete TLS version negotiated ({proto})",
                "detail": "TLS 1.0/1.1 are deprecated and vulnerable to known "
                          "downgrade and padding-oracle attacks. Require TLS 1.2+.",
            })
        days = tls.get("expires_in_days")
        if isinstance(days, int) and days < 21:
            findings.append({
                "rule_id": "TLS-EXPIRY",
                "severity": "high" if days < 8 else "medium",
                "title": f"TLS certificate expires in {days} days",
                "detail": "Certificate renewal is close. Expiry causes a hard browser "
                          "error that blocks all traffic.",
            })
    else:
        findings.append({
            "rule_id": "NO-TLS", "severity": "high",
            "title": "Site served over plaintext HTTP",
            "detail": "Traffic is unencrypted and can be read or modified in transit.",
        })

    # ── DNS: email spoofing and certificate-issuance controls
    # SPF/DMARC/CAA are domain-name concepts — a bare IP has no mail domain
    # to spoof and no cert-authority scope to restrict, so every one of
    # these would report "absent" against any IP and add nothing but noise.
    if _is_ip_literal(host):
        info["dns_skipped"] = "scan target is an IP address, not a domain"
    else:
        try:
            _check_dns(host, findings, info)
        except Exception as e:
            info["dns_error"] = str(e)   # never let DNS failure abort the whole scan

    for f in findings:
        f["standard_ref"] = _standard_ref_for(f["rule_id"])

    return {
        "url": url, "host": host,
        "suggested_product_id": re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")[:50],
        "findings": findings, "info": info,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def _selftest():
    """Offline checks — no network required (DNS is stubbed)."""
    # Every rule_id derived from REQUIRED_HEADERS must stay unique under the
    # 18-char truncation the scan loop applies — a future header whose name
    # shares an 18-char prefix with an existing one would silently collide.
    rule_ids = [f"HDR-{h[:18].upper()}" for h in REQUIRED_HEADERS]
    assert len(rule_ids) == len(set(rule_ids)), f"colliding rule_ids: {rule_ids}"
    assert "cross-origin-opener-policy" in REQUIRED_HEADERS, "COOP check missing"
    assert "cross-origin-resource-policy" in REQUIRED_HEADERS, "CORP check missing"

    assert _normalise("example.com") == "https://example.com/"
    assert _normalise("http://a.b/x?y=1") == "http://a.b/x"

    # IP literals must never reach DNS — SPF/DMARC/CAA are domain concepts.
    assert _is_ip_literal("127.0.0.1")
    assert _is_ip_literal("::1")
    assert not _is_ip_literal("example.com")
    assert not _is_ip_literal("localhost")

    # SSRF guard: loopback/private/link-local must all be caught by IP alone
    # (no DNS needed for these, so this part of the check can't flake offline).
    assert _is_internal_target("127.0.0.1")
    assert _is_internal_target("10.0.0.5")
    assert _is_internal_target("192.168.1.1")
    assert _is_internal_target("169.254.169.254")   # cloud metadata endpoint
    assert _is_internal_target("::1")
    # scan() must refuse an internal target unless explicitly told not to
    try:
        scan("http://127.0.0.1:1/", allow_internal=False)
        raise AssertionError("scan() must reject an internal target by default")
    except ScanError as e:
        assert "allow_internal" in str(e)
    for bad in ("", "ftp://x.com", "   "):
        try:
            _normalise(bad)
        except ScanError:
            pass
        else:
            raise AssertionError(f"expected ScanError for {bad!r}")

    # ── DNS logic, with _dns_query stubbed so no network is touched
    global _dns_query
    real = _dns_query

    def run(table):
        stub = lambda n, t: table.get((n, t), [])          # noqa: E731
        globals()["_dns_query"] = stub
        f, i = [], {}
        _check_dns("www.example.com", f, i)
        globals()["_dns_query"] = real
        return {x["rule_id"] for x in f}, i

    # www is stripped before querying the email domain
    ids, info = run({})
    assert info["dns_domain"] == "example.com", info["dns_domain"]

    # nothing published -> SPF, DMARC and CAA findings
    assert {"DNS-SPF", "DNS-DMARC", "DNS-CAA"} <= ids, ids

    # permissive SPF is flagged
    ids, _ = run({("example.com", "TXT"): ["v=spf1 include:x.com +all"]})
    assert "DNS-SPFALL" in ids and "DNS-SPF" not in ids, ids

    # p=none is monitoring-only
    ids, _ = run({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]})
    assert "DNS-DMARCNONE" in ids, ids

    # enforcing DMARC without SPF -> the combined finding (adrevnview's case)
    ids, _ = run({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine"]})
    assert "DNS-SPFDMARC" in ids, ids

    # fully configured -> no DNS findings at all
    ids, _ = run({
        ("example.com", "TXT"):        ["v=spf1 include:x.com -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("example.com", "CAA"):        ["0 issue letsencrypt.org"],
    })
    assert not {i for i in ids if i.startswith("DNS-")}, ids

    # a failed lookup (None) must not be reported as 'absent'
    globals()["_dns_query"] = lambda n, t: None
    f, i = [], {}
    _check_dns("example.com", f, i)
    globals()["_dns_query"] = real
    assert not f, "lookup failure must not produce findings"
    assert i["spf"] == "lookup failed", i

    print("web_scanner selftest OK")


if __name__ == "__main__":
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?", help="URL to scan; omit to run the self-test")
    parser.add_argument("--allow-internal", action="store_true",
                        help="Permit scanning loopback/private targets (e.g. Athena's own dev server)")
    args = parser.parse_args()

    if not args.url:
        _selftest()
        sys.exit(0)
    print(json.dumps(scan(args.url, allow_internal=args.allow_internal), indent=2))
