"""
Athena — Flask dashboard
Flask application: dashboard UI, agent ingest API, scanning, and reporting.
"""

from flask import (
    Flask, render_template, jsonify, request, Response,
    stream_with_context, session, redirect, url_for, send_from_directory,
)
import json
import logging
import os
import sys
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from functools import wraps

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _load_dotenv():
    """Minimal .env loader — no python-dotenv dependency for one file read.
    Shell-exported vars always win: this only fills in what's still unset,
    so `$env:X="y"; python dashboard.py` still overrides .env as expected.

    Must run before any project import. ai_triage.py and policy_engine.py
    both read their API keys as module-level constants at import time — if
    .env loads after `import policy_engine`, the key is permanently frozen
    empty for the life of the process no matter what .env says.
    """
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


_load_dotenv()

import db
import risk_scorer
import policy_engine
import report
from agents.agent_auth import verify_token, payload_body_hash

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ── Config ────────────────────────────────────────────────────────────────────

def _cfg():
    demo = os.environ.get("DEMO_MODE", "").lower() in ("1", "true", "yes")
    auth_off = os.environ.get("AUTH_DISABLED", "").lower() in ("1", "true", "yes")
    cfg = {
        "demo": demo, "auth_disabled": auth_off,
        "dash_user": os.environ.get("DASH_USER"),
        "dash_pass": os.environ.get("DASH_PASS"),
        "secret":    os.environ.get("DASHBOARD_SECRET"),
        "hmac_key":  os.environ.get("SECRET_KEY"),
        "host":      os.environ.get("ATHENA_HOST", "127.0.0.1"),
        "port":      int(os.environ.get("ATHENA_PORT", "5050")),
    }
    if demo:
        cfg["dash_user"] = cfg["dash_user"] or "admin"
        cfg["dash_pass"] = cfg["dash_pass"] or "admin"
        cfg["secret"]    = cfg["secret"]    or "demo-athena-secret"
        cfg["hmac_key"]  = cfg["hmac_key"]  or "demo-hmac-key"
        os.environ["SECRET_KEY"] = cfg["hmac_key"]
        logger.warning("DEMO_MODE — default credentials (admin/admin)")
    else:
        missing = [n for n, v in [
            ("DASH_USER", cfg["dash_user"]), ("DASH_PASS", cfg["dash_pass"]),
            ("DASHBOARD_SECRET", cfg["secret"]), ("SECRET_KEY", cfg["hmac_key"]),
        ] if not v]
        if missing:
            raise RuntimeError(f"Missing env vars: {', '.join(missing)}")
        os.environ["SECRET_KEY"] = cfg["hmac_key"]
    return cfg


CFG = _cfg()
DEMO_MODE    = CFG["demo"]
AUTH_DISABLED= CFG["auth_disabled"]
DASH_USER    = CFG["dash_user"]
DASH_PASS    = CFG["dash_pass"]
BIND_HOST    = CFG["host"]
BIND_PORT    = CFG["port"]

app = Flask(__name__, static_folder="frontend/dist", static_url_path="/assets")
app.secret_key = CFG["secret"]

# Session cookie hardening. SECURE is off only in DEMO_MODE — that's
# documented as localhost-only, so requiring HTTPS there would just break the
# thing the demo is meant to make easy. Everywhere else it's non-negotiable:
# a session cookie sent over plaintext HTTP is a session cookie an attacker
# on the network can read.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=not DEMO_MODE,
)

SPA_DIST = os.path.join(os.path.dirname(__file__), "frontend", "dist")


# ── Security headers ──────────────────────────────────────────────────────────
# Athena's own scanner flags every one of these when missing — set on every
# response so the tool that checks for this doesn't fail its own check.
#
# script-src/style-src need 'unsafe-inline': the dashboard and login page are
# single inline-script files with no build step (see README — no bundler by
# design). A strict CSP would require externalising and nonce-signing that
# script, which is a real hardening step but a separate piece of work from
# closing today's scan findings; noted here rather than silently assumed.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "X-Frame-Options":            "DENY",
    "X-Content-Type-Options":     "nosniff",
    "Referrer-Policy":            "no-referrer",
    "Permissions-Policy":         "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.after_request
def _apply_security_headers(resp):
    for name, value in _SECURITY_HEADERS.items():
        resp.headers.setdefault(name, value)
    return resp


def spa_available():
    return os.path.isfile(os.path.join(SPA_DIST, "index.html"))


# ── Auth helpers ──────────────────────────────────────────────────────────────

def logged_in():
    if AUTH_DISABLED:
        session.setdefault("logged_in", True)
        session.setdefault("user", DASH_USER or "admin")
        session.setdefault("role", "admin")
        return True
    return bool(session.get("logged_in"))


def current_user():
    return session.get("user")


def current_role():
    return session.get("role", "viewer")


def api_login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not logged_in():
            return jsonify({"error": "authentication required"}), 401
        return f(*args, **kwargs)
    return wrapper


# Role hierarchy: viewer < operator < admin. Every write action is either
# operator (day-to-day: scan, quarantine, resolve) or admin (destructive or
# account-affecting: delete, policies, user management). A viewer can look
# at everything but change nothing — the read-only auditor/exec seat.
_ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


def require_role(min_role):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not logged_in():
                return jsonify({"error": "authentication required"}), 401
            if _ROLE_RANK.get(current_role(), 0) < _ROLE_RANK[min_role]:
                return jsonify({"error": f"requires '{min_role}' role or higher"}), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator


# Keyed by (bucket, ip) so login attempts and scan requests don't share one
# counter — a burst of legitimate scans shouldn't lock someone out of login.
_rate_buckets = defaultdict(list)

def _rate_limit(ip, bucket="login", limit=10, window=60):
    now = time.time()
    key = (bucket, ip)
    _rate_buckets[key] = [t for t in _rate_buckets[key] if now - t < window]
    if len(_rate_buckets[key]) >= limit:
        return False
    _rate_buckets[key].append(now)
    return True


# ── Before request ────────────────────────────────────────────────────────────

@app.before_request
def require_login():
    exempt = {"spa_index", "api_auth_login", "api_auth_me", "api_auth_logout",
              "health", "ingest", "product_status", "static", "spa_assets"}
    if request.endpoint in exempt or (request.endpoint or "").startswith("static"):
        return
    # SPA routes served as index.html — let React auth-gate
    if request.path.startswith("/assets/"):
        return
    if not logged_in():
        if request.path.startswith("/api/"):
            return jsonify({"error": "authentication required"}), 401
        return redirect(url_for("spa_index"))


# ── SPA serving ───────────────────────────────────────────────────────────────

@app.route("/")
@app.route("/products")
@app.route("/findings")
@app.route("/dependencies")
@app.route("/policies")
@app.route("/action-log")
@app.route("/login")
def spa_index():
    if spa_available():
        return send_from_directory(SPA_DIST, "index.html")
    return render_template("login.html", error=None, notice=None, demo_mode=DEMO_MODE)


@app.route("/assets/<path:filename>")
def spa_assets(filename):
    return send_from_directory(os.path.join(SPA_DIST, "assets"), filename)


# ── Auth routes ───────────────────────────────────────────────────────────────

@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    if AUTH_DISABLED:
        session["logged_in"] = True
        session["user"] = DASH_USER or "admin"
        session["role"] = "admin"
        return jsonify({"ok": True, "user": session["user"], "role": "admin", "demo_mode": DEMO_MODE})
    ip = request.remote_addr or "unknown"
    if not _rate_limit(ip):
        return jsonify({"error": "Too many attempts. Try again shortly."}), 429
    body = request.get_json(silent=True) or {}
    u, p = body.get("username", ""), body.get("password", "")
    user = db.verify_login(u, p)
    if user:
        session["logged_in"] = True
        session["user_id"] = user["id"]
        session["user"] = user["username"]
        session["role"] = user["role"]
        return jsonify({"ok": True, "user": user["username"], "role": user["role"], "demo_mode": DEMO_MODE})
    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/api/auth/me")
def api_auth_me():
    if not logged_in():
        return jsonify({"logged_in": False, "demo_mode": DEMO_MODE}), 401
    return jsonify({"logged_in": True, "user": session.get("user"),
                    "role": current_role(), "demo_mode": DEMO_MODE})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    session.clear()
    return jsonify({"ok": True})


# ── Users (admin only) ──────────────────────────────────────────────────────

@app.route("/api/users")
@require_role("admin")
def api_list_users():
    return jsonify(db.list_users())


@app.route("/api/users", methods=["POST"])
@require_role("admin")
def api_create_user():
    body = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    role = body.get("role", "operator")
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400
    if len(password) < 8:
        return jsonify({"error": "password must be at least 8 characters"}), 400
    if role not in db.ROLES:
        return jsonify({"error": f"role must be one of {db.ROLES}"}), 400
    if db.get_user_by_username(username):
        return jsonify({"error": "username already exists"}), 409
    uid = db.create_user(username, password, role)
    db.log_action(None, "user_created", f"'{username}' ({role})", triggered_by=current_user())
    return jsonify({"success": True, "id": uid}), 201


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@require_role("admin")
def api_delete_user(user_id):
    target = db.get_user(user_id)
    if not target:
        return jsonify({"error": "User not found"}), 404
    if target["id"] == session.get("user_id"):
        return jsonify({"error": "Cannot delete your own account while logged in as it"}), 400
    if target["role"] == "admin" and db.count_admins() <= 1:
        return jsonify({"error": "Cannot delete the last admin account"}), 400
    db.delete_user(user_id)
    db.log_action(None, "user_deleted", f"'{target['username']}'", triggered_by=current_user())
    return jsonify({"success": True})


@app.route("/api/users/<int:user_id>/role", methods=["POST"])
@require_role("admin")
def api_set_user_role(user_id):
    target = db.get_user(user_id)
    if not target:
        return jsonify({"error": "User not found"}), 404
    role = (request.get_json(silent=True) or {}).get("role")
    if role not in db.ROLES:
        return jsonify({"error": f"role must be one of {db.ROLES}"}), 400
    if target["role"] == "admin" and role != "admin" and db.count_admins() <= 1:
        return jsonify({"error": "Cannot demote the last admin account"}), 400
    db.set_user_role(user_id, role)
    db.log_action(None, "user_role_changed", f"'{target['username']}' -> {role}", triggered_by=current_user())
    return jsonify({"success": True})


# ── Health ────────────────────────────────────────────────────────────────────

@app.route("/health")
def health():
    return jsonify({
        "ok": True, "service": "athena",
        "auth_disabled": AUTH_DISABLED, "demo_mode": DEMO_MODE,
        "spa": spa_available(),
        "time": datetime.now(timezone.utc).isoformat(),
    })


# ── Products ──────────────────────────────────────────────────────────────────

@app.route("/api/products")
@api_login_required
def get_products():
    return jsonify({"items": db.get_all_products()})


@app.route("/api/products", methods=["POST"])
@require_role("operator")
def add_product():
    body = request.get_json(silent=True) or {}
    pid  = (body.get("product_id") or "").strip().lower().replace(" ", "-")
    name = (body.get("name") or "").strip()
    if not pid or not name:
        return jsonify({"error": "product_id and name are required"}), 400
    import re
    if not re.match(r'^[a-z0-9][a-z0-9\-]{0,48}[a-z0-9]$', pid):
        return jsonify({"error": "product_id must be lowercase alphanumeric with hyphens"}), 400
    if db.get_product(pid):
        return jsonify({"error": "Product already exists"}), 409
    db.upsert_product(
        product_id=pid, name=name,
        repo_url=body.get("repo_url"),
        language=body.get("language", "python"),
        team=body.get("team"),
        environment=body.get("environment", "prod"),
    )
    return jsonify({"success": True, "product": db.get_product(pid)}), 201


@app.route("/api/products/<product_id>", methods=["DELETE"])
@require_role("admin")
def remove_product(product_id):
    if not db.get_product(product_id):
        return jsonify({"error": "Product not found"}), 404
    db.delete_product(product_id)
    return jsonify({"success": True})


@app.route("/api/products/<product_id>/quarantine", methods=["POST"])
@require_role("operator")
def quarantine_product(product_id):
    p = db.get_product(product_id)
    if not p:
        return jsonify({"error": "Product not found"}), 404
    db.set_product_quarantined(product_id, True)
    db.log_action(product_id, "quarantine_product", f"Manual quarantine by {current_user()}", triggered_by=current_user())
    _broadcast({"type": "product_update", "product_id": product_id})
    return jsonify({"success": True})


@app.route("/api/products/<product_id>/unquarantine", methods=["POST"])
@require_role("operator")
def unquarantine_product(product_id):
    p = db.get_product(product_id)
    if not p:
        return jsonify({"error": "Product not found"}), 404
    db.set_product_quarantined(product_id, False)
    db.set_deploy_blocked(product_id, False)
    db.log_action(product_id, "unquarantine_product", f"Manual unquarantine by {current_user()}", triggered_by=current_user())
    _broadcast({"type": "product_update", "product_id": product_id})
    return jsonify({"success": True})


@app.route("/api/products/<product_id>")
@api_login_required
def get_product_detail(product_id):
    """Full detail for one product's dashboard — the record itself, its risk
    breakdown, open-finding counts by severity, and recent audit activity.
    Composed from existing helpers rather than a new query path, so it can
    never disagree with what /api/products, /api/findings, and /api/action-log
    already report for the same product."""
    p = db.get_product(product_id)
    if not p:
        return jsonify({"error": "Product not found"}), 404
    findings = db.get_findings(product_id=product_id, resolved=False)
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    return jsonify({
        "product": p,
        "risk_breakdown": risk_scorer.compute_breakdown(product_id),
        "findings_by_severity": by_severity,
        "open_finding_count": len(findings),
        "recent_actions": db.get_action_log(product_id=product_id, limit=15),
    })


@app.route("/api/products/<product_id>/history")
@api_login_required
def get_product_history(product_id):
    if not db.get_product(product_id):
        return jsonify({"error": "Product not found"}), 404
    return jsonify(db.get_risk_history(product_id))


@app.route("/api/products/compare")
@api_login_required
def compare_products():
    """One row per product with a trend delta, for the Compare page — built
    for a side-by-side view, not for the primary Products list, which is why
    this is a separate endpoint rather than added fields on GET /api/products:
    that one is fetched constantly (every page load, every SSE refresh) and
    doesn't need a history query run for every product on every call."""
    rows = []
    for p in db.get_all_products():
        hist = db.get_risk_history(p["product_id"], limit=30)
        findings = db.get_findings(product_id=p["product_id"], resolved=False)
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        trend = round(hist[-1]["risk_score"] - hist[0]["risk_score"], 1) if len(hist) >= 2 else 0.0
        rows.append({
            **p,
            "open_findings": len(findings),
            "findings_by_severity": by_severity,
            "trend": trend,
            "history_points": len(hist),
            "history": [h["risk_score"] for h in hist],   # already fetched for trend — free to return
        })
    return jsonify(rows)


@app.route("/api/products/<product_id>/status")
def product_status(product_id):
    """Public endpoint agents poll before deploying."""
    p = db.get_product(product_id)
    if not p:
        return jsonify({"error": "Not found"}), 404
    return jsonify({
        "product_id":     product_id,
        "quarantined":    bool(p["quarantined"]),
        "deploy_blocked": bool(p["deploy_blocked"]),
        "risk_score":     p["risk_score"],
    })


# ── Findings ──────────────────────────────────────────────────────────────────

@app.route("/api/findings")
@api_login_required
def get_findings():
    pid      = request.args.get("product_id")
    source   = request.args.get("source")
    severity = request.args.get("severity")
    resolved = request.args.get("resolved", "false").lower() == "true"
    return jsonify(db.get_findings(product_id=pid, source=source,
                                   severity=severity, resolved=resolved))


@app.route("/api/findings/<int:finding_id>/resolve", methods=["POST"])
@require_role("operator")
def resolve_finding(finding_id):
    db.resolve_finding(finding_id)
    return jsonify({"success": True})


@app.route("/api/findings/<int:finding_id>/policies")
@api_login_required
def get_finding_policies(finding_id):
    """Read-only: which enabled policies match this finding right now —
    the "why did this trigger an action" view. No side effects; this never
    dispatches anything, it only reports what evaluate() would do."""
    finding = db.get_finding(finding_id)
    if not finding:
        return jsonify({"error": "Finding not found"}), 404
    product = db.get_product(finding["product_id"])
    if not product:
        return jsonify([])
    return jsonify(policy_engine.matching_policies(finding, product))


@app.route("/api/findings/<int:finding_id>/triage", methods=["POST"])
@require_role("operator")
def triage_finding(finding_id):
    """On-demand AI triage for one finding — the manual counterpart to the
    automatic triage that runs when a policy's slack_notify action fires."""
    import ai_triage
    if not ai_triage.is_configured():
        return jsonify({"error": "OPENROUTER_API_KEY is not set — AI triage is unavailable"}), 503
    finding = db.get_finding(finding_id)
    if not finding:
        return jsonify({"error": "Finding not found"}), 404
    product = db.get_product(finding["product_id"])
    summary = ai_triage.summarize_finding(finding, product)
    if not summary:
        return jsonify({"error": "AI triage call failed — see server logs"}), 502
    db.set_ai_summary(finding_id, summary)
    return jsonify({"success": True, "ai_summary": summary})


# ── Ingest (HMAC-authenticated agent endpoint) ────────────────────────────────

@app.route("/api/ingest", methods=["POST"])
def ingest():
    body = request.get_json(silent=True) or {}
    product_id  = (body.get("product_id") or "").strip()
    agent_type  = (body.get("agent_type") or "").strip()
    token       = body.get("token", "")
    timestamp   = body.get("timestamp", "")
    bh          = body.get("body_hash", "")

    if not product_id or not agent_type:
        return jsonify({"error": "product_id and agent_type required"}), 400

    if not AUTH_DISABLED:
        if not verify_token(product_id, token, timestamp, bh):
            return jsonify({"error": "invalid or expired HMAC token"}), 401

    if not db.get_product(product_id):
        # Auto-register demo products
        if DEMO_MODE and product_id in ("api-gateway","web-frontend","auth-service","billing-api"):
            _seed_demo_products()
        else:
            return jsonify({"error": "Unknown product"}), 404

    db.log_agent_event(product_id, agent_type, json.dumps(body))

    finding_id = _process_event(product_id, agent_type, body)
    if finding_id:
        score = risk_scorer.compute_risk(product_id)
        db.update_risk_score(product_id, score)
        finding = db.get_finding(finding_id)
        if finding:
            policy_engine.evaluate(finding)
        _broadcast({"type": "finding", "product_id": product_id, "risk_score": score})

    return jsonify({"ok": True, "finding_id": finding_id})


# Fallback titles when an agent omits one — specific enough to be useful in
# a findings list on their own, unlike a bare "dependency event".
_DEFAULT_TITLES = {
    "dependency": "Vulnerable dependency detected",
    "sast":       "Static analysis finding",
    "auth":       "Authentication anomaly detected",
    "secret":     "Potential secret exposure",
}


def _process_event(product_id, agent_type, body) -> int | None:
    """Convert an ingest payload into a Finding row. Returns finding_id or None."""
    title    = body.get("title") or _DEFAULT_TITLES.get(agent_type, f"{agent_type} finding")
    detail   = body.get("detail", "")
    severity = body.get("severity", "medium")

    if agent_type == "dependency":
        package = body.get("package", "")
        version = body.get("version", "")
        # Dedup key must stay unique even without a CVE — two different
        # vulnerable packages both lacking a CVE would otherwise share the
        # same ("", "", 0) key and silently collapse into one finding.
        dedup_id = body.get("cve_id") or f"{package}:{version}"
        if db.finding_exists(product_id, "dependency", dedup_id, package, 0):
            return None

        cvss, sev = body.get("cvss"), severity
        # Enrich from the cached NVD record when the submitting agent didn't
        # compute its own CVSS — an agent that just says "cve_id: CVE-x" with
        # no score would otherwise fall back to the generic "medium" default
        # regardless of how severe the CVE actually is.
        cve_id = body.get("cve_id")
        if cve_id and not cvss:
            cached = db.get_cve(cve_id)
            if cached and cached.get("cvss_score"):
                cvss, sev = cached["cvss_score"], cached["severity"]

        return db.add_finding(
            product_id=product_id, source="dependency",
            severity=sev, title=title, detail=detail,
            cvss=cvss, cve_id=cve_id,
            rule_id=dedup_id, file_path=package,
        )
    elif agent_type == "sast":
        if db.finding_exists(product_id, "sast",
                             body.get("rule_id",""), body.get("file_path",""),
                             body.get("line_num", 0)):
            return None
        return db.add_finding(
            product_id=product_id, source="sast",
            severity=severity, title=title, detail=detail,
            rule_id=body.get("rule_id"),
            file_path=body.get("file_path"),
            line_num=body.get("line_num"),
        )
    elif agent_type == "auth":
        return db.add_finding(
            product_id=product_id, source="auth",
            severity=severity, title=title, detail=detail,
        )
    elif agent_type == "secret":
        # Was the one source type with no dedup at all — every repeat scan
        # of the same leaked file re-inserted it as a fresh finding forever.
        pattern   = body.get("pattern_type", "secret")
        file_path = body.get("file_path", "")
        if db.finding_exists(product_id, "secret", pattern, file_path, 0):
            return None
        return db.add_finding(
            product_id=product_id, source="secret",
            severity="critical", title=title, detail=detail,
            rule_id=pattern, file_path=file_path,
        )
    return None


# ── Stats ─────────────────────────────────────────────────────────────────────

@app.route("/api/stats")
@api_login_required
def get_stats():
    return jsonify(db.get_stats())


# ── Policies ──────────────────────────────────────────────────────────────────

@app.route("/api/policies")
@api_login_required
def get_policies():
    return jsonify(db.get_policies(enabled_only=False))


@app.route("/api/policies", methods=["POST"])
@require_role("admin")
def add_policy():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    cond = body.get("condition_json") or body.get("condition")
    acts = body.get("action_json") or body.get("actions")
    if not name or not cond or not acts:
        return jsonify({"error": "name, condition_json, action_json required"}), 400
    pid = db.add_policy(
        name,
        json.dumps(cond) if isinstance(cond, dict) else cond,
        json.dumps(acts) if isinstance(acts, list) else acts,
    )
    return jsonify({"success": True, "id": pid}), 201


@app.route("/api/policies/<int:policy_id>", methods=["DELETE"])
@require_role("admin")
def delete_policy(policy_id):
    db.delete_policy(policy_id)
    return jsonify({"success": True})


# ── Action log ────────────────────────────────────────────────────────────────

@app.route("/api/action-log")
@api_login_required
def get_action_log():
    pid = request.args.get("product_id")
    return jsonify(db.get_action_log(product_id=pid))


# ── Reports ───────────────────────────────────────────────────────────────────

@app.route("/api/report")
@api_login_required
def api_report():
    """Generate a report, save it to reports/, and stream it back."""
    pid = request.args.get("product_id") or None
    path = report.save(pid)
    with open(path, encoding="utf-8") as fh:
        body = fh.read()
    inline = request.args.get("download") != "1"
    disp = "inline" if inline else "attachment"
    return Response(body, mimetype="text/html", headers={
        "Content-Disposition": f'{disp}; filename="{os.path.basename(path)}"',
        "X-Report-Path": path,
    })


@app.route("/api/reports")
@api_login_required
def api_reports_list():
    """List previously saved reports."""
    if not os.path.isdir(report.REPORT_DIR):
        return jsonify([])
    items = []
    for name in sorted(os.listdir(report.REPORT_DIR), reverse=True):
        if not name.endswith(".html"):
            continue
        full = os.path.join(report.REPORT_DIR, name)
        items.append({
            "name": name,
            "size": os.path.getsize(full),
            "created": datetime.fromtimestamp(
                os.path.getmtime(full), timezone.utc).isoformat(),
        })
    return jsonify(items)


@app.route("/api/reports/<path:name>")
@api_login_required
def api_report_file(name):
    if "/" in name or "\\" in name or not name.endswith(".html"):
        return jsonify({"error": "invalid name"}), 400
    as_attachment = request.args.get("download") == "1"
    return send_from_directory(report.REPORT_DIR, name, as_attachment=as_attachment)


# ── URL scanning ──────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
@require_role("operator")
def api_scan():
    """Passively scan a URL and file the findings against a product."""
    import web_scanner
    ip = request.remote_addr or "unknown"
    if not _rate_limit(ip, bucket="scan", limit=5, window=60):
        return jsonify({"error": "Too many scans. Wait a minute and try again."}), 429

    body = request.get_json(silent=True) or {}
    url  = (body.get("url") or "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    # Internal targets are blocked by default (SSRF guard in web_scanner.py).
    # An operator must explicitly opt in per-request to scan something on
    # Athena's own network — e.g. its own dev server, as we did earlier.
    allow_internal = bool(body.get("allow_internal"))
    try:
        result = web_scanner.scan(url, allow_internal=allow_internal)
    except web_scanner.ScanError as e:
        return jsonify({"error": str(e)}), 400

    pid = body.get("product_id") or result["suggested_product_id"]
    if not db.get_product(pid):
        db.upsert_product(
            product_id=pid, name=body.get("name") or result["host"],
            repo_url=result["url"], language="web",
            environment=body.get("environment", "prod"),
        )

    added = 0
    score = None
    for f in result["findings"]:
        if db.finding_exists(pid, "sast", f["rule_id"], result["url"], 0):
            continue
        fid = db.add_finding(
            product_id=pid, source="sast", severity=f["severity"],
            title=f["title"], detail=f["detail"],
            rule_id=f["rule_id"], file_path=result["url"],
        )
        if f.get("standard_ref"):
            db.set_standard_ref(fid, f["standard_ref"])
        added += 1

        # Recompute BEFORE evaluate(), not after the whole loop — a
        # risk_score_gte policy must see this scan's own cumulative findings,
        # not the score from before the scan started. Skipping this (the
        # scoring only ran once at the end) meant a threshold policy could
        # never fire mid-scan even when this exact scan pushed it over.
        score = risk_scorer.compute_risk(pid)
        db.update_risk_score(pid, score)

        # Primary-key lookup, not a re-sorted 200-row scan per finding —
        # a 12-finding scan used to fire 12 full table queries here.
        new_finding = db.get_finding(fid)
        if new_finding:
            policy_engine.evaluate(new_finding)

    if score is None:   # every finding was a dedup hit — score still needs a value
        score = risk_scorer.compute_risk(pid)
        db.update_risk_score(pid, score)
    _broadcast({"type": "finding", "product_id": pid, "risk_score": score})

    return jsonify({
        "success": True, "product_id": pid, "url": result["url"],
        "findings_added": added, "findings_total": len(result["findings"]),
        "risk_score": score, "info": result["info"],
    })


# ── SSE live feed ─────────────────────────────────────────────────────────────

_sse_clients: list = []
_sse_lock = threading.Lock()


def _broadcast(data: dict):
    msg = f"data: {json.dumps(data)}\n\n"
    with _sse_lock:
        for q in list(_sse_clients):
            try:
                q.append(msg)
            except Exception:
                pass


@app.route("/api/stream")
@api_login_required
def sse_stream():
    q: list = []
    with _sse_lock:
        _sse_clients.append(q)

    def generate():
        yield "data: {\"type\":\"connected\"}\n\n"
        try:
            while True:
                while q:
                    yield q.pop(0)
                time.sleep(0.5)
        finally:
            with _sse_lock:
                if q in _sse_clients:
                    _sse_clients.remove(q)

    return Response(stream_with_context(generate()),
                    content_type="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Background ticker (stats broadcast every 5s) ──────────────────────────────

def _ticker():
    while True:
        time.sleep(5)
        if not _sse_clients:   # nobody watching — skip the query entirely
            continue
        try:
            stats = db.get_stats()
            _broadcast({"type": "stats", **stats})
        except Exception:
            pass


# ── Threat intel (NVD) ────────────────────────────────────────────────────────

_nvd_sync_state = {"running": False, "last_synced": None, "last_count": None}


def _run_nvd_sync(triggered_by: str):
    # Runs in a background thread — Flask's `session` is request-scoped and
    # unavailable here, so the username must be captured by the caller
    # (inside the request) and passed in, not read from session in this
    # function the way every other action's triggered_by is.
    #
    # KEV first, NVD second: KEV is one fast request (~1600 entries, under a
    # second); NVD is rate-limited to ~1 request/6s across 10 packages and
    # takes minutes. Doing the fast one first means KEV-boosted risk scores
    # are live almost immediately even while NVD is still grinding through.
    from agents import kev_sync, nvd_sync
    _nvd_sync_state["running"] = True
    try:
        kev_count = kev_sync.sync_kev()
        if kev_count >= 0:
            db.log_action(None, "kev_sync", f"CISA KEV sync complete: {kev_count} entries cached",
                          triggered_by=triggered_by)
        else:
            db.log_action(None, "kev_sync_failed", "CISA KEV fetch failed", triggered_by=triggered_by)

        with db.db_cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM cve_cache")
            start_count = cur.fetchone()[0]
        nvd_sync.sync_known_packages()
        with db.db_cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM cve_cache")
            end_count = cur.fetchone()[0]
        _nvd_sync_state["last_synced"] = datetime.now(timezone.utc).isoformat()
        _nvd_sync_state["last_count"] = end_count
        db.log_action(None, "threat_intel_sync",
                      f"NVD sync complete: {end_count} CVEs cached ({end_count - start_count} new)",
                      triggered_by=triggered_by)
        risk_scorer.recompute_all()   # KEV/NVD data just changed — scores may have too
    except Exception as e:
        logger.error("[threat-intel] sync failed: %s", e)
        db.log_action(None, "threat_intel_sync_failed", str(e), triggered_by=triggered_by)
    finally:
        _nvd_sync_state["running"] = False


@app.route("/api/threat-intel/sync", methods=["POST"])
@require_role("operator")
def api_threat_intel_sync():
    """Kick off an NVD CVE sync in the background. This is genuinely slow —
    NVD's free tier rate-limits to one request per ~6s, and sync_known_packages
    covers 10 packages — so it runs off-thread and the caller polls status."""
    if _nvd_sync_state["running"]:
        return jsonify({"error": "A sync is already running"}), 409
    threading.Thread(target=_run_nvd_sync, args=(current_user(),), daemon=True).start()
    return jsonify({"success": True, "status": "started"}), 202


@app.route("/api/threat-intel/status")
@api_login_required
def api_threat_intel_status():
    with db.db_cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM cve_cache")
        cached = cur.fetchone()[0]
    return jsonify({**_nvd_sync_state, "cached_cves": cached, "cached_kev": db.kev_count()})


# ── Demo seed ─────────────────────────────────────────────────────────────────

def _seed_demo_products():
    demos = [
        ("api-gateway",  "API Gateway",      "python",     "prod",    "https://github.com/demo/api-gateway"),
        ("web-frontend", "Customer Portal",  "typescript", "prod",    "https://github.com/demo/web-frontend"),
        ("auth-service", "Auth Service",     "python",     "prod",    "https://github.com/demo/auth-service"),
        ("billing-api",  "Billing API",      "python",     "staging", "https://github.com/demo/billing-api"),
    ]
    for pid, name, lang, env, repo in demos:
        if not db.get_product(pid):
            db.upsert_product(pid, name, repo_url=repo, language=lang, environment=env)


# ── Startup ───────────────────────────────────────────────────────────────────

def _bootstrap_admin():
    """Create the first user account from DASH_USER/DASH_PASS if the users
    table is empty. Runs every startup but is a no-op once any user exists
    — this is a one-time bootstrap, not a way to reset the admin password by
    restarting the process (that would make every account permanently only
    as strong as whoever can restart the server)."""
    if db.list_users():
        return
    db.create_user(DASH_USER or "admin", DASH_PASS or "admin", role="admin")
    logger.info("Bootstrapped first admin user: %s", DASH_USER or "admin")


db.init_db()
_bootstrap_admin()
policy_engine.seed_default_policies()
if DEMO_MODE:
    _seed_demo_products()

threading.Thread(target=_ticker, daemon=True).start()

if __name__ == "__main__":
    logger.info("Athena starting on http://%s:%s", BIND_HOST, BIND_PORT)
    app.run(host=BIND_HOST, port=BIND_PORT, threaded=True, debug=False)
