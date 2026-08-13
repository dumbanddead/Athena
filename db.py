"""
SQLite persistence for Athena.
"""

import hashlib
import hmac
import os
import sqlite3
import threading
from datetime import datetime, timezone
from contextlib import contextmanager

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.environ.get("ATHENA_DB_PATH", os.path.join(DATA_DIR, "athena.db"))

_local = threading.local()
_init_lock = threading.Lock()
_initialized = False


def _utcnow_iso():
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


def get_connection():
    if not getattr(_local, "conn", None):
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        _local.conn = conn
    return _local.conn


@contextmanager
def db_cursor():
    conn = get_connection()
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db():
    global _initialized
    with _init_lock:
        if _initialized:
            return
        with db_cursor() as cur:
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS products (
                    product_id   TEXT PRIMARY KEY,
                    name         TEXT NOT NULL,
                    repo_url     TEXT,
                    language     TEXT DEFAULT 'python',
                    team         TEXT,
                    environment  TEXT DEFAULT 'prod',
                    risk_score   REAL DEFAULT 0.0,
                    quarantined  INTEGER DEFAULT 0,
                    deploy_blocked INTEGER DEFAULT 0,
                    last_scan    TEXT,
                    created_at   TEXT
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id  TEXT NOT NULL REFERENCES products(product_id),
                    source      TEXT NOT NULL,
                    severity    TEXT NOT NULL DEFAULT 'medium',
                    title       TEXT NOT NULL,
                    detail      TEXT,
                    cvss        REAL,
                    cve_id      TEXT,
                    rule_id     TEXT,
                    file_path   TEXT,
                    line_num    INTEGER,
                    resolved    INTEGER DEFAULT 0,
                    standard_ref TEXT,
                    ai_summary  TEXT,
                    created_at  TEXT
                );

                CREATE TABLE IF NOT EXISTS agent_events (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id  TEXT NOT NULL,
                    agent_type  TEXT NOT NULL,
                    payload_json TEXT,
                    received_at TEXT
                );

                CREATE TABLE IF NOT EXISTS policies (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    name        TEXT NOT NULL,
                    condition_json TEXT NOT NULL,
                    action_json TEXT NOT NULL,
                    enabled     INTEGER DEFAULT 1,
                    created_at  TEXT
                );

                CREATE TABLE IF NOT EXISTS cve_cache (
                    cve_id       TEXT PRIMARY KEY,
                    cvss_score   REAL,
                    severity     TEXT,
                    description  TEXT,
                    published    TEXT,
                    last_modified TEXT
                );

                CREATE TABLE IF NOT EXISTS kev_cache (
                    cve_id            TEXT PRIMARY KEY,
                    vulnerability_name TEXT,
                    date_added        TEXT,
                    due_date          TEXT,
                    ransomware_use    TEXT,
                    cached_at         TEXT
                );

                CREATE TABLE IF NOT EXISTS risk_history (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id  TEXT NOT NULL,
                    risk_score  REAL NOT NULL,
                    open_findings INTEGER,
                    recorded_at TEXT
                );

                CREATE TABLE IF NOT EXISTS action_log (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id  TEXT,
                    action_type TEXT NOT NULL,
                    detail      TEXT,
                    triggered_by TEXT,
                    created_at  TEXT
                );

                CREATE TABLE IF NOT EXISTS users (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role          TEXT NOT NULL DEFAULT 'operator',
                    created_at    TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_findings_product ON findings(product_id);
                CREATE INDEX IF NOT EXISTS idx_findings_resolved ON findings(resolved);
                CREATE INDEX IF NOT EXISTS idx_agent_events_product ON agent_events(product_id);
                CREATE INDEX IF NOT EXISTS idx_risk_history_product ON risk_history(product_id, recorded_at);
            """)
            _migrate(cur)
        _initialized = True


def _migrate(cur):
    """Add columns to a findings table that predates them.

    CREATE TABLE IF NOT EXISTS is a no-op against an existing file — every
    database created before standard_ref/ai_summary existed (including the
    one this project's own testing has been writing to all day) needs these
    added explicitly, or the first UPDATE/INSERT that touches them fails with
    "no such column".
    """
    cur.execute("PRAGMA table_info(findings)")
    existing = {row[1] for row in cur.fetchall()}
    for col, decl in (("standard_ref", "TEXT"), ("ai_summary", "TEXT")):
        if col not in existing:
            cur.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")


# ── Users & auth ──────────────────────────────────────────────────────────────
# stdlib PBKDF2 rather than a new bcrypt/argon2 dependency — 200k iterations
# of SHA-256 is a reasonable stdlib-only cost factor. Salt is per-password,
# comparison is constant-time, same discipline as the HMAC agent auth.

ROLES = ("viewer", "operator", "admin")
_PBKDF2_ITERATIONS = 200_000


def _hash_password(password: str, salt: bytes = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return salt.hex() + ":" + dk.hex()


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, hash_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
    except (ValueError, AttributeError):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return hmac.compare_digest(dk.hex(), hash_hex)


def create_user(username: str, password: str, role: str = "operator"):
    if role not in ROLES:
        raise ValueError(f"invalid role: {role}")
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, _hash_password(password), role, _utcnow_iso()))
        return cur.lastrowid


def get_user_by_username(username: str):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        r = cur.fetchone()
        return dict(r) if r else None


def get_user(user_id: int):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        r = cur.fetchone()
        return dict(r) if r else None


def list_users():
    with db_cursor() as cur:
        cur.execute("SELECT id, username, role, created_at FROM users ORDER BY created_at")
        return [dict(r) for r in cur.fetchall()]   # password_hash deliberately never selected


def count_admins() -> int:
    with db_cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
        return cur.fetchone()[0]


def set_user_role(user_id: int, role: str):
    if role not in ROLES:
        raise ValueError(f"invalid role: {role}")
    with db_cursor() as cur:
        cur.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def set_user_password(user_id: int, password: str):
    with db_cursor() as cur:
        cur.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                    (_hash_password(password), user_id))


def delete_user(user_id: int):
    with db_cursor() as cur:
        cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cur.rowcount > 0


def verify_login(username: str, password: str):
    """Returns the user dict on success, None on failure. Runs the same
    PBKDF2 comparison whether or not the username exists, so a login
    attempt against a nonexistent user doesn't respond measurably faster
    than one against a real user with a wrong password."""
    user = get_user_by_username(username)
    dummy_hash = "00" * 16 + ":" + "00" * 32
    ok = _verify_password(password, user["password_hash"] if user else dummy_hash)
    return user if (user and ok) else None


# ── Products ──────────────────────────────────────────────────────────────────

def get_all_products():
    with db_cursor() as cur:
        cur.execute("SELECT * FROM products ORDER BY risk_score DESC")
        return [dict(r) for r in cur.fetchall()]


def get_product(product_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM products WHERE product_id = ?", (product_id,))
        r = cur.fetchone()
        return dict(r) if r else None


def upsert_product(product_id, name, repo_url=None, language="python",
                   team=None, environment="prod"):
    now = _utcnow_iso()
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO products (product_id, name, repo_url, language, team,
                                  environment, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(product_id) DO UPDATE SET
                name=excluded.name, repo_url=excluded.repo_url,
                language=excluded.language, team=excluded.team,
                environment=excluded.environment
        """, (product_id, name, repo_url, language, team, environment, now))
    _save_product_dir(product_id, name=name, repo_url=repo_url,
                      language=language, team=team, environment=environment,
                      created_at=now)


def product_dir(product_id: str) -> str:
    """Per-product directory: data/products/<id>/, holding this product's
    own info.json and report archive. Every product gets one automatically
    the moment it's registered — this is the one place that path is built,
    so it can't drift between callers."""
    d = os.path.join(DATA_DIR, "products", product_id)
    os.makedirs(os.path.join(d, "reports"), exist_ok=True)
    return d


def _save_product_dir(product_id, **fields):
    """Write/refresh info.json in the product's own directory. Runs on every
    upsert_product() call, so the on-disk URL/name/environment record never
    goes stale relative to the database — same source of truth, two views."""
    import json
    d = product_dir(product_id)
    info = {"product_id": product_id, **fields}
    with open(os.path.join(d, "info.json"), "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=2, default=str)


def delete_product(product_id):
    with db_cursor() as cur:
        cur.execute("DELETE FROM findings WHERE product_id = ?", (product_id,))
        cur.execute("DELETE FROM agent_events WHERE product_id = ?", (product_id,))
        cur.execute("DELETE FROM products WHERE product_id = ?", (product_id,))
        return cur.rowcount > 0


def set_product_quarantined(product_id, quarantined: bool):
    with db_cursor() as cur:
        cur.execute("UPDATE products SET quarantined = ? WHERE product_id = ?",
                    (1 if quarantined else 0, product_id))


def set_deploy_blocked(product_id, blocked: bool):
    with db_cursor() as cur:
        cur.execute("UPDATE products SET deploy_blocked = ? WHERE product_id = ?",
                    (1 if blocked else 0, product_id))


def update_risk_score(product_id, score):
    now = _utcnow_iso()
    with db_cursor() as cur:
        cur.execute("UPDATE products SET risk_score = ?, last_scan = ? WHERE product_id = ?",
                    (round(score, 1), now, product_id))
        # One history row per recompute — this is the only place a score is
        # ever written, so it's the only place that needs to remember to
        # snapshot. Without this table, "risk over time" cannot exist no
        # matter what the frontend does, because the old value is simply
        # overwritten and gone.
        cur.execute("SELECT COUNT(*) FROM findings WHERE product_id=? AND resolved=0", (product_id,))
        open_count = cur.fetchone()[0]
        cur.execute("""
            INSERT INTO risk_history (product_id, risk_score, open_findings, recorded_at)
            VALUES (?, ?, ?, ?)
        """, (product_id, round(score, 1), open_count, now))


def get_risk_history(product_id, limit=100):
    with db_cursor() as cur:
        cur.execute("""
            SELECT risk_score, open_findings, recorded_at FROM risk_history
            WHERE product_id = ? ORDER BY recorded_at DESC LIMIT ?
        """, (product_id, limit))
        rows = [dict(r) for r in cur.fetchall()]
        rows.reverse()   # chronological for charting, not newest-first
        return rows


# ── Findings ──────────────────────────────────────────────────────────────────

def add_finding(product_id, source, severity, title, detail=None, cvss=None,
                cve_id=None, rule_id=None, file_path=None, line_num=None):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO findings
                (product_id, source, severity, title, detail, cvss, cve_id,
                 rule_id, file_path, line_num, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (product_id, source, severity, title, detail, cvss, cve_id,
              rule_id, file_path, line_num, _utcnow_iso()))
        return cur.lastrowid


def get_finding(finding_id):
    """Fetch one finding by primary key — used after an insert, so callers
    never have to guess which row is 'newest' from a re-sorted list."""
    with db_cursor() as cur:
        cur.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
        r = cur.fetchone()
        return dict(r) if r else None


def get_findings(product_id=None, source=None, severity=None, resolved=False,
                 limit=200):
    clauses, params = ["resolved = ?"], [1 if resolved else 0]
    if product_id:
        clauses.append("product_id = ?"); params.append(product_id)
    if source:
        clauses.append("source = ?"); params.append(source)
    if severity:
        clauses.append("severity = ?"); params.append(severity)
    where = " AND ".join(clauses)
    with db_cursor() as cur:
        cur.execute(f"SELECT * FROM findings WHERE {where} ORDER BY created_at DESC LIMIT ?",
                    params + [limit])
        return [dict(r) for r in cur.fetchall()]


def resolve_finding(finding_id):
    with db_cursor() as cur:
        cur.execute("UPDATE findings SET resolved = 1 WHERE id = ?", (finding_id,))


def set_ai_summary(finding_id, summary: str):
    with db_cursor() as cur:
        cur.execute("UPDATE findings SET ai_summary = ? WHERE id = ?", (summary, finding_id))


def set_standard_ref(finding_id, ref: str):
    with db_cursor() as cur:
        cur.execute("UPDATE findings SET standard_ref = ? WHERE id = ?", (ref, finding_id))


def finding_exists(product_id, source, rule_id, file_path, line_num):
    """Deduplication check.

    NULL-safe on purpose: add_finding() leaves omitted columns as NULL, and in
    SQL `NULL = 0` and `NULL = ''` are never true — so a plain `=` comparison
    silently fails to match and every re-scan re-inserts the same finding.
    COALESCE normalises both sides so callers can omit fields freely.
    """
    with db_cursor() as cur:
        cur.execute("""
            SELECT 1 FROM findings
            WHERE product_id = ?
              AND source     = ?
              AND COALESCE(rule_id,   '') = COALESCE(?, '')
              AND COALESCE(file_path, '') = COALESCE(?, '')
              AND COALESCE(line_num,   0) = COALESCE(?,  0)
              AND resolved = 0
        """, (product_id, source, rule_id, file_path, line_num))
        return cur.fetchone() is not None


def _dedup_selftest():
    """Fails if the NULL-safe dedup regresses."""
    init_db()
    upsert_product("dedup-probe", "Dedup Probe", environment="dev")
    try:
        add_finding("dedup-probe", "sast", "low", "t", rule_id="R1",
                    file_path="https://x/")            # line_num left NULL
        assert finding_exists("dedup-probe", "sast", "R1", "https://x/", 0), \
            "NULL line_num must match a 0 probe"
        assert finding_exists("dedup-probe", "sast", "R1", "https://x/", None), \
            "NULL line_num must match a None probe"
        assert not finding_exists("dedup-probe", "sast", "R2", "https://x/", 0), \
            "different rule_id must not match"
        print("db dedup selftest OK")
    finally:
        delete_product("dedup-probe")


def _product_dir_selftest():
    """Every registered product must get a real directory with a live
    info.json — this is what 'save automatically' actually means, so it
    has to be verified against the real filesystem, not assumed from the
    upsert_product() code path looking right."""
    import json, shutil
    init_db()
    upsert_product("dir-probe", "Dir Probe", repo_url="https://example.com/",
                   environment="staging")
    try:
        d = product_dir("dir-probe")
        assert os.path.isdir(d), "product directory was not created"
        assert os.path.isdir(os.path.join(d, "reports")), "reports/ subdir missing"
        info_path = os.path.join(d, "info.json")
        assert os.path.isfile(info_path), "info.json was not written"
        with open(info_path, encoding="utf-8") as fh:
            info = json.load(fh)
        assert info["repo_url"] == "https://example.com/", "URL not saved to disk"
        assert info["environment"] == "staging"
        # A second upsert (e.g. a re-scan) must refresh info.json, not leave it stale.
        upsert_product("dir-probe", "Dir Probe", repo_url="https://example.com/v2",
                       environment="staging")
        with open(info_path, encoding="utf-8") as fh:
            info2 = json.load(fh)
        assert info2["repo_url"] == "https://example.com/v2", "info.json did not refresh"
        print("db product_dir selftest OK")
    finally:
        delete_product("dir-probe")
        shutil.rmtree(product_dir("dir-probe"), ignore_errors=True)


def _users_selftest():
    """Password hashing, role validation, and login must all behave exactly
    as the auth layer assumes — this is the thing that gates every account
    in the system, so it gets checked directly rather than trusted."""
    init_db()
    existing = get_user_by_username("selftest-probe")
    if existing:
        delete_user(existing["id"])
    uid = create_user("selftest-probe", "correct horse battery staple", role="operator")
    try:
        u = get_user(uid)
        assert u["username"] == "selftest-probe"
        assert u["role"] == "operator"
        assert "password" not in str(list_users())  # list_users() must never leak hashes

        assert verify_login("selftest-probe", "correct horse battery staple") is not None, \
            "correct password must verify"
        assert verify_login("selftest-probe", "wrong password") is None, \
            "wrong password must not verify"
        assert verify_login("no-such-user-at-all", "anything") is None, \
            "nonexistent user must not verify (and must not raise)"

        set_user_role(uid, "admin")
        assert get_user(uid)["role"] == "admin"
        try:
            set_user_role(uid, "not-a-real-role")
            raise AssertionError("invalid role must be rejected")
        except ValueError:
            pass

        set_user_password(uid, "a different password")
        assert verify_login("selftest-probe", "a different password") is not None
        assert verify_login("selftest-probe", "correct horse battery staple") is None, \
            "old password must stop working after a change"

        print("db users selftest OK")
    finally:
        delete_user(uid)


def _risk_history_selftest():
    """Every update_risk_score() call must leave a new row, in chronological
    order, with the open-finding count at that moment — this is the entire
    data source for any trend chart, so a silent gap here means a chart
    that quietly lies about the product's history."""
    import time
    init_db()
    upsert_product("history-probe", "History Probe", environment="dev")
    try:
        update_risk_score("history-probe", 10.0)
        time.sleep(0.01)
        update_risk_score("history-probe", 25.0)
        time.sleep(0.01)
        update_risk_score("history-probe", 15.0)

        hist = get_risk_history("history-probe")
        assert len(hist) == 3, f"expected 3 snapshots, got {len(hist)}"
        assert [h["risk_score"] for h in hist] == [10.0, 25.0, 15.0], \
            "history must be chronological (oldest first), not insertion-reversed"
        assert all("recorded_at" in h and "open_findings" in h for h in hist)

        # The product's own current score must always match the LAST snapshot.
        assert get_product("history-probe")["risk_score"] == hist[-1]["risk_score"]

        print("db risk_history selftest OK")
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM risk_history WHERE product_id = ?", ("history-probe",))
        delete_product("history-probe")


# ── Agent events ──────────────────────────────────────────────────────────────

def log_agent_event(product_id, agent_type, payload_json):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO agent_events (product_id, agent_type, payload_json, received_at)
            VALUES (?, ?, ?, ?)
        """, (product_id, agent_type, payload_json, _utcnow_iso()))


# ── Policies ──────────────────────────────────────────────────────────────────

def get_policies(enabled_only=True):
    with db_cursor() as cur:
        q = "SELECT * FROM policies WHERE enabled=1" if enabled_only else "SELECT * FROM policies"
        cur.execute(q + " ORDER BY id")
        return [dict(r) for r in cur.fetchall()]


def add_policy(name, condition_json, action_json):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO policies (name, condition_json, action_json, created_at)
            VALUES (?, ?, ?, ?)
        """, (name, condition_json, action_json, _utcnow_iso()))
        return cur.lastrowid


def delete_policy(policy_id):
    with db_cursor() as cur:
        cur.execute("DELETE FROM policies WHERE id = ?", (policy_id,))


# ── CVE cache ─────────────────────────────────────────────────────────────────

def upsert_cve(cve_id, cvss_score, severity, description, published, last_modified):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO cve_cache (cve_id, cvss_score, severity, description, published, last_modified)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                cvss_score=excluded.cvss_score, severity=excluded.severity,
                description=excluded.description, last_modified=excluded.last_modified
        """, (cve_id, cvss_score, severity, description, published, last_modified))


def get_cve(cve_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM cve_cache WHERE cve_id = ?", (cve_id,))
        r = cur.fetchone()
        return dict(r) if r else None


# ── CISA KEV cache ────────────────────────────────────────────────────────────
# Separate from cve_cache (NVD data) on purpose: NVD tells you how bad a CVE
# theoretically is (CVSS); KEV tells you it is *confirmed being exploited
# right now*. Different question, different source, different table.

def upsert_kev(cve_id, vulnerability_name, date_added, due_date, ransomware_use):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO kev_cache (cve_id, vulnerability_name, date_added, due_date,
                                   ransomware_use, cached_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                vulnerability_name=excluded.vulnerability_name,
                date_added=excluded.date_added, due_date=excluded.due_date,
                ransomware_use=excluded.ransomware_use, cached_at=excluded.cached_at
        """, (cve_id, vulnerability_name, date_added, due_date, ransomware_use, _utcnow_iso()))


def get_kev(cve_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM kev_cache WHERE cve_id = ?", (cve_id,))
        r = cur.fetchone()
        return dict(r) if r else None


def kev_count():
    with db_cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM kev_cache")
        return cur.fetchone()[0]


# ── Action log ────────────────────────────────────────────────────────────────

def log_action(product_id, action_type, detail, triggered_by="policy"):
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO action_log (product_id, action_type, detail, triggered_by, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (product_id, action_type, detail, triggered_by, _utcnow_iso()))


def get_action_log(product_id=None, limit=100):
    with db_cursor() as cur:
        if product_id:
            cur.execute("SELECT * FROM action_log WHERE product_id=? ORDER BY created_at DESC LIMIT ?",
                        (product_id, limit))
        else:
            cur.execute("SELECT * FROM action_log ORDER BY created_at DESC LIMIT ?", (limit,))
        return [dict(r) for r in cur.fetchall()]


# ── Stats ─────────────────────────────────────────────────────────────────────

def get_stats():
    """One round trip instead of five — this runs on every dashboard load
    plus every 5-second SSE tick, so the query count multiplies fast."""
    with db_cursor() as cur:
        cur.execute("""
            SELECT
                (SELECT COUNT(*) FROM products)                                   AS total_products,
                (SELECT COUNT(*) FROM products WHERE quarantined=1)               AS quarantined,
                (SELECT COUNT(*) FROM findings)                                   AS total_findings,
                (SELECT COUNT(*) FROM findings WHERE resolved=0)                  AS open_findings,
                (SELECT COUNT(*) FROM findings
                  WHERE resolved=0 AND severity='critical')                       AS critical_findings,
                (SELECT AVG(risk_score) FROM products)                            AS avg_risk_score
        """)
        r = cur.fetchone()
        return {
            "total_products":    r["total_products"],
            "quarantined":       r["quarantined"],
            "total_findings":    r["total_findings"],
            "open_findings":     r["open_findings"],
            "critical_findings": r["critical_findings"],
            "avg_risk_score":    round(r["avg_risk_score"] or 0.0, 1),
        }
