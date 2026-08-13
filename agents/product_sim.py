"""
Athena demo event generator.
Sends realistic finding events for 4 demo products.
"""
import argparse
import json
import os
import random
import sys
import time
import urllib.request
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agents.agent_auth import generate_token, payload_body_hash

INGEST_URL = os.environ.get("INGEST_URL", "http://127.0.0.1:5050/api/ingest")

DEMO_PRODUCTS = [
    ("api-gateway",  "python"),
    ("web-frontend", "typescript"),
    ("auth-service", "python"),
    ("billing-api",  "python"),
]

DEMO_CVES = [
    ("CVE-2023-32681", "requests", "2.28.1", 6.1, "medium"),
    ("CVE-2024-35195", "requests", "2.31.0", 9.1, "critical"),
    ("CVE-2023-43804",  "urllib3",  "1.26.7", 7.5, "high"),
    ("CVE-2022-23491",  "certifi",  "2022.9.14", 6.5, "medium"),
]

SAST_FINDINGS = [
    ("B105", "hardcoded_password_string", "src/auth.py",   42,  "medium"),
    ("B608", "sql_injection",            "src/db.py",      87,  "high"),
    ("B201", "flask_debug_true",         "app.py",         3,   "low"),
    ("E501", "xss_reflected",           "src/views.py",   124,  "high"),
]

AUTH_PATTERNS = [
    ("credential_stuffing", "high",   55, 30),
    ("brute_force",         "medium", 20, 3),
    ("password_spray",      "low",    8,  12),
]


def _post(product_id, agent_type, payload: dict):
    sign_fields = {k: payload[k] for k in sorted(payload) if k not in ("token", "timestamp", "body_hash")}
    bh = payload_body_hash(sign_fields)
    token, ts = generate_token(product_id, bh)
    envelope = {**payload, "product_id": product_id, "agent_type": agent_type,
                "timestamp": ts, "token": token, "body_hash": bh}
    data = json.dumps(envelope).encode()
    req = urllib.request.Request(INGEST_URL, data=data,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return True, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return False, {"error": e.read().decode(), "status": e.code}
    except Exception as e:
        return False, {"error": str(e)}


def send_dependency(product_id, malicious=False):
    cve = random.choice(DEMO_CVES)
    if not malicious and cve[4] == "critical":
        cve = DEMO_CVES[0]
    ok, r = _post(product_id, "dependency", {
        "package": cve[1], "version": cve[2],
        "cve_id": cve[0], "cvss": cve[3], "severity": cve[4],
        "title": f"{cve[1]} {cve[2]} — {cve[0]}",
        "detail": f"Vulnerability in {cve[1]} {cve[2]}. CVSS {cve[3]}.",
    })
    tag = "THREAT" if malicious else "normal"
    print(f"[{product_id}/dep/{tag}] {cve[0]} cvss={cve[3]} -> {'OK' if ok else 'FAIL'} {r}")


def send_sast(product_id):
    f = random.choice(SAST_FINDINGS)
    ok, r = _post(product_id, "sast", {
        "rule_id": f[0], "title": f[1].replace("_", " ").title(),
        "file_path": f[2], "line_num": f[3], "severity": f[4],
        "detail": f"SAST rule {f[0]} triggered in {f[2]}:{f[3]}",
    })
    print(f"[{product_id}/sast] {f[0]} {f[2]}:{f[3]} -> {'OK' if ok else 'FAIL'}")


def send_auth(product_id, malicious=False):
    if malicious:
        pat = AUTH_PATTERNS[0]
    else:
        pat = random.choice(AUTH_PATTERNS[1:])
    ok, r = _post(product_id, "auth", {
        "suspected_type": pat[0], "severity": pat[1],
        "failure_count": pat[2] + random.randint(0, 10),
        "unique_ips": pat[3],
        "title": f"Auth anomaly: {pat[0].replace('_',' ')}",
        "detail": f"{pat[2]} failures from {pat[3]} unique IPs in 60s",
    })
    tag = "ATTACK" if malicious else "normal"
    print(f"[{product_id}/auth/{tag}] {pat[0]} -> {'OK' if ok else 'FAIL'}")


def send_secret(product_id):
    ok, r = _post(product_id, "secret", {
        "pattern_type": "aws_access_key",
        "file_path": "config/deploy.yaml",
        "commit": "a3f8c12",
        "entropy_score": 4.8,
        "severity": "critical",
        "title": "AWS access key detected in config/deploy.yaml",
        "detail": "High-entropy string matching AWS_ACCESS_KEY pattern. Commit a3f8c12.",
    })
    print(f"[{product_id}/secret] aws_access_key -> {'OK' if ok else 'FAIL'}")


def run_once():
    """One round of demo events matching the 4 demo products."""
    send_dependency("api-gateway",  malicious=True)   # critical CVE
    send_dependency("web-frontend", malicious=False)
    send_sast("web-frontend")
    send_auth("auth-service",       malicious=True)   # credential stuffing
    send_dependency("auth-service", malicious=True)
    send_dependency("billing-api",  malicious=False)
    # secret leak on billing-api once in a while
    if random.random() < 0.3:
        send_secret("billing-api")


def run_loop(interval=10.0, malicious_chance=0.4):
    print(f"[product_sim] Ingesting to {INGEST_URL} every {interval}s")
    while True:
        for pid, _ in DEMO_PRODUCTS:
            malicious = random.random() < malicious_chance
            send_dependency(pid, malicious=malicious)
            if random.random() < 0.3:
                send_sast(pid)
            if random.random() < 0.2:
                send_auth(pid, malicious=malicious)
        time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--malicious-chance", type=float, default=0.4)
    args = parser.parse_args()
    if args.once:
        run_once()
    else:
        run_loop(args.interval, args.malicious_chance)
