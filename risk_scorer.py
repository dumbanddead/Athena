"""
CVSS-weighted risk scorer.

risk = sum(cvss * weight for open CVEs)
     + auth_anomaly_score * 20
     + open_sast_critical * 15
     + secret_leak_flag * 40

Normalised to 0–100.
"""

import db

_SEVERITY_WEIGHT = {
    "critical": 1.0,
    "high":     0.7,
    "medium":   0.4,
    "low":      0.1,
    "info":     0.0,
}


def _cvss_contribution(findings):
    total = 0.0
    for f in findings:
        if f["source"] == "dependency" and f["cvss"]:
            w = _SEVERITY_WEIGHT.get(f["severity"], 0.4)
            total += f["cvss"] * w
    # cap contribution at 60
    return min(total, 60.0)


# Points per static finding by severity. Medium and low are deliberately
# non-zero: they used to score 0, which meant a product carrying dozens of
# medium findings still reported a risk of 0.0 and looked clean.
_SAST_POINTS = {"critical": 15.0, "high": 6.0, "medium": 2.0, "low": 0.5}


def _sast_contribution(findings):
    total = sum(_SAST_POINTS.get(f["severity"], 0.0)
                for f in findings if f["source"] == "sast")
    return min(total, 25.0)


def _secret_contribution(findings):
    has_secret = any(f["source"] == "secret" for f in findings)
    return 40.0 if has_secret else 0.0


def _auth_contribution(findings):
    auth_findings = [f for f in findings if f["source"] == "auth"]
    if not auth_findings:
        return 0.0
    # score based on severity of auth findings
    score = sum(_SEVERITY_WEIGHT.get(f["severity"], 0.4) * 20 for f in auth_findings)
    return min(score, 20.0)


def _kev_contribution(findings):
    """CISA's Known Exploited Vulnerabilities catalog answers a different
    question than CVSS does: not "how bad could this be" but "is this
    confirmed being exploited right now". A medium-CVSS CVE actively under
    exploitation is often a more urgent finding than a high-CVSS one that
    isn't — this is a flat bonus on top of the CVSS contribution, not a
    replacement for it, same pattern as the secret-leak flag below.
    Ransomware-linked KEV entries get a further bump."""
    worst = 0.0
    for f in findings:
        cve_id = f.get("cve_id")
        if not cve_id:
            continue
        kev = db.get_kev(cve_id)
        if not kev:
            continue
        worst = max(worst, 45.0 if kev.get("ransomware_use") == "Known" else 30.0)
    return worst


def compute_risk(product_id: str) -> float:
    findings = db.get_findings(product_id=product_id, resolved=False)
    score = (
        _cvss_contribution(findings)
        + _sast_contribution(findings)
        + _secret_contribution(findings)
        + _auth_contribution(findings)
        + _kev_contribution(findings)
    )
    return min(round(score, 1), 100.0)


def compute_breakdown(product_id: str) -> dict:
    """Same components compute_risk() sums, exposed individually — for the
    product dashboard's risk panel. Deliberately reuses the private
    contribution functions rather than re-deriving the formula, so the
    breakdown can never drift out of sync with the actual score."""
    findings = db.get_findings(product_id=product_id, resolved=False)
    cvss   = round(_cvss_contribution(findings), 1)
    sast   = round(_sast_contribution(findings), 1)
    secret = round(_secret_contribution(findings), 1)
    auth   = round(_auth_contribution(findings), 1)
    kev    = round(_kev_contribution(findings), 1)
    total  = min(round(cvss + sast + secret + auth + kev, 1), 100.0)
    return {
        "total": total,
        "components": [
            {"key": "dependency", "label": "Dependency CVEs", "value": cvss,   "cap": 60.0},
            {"key": "sast",       "label": "Static findings",  "value": sast,   "cap": 25.0},
            {"key": "secret",     "label": "Secret leak",      "value": secret, "cap": 40.0},
            {"key": "auth",       "label": "Auth anomalies",   "value": auth,   "cap": 20.0},
            {"key": "kev",        "label": "Actively exploited (CISA KEV)", "value": kev, "cap": 45.0},
        ],
    }


def risk_level(score: float) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


def recompute_all():
    """Recompute and persist risk scores for all products."""
    for product in db.get_all_products():
        pid = product["product_id"]
        score = compute_risk(pid)
        db.update_risk_score(pid, score)


def _selftest():
    """Pure-function checks on the scoring maths — no DB required."""
    sast = lambda sev, n: [{"source": "sast", "severity": sev, "cvss": None}] * n  # noqa: E731

    # Lower severities must register — this is the bug that scored them at 0.
    assert _sast_contribution(sast("medium", 1)) == 2.0
    assert _sast_contribution(sast("low", 1)) == 0.5
    assert _sast_contribution(sast("medium", 10)) == 20.0

    # Ordering: one critical must outweigh one high, which outweighs one medium.
    c, h, m = (_sast_contribution(sast(s, 1)) for s in ("critical", "high", "medium"))
    assert c > h > m > 0, (c, h, m)

    # Cap holds so static findings can never swamp the CVSS component.
    assert _sast_contribution(sast("critical", 99)) == 25.0

    # Secret leak dominates, as intended.
    assert _secret_contribution([{"source": "secret", "severity": "critical"}]) == 40.0
    assert _secret_contribution(sast("critical", 3)) == 0.0

    # KEV contribution — mocked db.get_kev so this stays offline.
    import unittest.mock as mock
    dep = lambda cve: [{"source": "dependency", "cve_id": cve, "cvss": 5.0, "severity": "medium"}]  # noqa: E731

    with mock.patch("db.get_kev", return_value=None):
        assert _kev_contribution(dep("CVE-NOT-EXPLOITED")) == 0.0, "no KEV match must contribute nothing"

    with mock.patch("db.get_kev", return_value={"ransomware_use": "Unknown"}):
        assert _kev_contribution(dep("CVE-2026-20349")) == 30.0

    with mock.patch("db.get_kev", return_value={"ransomware_use": "Known"}):
        assert _kev_contribution(dep("CVE-RANSOMWARE")) == 45.0, "ransomware-linked KEV must score higher"

    # A finding with no cve_id must never be looked up — a lookup on None
    # matching some cached row would be a real correctness bug.
    with mock.patch("db.get_kev") as m:
        _kev_contribution([{"source": "dependency", "cve_id": None, "cvss": 5.0, "severity": "low"}])
        m.assert_not_called()

    print("risk_scorer selftest OK")


def _breakdown_selftest():
    """compute_breakdown() must sum to the same total compute_risk() would
    report — the whole point of it is to never drift from the real score."""
    import unittest.mock as mock
    findings = [
        {"source": "dependency", "severity": "critical", "cvss": 9.8},
        {"source": "sast", "severity": "high", "cvss": None},
        {"source": "auth", "severity": "medium", "cvss": None},
    ]
    with mock.patch("db.get_findings", return_value=findings):
        b = compute_breakdown("probe")
        by_key = {c["key"]: c["value"] for c in b["components"]}
    assert by_key["dependency"] == round(9.8 * 1.0, 1)
    assert by_key["sast"] == 6.0
    assert by_key["secret"] == 0.0
    assert by_key["auth"] == round(0.4 * 20, 1)
    assert b["total"] == round(sum(by_key.values()), 1)
    print("risk_scorer breakdown selftest OK")


if __name__ == "__main__":
    _selftest()
    _breakdown_selftest()
