"""
NVD REST API 2.0 sync — free, no API key required (5 req/30s limit).
Optional NVD_API_KEY env var raises limit to 50 req/30s.
"""
import json
import os
import time
import urllib.request
import urllib.error
import logging
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import db

logger = logging.getLogger(__name__)

NVD_BASE  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_KEY   = os.environ.get("NVD_API_KEY", "")
_DELAY    = 6.0 if not NVD_KEY else 0.6   # rate-limit safe delay between requests


def _fetch(params: dict) -> dict:
    qs = "&".join(f"{k}={urllib.parse.quote(str(v))}" for k, v in params.items())
    url = f"{NVD_BASE}?{qs}"
    headers = {"Accept": "application/json"}
    if NVD_KEY:
        headers["apiKey"] = NVD_KEY
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    return "low"


def sync_cves_for_package(package_name: str, max_results: int = 20):
    """Search NVD for CVEs mentioning this package and cache them."""
    import urllib.parse
    try:
        data = _fetch({"keywordSearch": package_name, "resultsPerPage": max_results})
    except Exception as e:
        logger.warning("[nvd] fetch failed for %s: %s", package_name, e)
        return []

    cached = []
    for item in data.get("vulnerabilities", []):
        cve_data = item.get("cve", {})
        cve_id   = cve_data.get("id", "")
        if not cve_id:
            continue

        # Extract CVSS score (prefer v3.1, fall back to v2)
        metrics  = cve_data.get("metrics", {})
        cvss     = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key, [])
            if entries:
                try:
                    cvss = float(entries[0]["cvssData"]["baseScore"])
                except (KeyError, TypeError, ValueError):
                    pass
                if cvss is not None:
                    break

        desc = ""
        for d in cve_data.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        db.upsert_cve(
            cve_id       = cve_id,
            cvss_score   = cvss or 0.0,
            severity     = _severity_from_cvss(cvss or 0.0),
            description  = desc[:500],
            published    = cve_data.get("published", ""),
            last_modified= cve_data.get("lastModified", ""),
        )
        cached.append(cve_id)
        time.sleep(_DELAY)

    logger.info("[nvd] cached %d CVEs for package '%s'", len(cached), package_name)
    return cached


def sync_known_packages():
    """Sync CVEs for commonly used packages in the demo products."""
    packages = ["requests", "urllib3", "flask", "django", "certifi", "pillow",
                "cryptography", "paramiko", "pyyaml", "jinja2"]
    db.init_db()
    for pkg in packages:
        logger.info("[nvd] syncing %s", pkg)
        sync_cves_for_package(pkg)
        time.sleep(_DELAY)
    logger.info("[nvd] sync complete")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    db.init_db()
    sync_known_packages()
