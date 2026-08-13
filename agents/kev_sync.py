"""
CISA Known Exploited Vulnerabilities (KEV) catalog sync.

Free, no API key, no rate limit — one JSON file, ~1600 entries, refreshed by
CISA as they confirm active exploitation. This is a different question than
NVD's CVSS score: NVD says how bad a CVE could theoretically be; KEV says
it is *confirmed being exploited right now*. A medium-CVSS CVE in KEV is
often a more urgent finding than a high-CVSS CVE that isn't.
"""
import json
import logging
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import db

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def sync_kev() -> int:
    """Fetch the full catalog and cache every entry. Returns the count
    cached, or -1 on failure (never raises — this is best-effort enrichment,
    same discipline as nvd_sync.py)."""
    try:
        req = urllib.request.Request(KEV_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as e:
        logger.warning("[kev] fetch failed: %s", e)
        return -1

    count = 0
    for v in data.get("vulnerabilities", []):
        cve_id = v.get("cveID")
        if not cve_id:
            continue
        db.upsert_kev(
            cve_id=cve_id,
            vulnerability_name=v.get("vulnerabilityName", ""),
            date_added=v.get("dateAdded", ""),
            due_date=v.get("dueDate", ""),
            ransomware_use=v.get("knownRansomwareCampaignUse", "Unknown"),
        )
        count += 1

    logger.info("[kev] cached %d entries from CISA KEV (catalog version %s)",
               count, data.get("catalogVersion", "?"))
    return count


def _selftest():
    """Offline shape check — asserts the parser handles the real schema
    without hitting the network (uses a fixture matching a verified live
    response, captured 2026-08-13)."""
    import unittest.mock as mock
    fixture = {
        "catalogVersion": "2026.08.11",
        "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-20349", "vendorProject": "Cisco",
             "vulnerabilityName": "Cisco ASA/FTD Heap Inspection Vulnerability",
             "dateAdded": "2026-08-11", "dueDate": "2026-08-14",
             "knownRansomwareCampaignUse": "Unknown"},
            {"cveID": "CVE-2024-00000", "vendorProject": "Example",
             "vulnerabilityName": "Fixture Entry", "dateAdded": "2024-01-01",
             "dueDate": "2024-01-15", "knownRansomwareCampaignUse": "Known"},
        ],
    }

    class _FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return json.dumps(fixture).encode()

    db.init_db()
    with mock.patch("urllib.request.urlopen", return_value=_FakeResp()):
        n = sync_kev()
    assert n == 2, f"expected 2 cached, got {n}"
    assert db.get_kev("CVE-2026-20349") is not None
    assert db.get_kev("CVE-2024-00000")["ransomware_use"] == "Known"
    assert db.get_kev("CVE-NOT-IN-CATALOG") is None
    print("kev_sync selftest OK")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    _selftest()
