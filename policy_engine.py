"""
Policy engine — evaluates JSON condition rules against a finding event
and dispatches configured actions.

Condition JSON shape:
  {
    "finding.severity":  "critical",          # exact match
    "finding.source":    "secret",
    "product.environment": "prod",
    "finding.cvss_gte":  9.0,                 # numeric >=
    "finding.severity_gte": "high"            # ordinal >= (low < medium < high < critical)
  }
  All keys must match (AND logic).

Action JSON shape:
  ["quarantine_product", "slack_notify", "open_github_issue", "block_deploy"]

  Actions needing a per-policy parameter (currently just "webhook") take a
  dict instead of a plain string:
  ["quarantine_product", {"type": "webhook", "url": "https://example.com/hook"}]
  This is how a customer wires PagerDuty, Teams, Discord, or their own
  endpoint per-policy — not locked to one global URL the way Slack/GitHub are.

Integrations that require external services are stubbed when credentials
are absent — they log the intent but make no outbound call. A webhook has no
"absent credential" case (the URL is the policy's own config), so it always
attempts the real call and logs success or failure, never a stub.
"""

import json
import logging
import os
import urllib.request
import urllib.error

import db
import ai_triage

logger = logging.getLogger(__name__)

SLACK_WEBHOOK  = os.environ.get("SLACK_WEBHOOK_URL", "")
GITHUB_TOKEN   = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPO    = os.environ.get("GITHUB_REPO", "")   # "owner/repo"


def _triage_text(finding: dict, product: dict) -> str | None:
    """AI-generated plain-language summary, persisted to the finding row.

    Best-effort only: ai_triage returns None on any failure (no key, network
    error, bad response) and this must never block or fail the alert it's
    attached to — a missing summary means the raw finding still goes out.
    """
    summary = ai_triage.summarize_finding(finding, product)
    if summary and finding.get("id"):
        db.set_ai_summary(finding["id"], summary)
    return summary


# ── Condition evaluation ──────────────────────────────────────────────────────

# Ordinal so "finding.severity_gte" can express "high or worse" as one rule
# instead of one policy per exact severity string. "info" ranks below "low"
# since it's Athena's placeholder for non-findings (see ingest's boot event).
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _matches(condition: dict, finding: dict, product: dict) -> bool:
    ctx = {
        "finding.severity":          finding.get("severity", ""),
        "finding.source":            finding.get("source", ""),
        "finding.cvss":              finding.get("cvss") or 0.0,
        "product.environment":       product.get("environment", ""),
        "product.risk_score":        product.get("risk_score", 0.0),
        "product.quarantined":       product.get("quarantined", 0),
    }
    for key, expected in condition.items():
        if key.endswith("_gte"):
            field = key[:-4]
            if field == "finding.severity":
                actual_rank = _SEVERITY_RANK.get(str(ctx["finding.severity"]).lower(), 0)
                want_rank   = _SEVERITY_RANK.get(str(expected).lower(), 0)
                if actual_rank < want_rank:
                    return False
            elif ctx.get(field, 0) < expected:
                return False
        else:
            if str(ctx.get(key, "")) != str(expected):
                return False
    return True


# ── Action handlers ───────────────────────────────────────────────────────────

def _quarantine_product(product_id, finding):
    db.set_product_quarantined(product_id, True)
    db.log_action(product_id, "quarantine_product",
                  f"Auto-quarantined due to {finding['source']} finding: {finding['title']}")
    logger.warning("[policy] Quarantined product %s", product_id)


def _block_deploy(product_id, finding):
    db.set_deploy_blocked(product_id, True)
    db.log_action(product_id, "block_deploy",
                  f"Deploy blocked due to {finding['source']} finding: {finding['title']}")
    logger.warning("[policy] Deploy blocked for product %s", product_id)


def _slack_notify(product_id, finding, product):
    ai_summary = _triage_text(finding, product)   # None if not configured/failed

    if not SLACK_WEBHOOK:
        logger.info("[policy] slack_notify stubbed (no SLACK_WEBHOOK_URL): %s %s",
                    product_id, finding["title"])
        db.log_action(product_id, "slack_notify_stub",
                      f"Would notify Slack: {finding['severity']} {finding['title']}"
                      + (f" — AI: {ai_summary}" if ai_summary else ""))
        return
    text = (
        f":rotating_light: *Athena Alert* — `{product_id}` ({product.get('environment','')})\n"
        f"*{finding['severity'].upper()}* {finding['source']} finding: {finding['title']}\n"
        f"Risk score: {product.get('risk_score', 0)}"
    )
    if ai_summary:
        # AI output is a summarization aid, not a verified fact — labelled
        # explicitly so nobody mistakes a hallucinated detail for ground truth.
        text += f"\n\n_AI triage:_ {ai_summary}"
    payload = {"text": text}
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(SLACK_WEBHOOK, data=data,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
        db.log_action(product_id, "slack_notify", finding["title"])
    except Exception as e:
        logger.error("[policy] Slack notify failed: %s", e)


def _open_github_issue(product_id, finding, product):
    if not GITHUB_TOKEN or not GITHUB_REPO:
        logger.info("[policy] open_github_issue stubbed (no GITHUB_TOKEN/REPO): %s %s",
                    product_id, finding["title"])
        db.log_action(product_id, "github_issue_stub",
                      f"Would open GitHub issue: {finding['title']}")
        return
    title = f"[Athena] {finding['severity'].upper()} — {product_id}: {finding['title']}"
    body_lines = [
        f"**Product:** `{product_id}` ({product.get('environment','')})",
        f"**Source:** {finding['source']}",
        f"**Severity:** {finding['severity']}",
    ]
    if finding.get("cvss"):
        body_lines.append(f"**CVSS:** {finding['cvss']}")
    if finding.get("cve_id"):
        body_lines.append(f"**CVE:** [{finding['cve_id']}](https://nvd.nist.gov/vuln/detail/{finding['cve_id']})")
    if finding.get("detail"):
        body_lines.append(f"\n**Detail:**\n{finding['detail']}")
    body_lines.append("\n_Auto-generated by Athena_")
    payload = {"title": title, "body": "\n".join(body_lines), "labels": ["security", "athena"]}
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            f"https://api.github.com/repos/{GITHUB_REPO}/issues",
            data=data,
            headers={
                "Authorization": f"Bearer {GITHUB_TOKEN}",
                "Content-Type": "application/json",
                "Accept": "application/vnd.github+json",
            },
            method="POST",
        )
        urllib.request.urlopen(req, timeout=10)
        db.log_action(product_id, "github_issue", finding["title"])
    except Exception as e:
        logger.error("[policy] GitHub issue creation failed: %s", e)


def _webhook(product_id, finding, product, url):
    """Generic outbound webhook — the customer's own PagerDuty/Teams/Discord/
    internal endpoint, not locked to Slack or GitHub. The URL is set by
    whoever configured the policy (an authenticated dashboard user), not by
    request input, so this doesn't need the SSRF guard /api/scan has for
    anonymous-adjacent, user-supplied scan targets — but it's still an
    outbound POST of finding data, so failures are logged, never raised."""
    payload = {
        "event": "athena.finding",
        "product_id": product_id,
        "product_name": product.get("name"),
        "environment": product.get("environment"),
        "risk_score": product.get("risk_score"),
        "finding": {
            "id": finding.get("id"), "source": finding.get("source"),
            "severity": finding.get("severity"), "title": finding.get("title"),
            "cvss": finding.get("cvss"), "cve_id": finding.get("cve_id"),
        },
    }
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=8)
        db.log_action(product_id, "webhook", f"Posted to {url}: {finding['title']}")
    except Exception as e:
        logger.error("[policy] webhook to %s failed: %s", url, e)
        db.log_action(product_id, "webhook_failed", f"{url}: {e}")


_ACTION_MAP = {
    "quarantine_product": _quarantine_product,
    "block_deploy":       _block_deploy,
    "slack_notify":       _slack_notify,
    "open_github_issue":  _open_github_issue,
    "webhook":            _webhook,
}


def _normalize_action(action):
    """Plain string ("slack_notify") or a parameterized dict
    ({"type": "webhook", "url": "..."}) — dict actions carry their own
    per-policy config instead of reading one global env var. Returns
    (action_name, params) either way, so the dispatch loop never has to
    branch on the shape itself."""
    if isinstance(action, dict):
        return action.get("type"), action
    return action, {}


# ── Public API ────────────────────────────────────────────────────────────────

def matching_policies(finding: dict, product: dict) -> list:
    """Read-only: which enabled policies match this finding right now, with
    no side effects. Powers the "why did/would this fire" view on a
    finding's detail — real traceability instead of a black box between a
    finding landing and an action appearing in the log."""
    out = []
    for policy in db.get_policies(enabled_only=True):
        try:
            condition = json.loads(policy["condition_json"])
        except (json.JSONDecodeError, KeyError):
            continue
        if _matches(condition, finding, product):
            out.append({"id": policy["id"], "name": policy["name"],
                        "actions": policy["action_json"]})
    return out


def evaluate(finding: dict):
    """
    Evaluate all enabled policies against a finding.
    Called after every new finding is inserted.
    """
    product = db.get_product(finding["product_id"])
    if not product:
        return
    policies = db.get_policies(enabled_only=True)
    for policy in policies:
        try:
            condition = json.loads(policy["condition_json"])
            actions   = json.loads(policy["action_json"])
        except (json.JSONDecodeError, KeyError):
            continue
        if not _matches(condition, finding, product):
            continue
        logger.info("[policy] '%s' matched finding %s — running %s",
                    policy["name"], finding.get("id"), actions)
        for action in actions:
            action_name, params = _normalize_action(action)
            handler = _ACTION_MAP.get(action_name)
            if not handler:
                continue
            try:
                if action_name == "webhook":
                    url = params.get("url")
                    if not url:
                        logger.warning("[policy] webhook action missing 'url' in policy '%s'", policy["name"])
                        continue
                    handler(finding["product_id"], finding, product, url)
                elif action_name in ("slack_notify", "open_github_issue"):
                    handler(finding["product_id"], finding, product)
                else:
                    handler(finding["product_id"], finding)
            except Exception as e:
                logger.error("[policy] action %s failed: %s", action_name, e)


_DEFAULT_POLICIES = [
    {
        "name": "Critical CVE in production — quarantine + notify",
        "condition": {"finding.source": "dependency", "finding.severity": "critical",
                      "product.environment": "prod"},
        "actions": ["quarantine_product", "slack_notify"],
    },
    {
        "name": "Secret leak detected — block deploy + notify",
        "condition": {"finding.source": "secret"},
        "actions": ["block_deploy", "slack_notify", "open_github_issue"],
    },
    {
        "name": "Critical SAST finding in production",
        "condition": {"finding.source": "sast", "finding.severity": "critical",
                      "product.environment": "prod"},
        "actions": ["slack_notify", "open_github_issue"],
    },
    {
        # Every external site Athena scanned this session came back missing
        # CSP (rated "high") — that's a real, recurring gap with no policy
        # covering it, since the two rules above only match dependency/SAST
        # sources. severity_gte closes it without one rule per source type.
        "name": "High-severity finding in production — notify",
        "condition": {"finding.severity_gte": "high", "product.environment": "prod"},
        "actions": ["slack_notify"],
    },
    {
        # The demo simulator generates credential-stuffing / brute-force
        # findings (source="auth") and, before this policy existed, nothing
        # in the default set ever matched finding.source == "auth" — those
        # events fired zero actions no matter how severe.
        "name": "Auth anomaly in production — quarantine + notify",
        "condition": {"finding.source": "auth", "product.environment": "prod"},
        "actions": ["quarantine_product", "slack_notify"],
    },
    {
        # A safety net independent of any single finding's source or
        # severity — catches what the earlier risk-formula fix specifically
        # made count: a product carrying enough medium/low findings to cross
        # a dangerous cumulative score even with no single critical finding.
        "name": "Product risk crosses critical threshold — block deploy",
        "condition": {"product.risk_score_gte": 75, "product.environment": "prod"},
        "actions": ["block_deploy", "slack_notify"],
    },
]


def seed_default_policies():
    """Ensure the default policy set exists, by name — additive, not a
    one-shot "table was empty" check. That distinction matters here: adding
    a new default in code, like the three below, previously had no way to
    reach a database that already had any policies in it (including every
    database this project has been testing against all day)."""
    existing_names = {p["name"] for p in db.get_policies(enabled_only=False)}
    for d in _DEFAULT_POLICIES:
        if d["name"] in existing_names:
            continue
        db.add_policy(d["name"], json.dumps(d["condition"]), json.dumps(d["actions"]))


def _selftest():
    """Pure condition-matching checks — no DB, no network. The engine's
    core correctness lives entirely in _matches(); this is what verifies it."""
    prod_prod = {"environment": "prod", "risk_score": 82.0, "quarantined": 0}
    prod_dev  = {"environment": "dev",  "risk_score": 5.0,  "quarantined": 0}

    # Exact match, both directions
    f_crit = {"severity": "critical", "source": "dependency", "cvss": 9.8}
    assert _matches({"finding.severity": "critical"}, f_crit, prod_prod)
    assert not _matches({"finding.severity": "high"}, f_crit, prod_prod)

    # Numeric _gte on an actual number field
    assert _matches({"finding.cvss_gte": 9.0}, f_crit, prod_prod)
    assert not _matches({"finding.cvss_gte": 9.9}, f_crit, prod_prod)

    # Ordinal severity_gte — the new part. "high" must catch high AND
    # critical, but not medium or low; a typo'd/unknown severity ranks 0
    # rather than raising, so it just fails to match instead of crashing.
    f_high = {"severity": "high", "source": "sast"}
    f_med  = {"severity": "medium", "source": "sast"}
    assert _matches({"finding.severity_gte": "high"}, f_crit, prod_prod)
    assert _matches({"finding.severity_gte": "high"}, f_high, prod_prod)
    assert not _matches({"finding.severity_gte": "high"}, f_med, prod_prod)
    assert not _matches({"finding.severity_gte": "high"},
                        {"severity": "not-a-real-severity", "source": "sast"}, prod_prod)

    # product.risk_score_gte — this is what the dashboard.py ordering fix
    # exists to make trustworthy: the value must reflect this event's own
    # cumulative score, not one from before it, or this assertion is a lie
    # about what the running app actually does.
    assert _matches({"product.risk_score_gte": 75}, f_crit, prod_prod)
    assert not _matches({"product.risk_score_gte": 75}, f_crit, prod_dev)

    # AND logic: every key must match, not just one
    assert not _matches({"finding.severity": "critical", "product.environment": "dev"},
                        f_crit, prod_prod)

    # Every seeded default must itself be valid JSON with a matchable shape —
    # catches a typo in _DEFAULT_POLICIES before it ships silently broken.
    for d in _DEFAULT_POLICIES:
        assert isinstance(d["condition"], dict) and d["condition"]
        assert isinstance(d["actions"], list) and d["actions"]
        assert all(a in _ACTION_MAP for a in d["actions"]), \
            f"'{d['name']}' references an action with no handler: {d['actions']}"

    # Default policy names must be unique — seed_default_policies() dedups
    # by name, so a collision would silently drop one policy at seed time.
    names = [d["name"] for d in _DEFAULT_POLICIES]
    assert len(names) == len(set(names)), "duplicate default policy name"

    # Webhook action normalization — the parameterized-action shape.
    assert _normalize_action("slack_notify") == ("slack_notify", {})
    name, params = _normalize_action({"type": "webhook", "url": "https://x/hook"})
    assert name == "webhook" and params["url"] == "https://x/hook"
    # A dict action with no "type" must not crash the lookup — it should
    # just fail to match any handler, same as an unrecognized string would.
    name, _ = _normalize_action({"url": "https://x/hook"})
    assert name is None and _ACTION_MAP.get(name) is None
    assert "webhook" in _ACTION_MAP

    print("policy_engine selftest OK")


def _matching_policies_selftest():
    """matching_policies() must return exactly the policies whose condition
    matches — same logic evaluate() uses to decide what to run, but as a
    read-only query. If these two ever disagree, the UI would tell the user
    a policy fired when it didn't, or hide one that did."""
    import unittest.mock as mock
    stub_policies = [
        {"id": 1, "name": "Critical in prod", "enabled": 1,
         "condition_json": json.dumps({"finding.severity": "critical", "product.environment": "prod"}),
         "action_json": json.dumps(["quarantine_product"])},
        {"id": 2, "name": "Any secret", "enabled": 1,
         "condition_json": json.dumps({"finding.source": "secret"}),
         "action_json": json.dumps(["block_deploy"])},
    ]
    finding = {"severity": "critical", "source": "dependency", "cvss": 9.0}
    product = {"environment": "prod", "risk_score": 10.0, "quarantined": 0}

    with mock.patch("db.get_policies", return_value=stub_policies):
        matched = matching_policies(finding, product)
    assert [m["name"] for m in matched] == ["Critical in prod"], matched

    with mock.patch("db.get_policies", return_value=stub_policies):
        matched_dev = matching_policies({**finding, "severity": "critical"},
                                        {**product, "environment": "dev"})
    assert matched_dev == [], "environment mismatch must exclude the policy"

    print("policy_engine matching_policies selftest OK")


if __name__ == "__main__":
    _selftest()
    _matching_policies_selftest()
