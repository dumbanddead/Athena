"""
Policy engine — evaluates JSON condition rules against a finding event
and dispatches configured actions.

Condition JSON shape:
  {
    "finding.severity":  "critical",          # exact match
    "finding.source":    "secret",
    "product.environment": "prod",
    "finding.cvss_gte":  9.0                  # numeric >=
  }
  All keys must match (AND logic).

Action JSON shape:
  ["quarantine_product", "slack_notify", "open_github_issue", "block_deploy"]

Integrations that require external services are stubbed when credentials
are absent — they log the intent but make no outbound call.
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
            if ctx.get(field, 0) < expected:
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


_ACTION_MAP = {
    "quarantine_product": _quarantine_product,
    "block_deploy":       _block_deploy,
    "slack_notify":       _slack_notify,
    "open_github_issue":  _open_github_issue,
}


# ── Public API ────────────────────────────────────────────────────────────────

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
        for action_name in actions:
            handler = _ACTION_MAP.get(action_name)
            if handler:
                try:
                    if action_name in ("slack_notify", "open_github_issue"):
                        handler(finding["product_id"], finding, product)
                    else:
                        handler(finding["product_id"], finding)
                except Exception as e:
                    logger.error("[policy] action %s failed: %s", action_name, e)


def seed_default_policies():
    """Insert sensible default policies if the table is empty."""
    if db.get_policies(enabled_only=False):
        return
    defaults = [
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
    ]
    for d in defaults:
        db.add_policy(d["name"], json.dumps(d["condition"]), json.dumps(d["actions"]))
