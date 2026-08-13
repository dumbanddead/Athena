"""
AI-assisted finding triage, via OpenRouter's OpenAI-compatible endpoint.

Optional by design, same as Slack/GitHub in policy_engine.py: the real call
only fires when OPENROUTER_API_KEY is set. Absent that, callers get a stub
that logs intent and returns None — nothing here is ever load-bearing for
Athena's core detection or policy logic, which stays deterministic.
"""

import json
import logging
import os
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")
OPENROUTER_MODEL = os.environ.get("OPENROUTER_MODEL", "anthropic/claude-haiku-4.5")
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

_TRIAGE_SYSTEM = (
    "You are a security triage assistant for Athena, a product security "
    "monitor. Given one finding, respond with 2-3 sentences: what the "
    "concrete risk is in plain language, and the single most important next "
    "action. No preamble, no restating the title, no markdown formatting. "
    "If the finding is genuinely low-stakes, say so plainly instead of "
    "manufacturing urgency."
)


def _call(system: str, user: str, max_tokens: int = 220) -> str | None:
    """One OpenRouter chat completion. Returns None on any failure — a
    triage summary is enrichment, never something a caller should block on."""
    if not OPENROUTER_API_KEY:
        return None
    payload = {
        "model": OPENROUTER_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        OPENROUTER_URL,
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": f"Bearer {OPENROUTER_API_KEY}",
            "Content-Type": "application/json",
            # OpenRouter asks for these to attribute/rank apps; harmless if ignored.
            "HTTP-Referer": "https://github.com/dumbanddead/Athena",
            "X-Title": "Athena",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode())
        return data["choices"][0]["message"]["content"].strip()
    except urllib.error.HTTPError as e:
        logger.error("[ai_triage] OpenRouter HTTP %s: %s", e.code, e.read().decode()[:300])
        return None
    except Exception as e:
        logger.error("[ai_triage] OpenRouter call failed: %s", e)
        return None


def summarize_finding(finding: dict, product: dict | None = None) -> str | None:
    """Plain-language triage summary for one finding. None if no API key
    or the call failed — callers must handle that, not assume success."""
    env = (product or {}).get("environment", "unknown")
    prompt = (
        f"Product: {finding.get('product_id')} (environment: {env})\n"
        f"Source: {finding.get('source')}   Severity: {finding.get('severity')}\n"
        f"Title: {finding.get('title')}\n"
        f"Detail: {finding.get('detail') or 'none provided'}\n"
        f"CVSS: {finding.get('cvss') or 'n/a'}   CVE: {finding.get('cve_id') or 'n/a'}"
    )
    return _call(_TRIAGE_SYSTEM, prompt)


def is_configured() -> bool:
    return bool(OPENROUTER_API_KEY)


def _selftest():
    """Offline check — no network call. Verifies the stub path (no key set)
    never raises and never fabricates a summary."""
    import ai_triage as mod
    original = mod.OPENROUTER_API_KEY
    mod.OPENROUTER_API_KEY = ""
    try:
        assert mod.summarize_finding({"product_id": "x", "source": "sast",
                                      "severity": "low", "title": "t"}) is None
        assert not mod.is_configured()
    finally:
        mod.OPENROUTER_API_KEY = original
    print("ai_triage selftest OK")


if __name__ == "__main__":
    _selftest()
