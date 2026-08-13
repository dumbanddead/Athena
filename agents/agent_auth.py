"""
Shared HMAC authentication for all Athena agents.
HMAC-SHA256 over product_id:timestamp:body_hash, with a 60-second replay window.
"""

import hashlib
import hmac
import json
import os
import time


def _secret_bytes():
    key = os.environ.get("SECRET_KEY")
    if not key:
        raise RuntimeError("SECRET_KEY env var not set.")
    return key.encode() if isinstance(key, str) else key


def payload_body_hash(fields: dict) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def generate_token(product_id: str, body_hash: str = "") -> tuple[str, str]:
    timestamp = str(int(time.time()))
    message = f"{product_id}:{timestamp}:{body_hash}".encode()
    token = hmac.new(_secret_bytes(), message, hashlib.sha256).hexdigest()
    return token, timestamp


def verify_token(product_id: str, token: str, timestamp: str,
                 body_hash: str = "", max_age: int = 60) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(time.time() - ts) > max_age:
        return False
    message = f"{product_id}:{timestamp}:{body_hash}".encode()
    expected = hmac.new(_secret_bytes(), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, token)
