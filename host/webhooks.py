"""Generic per-Souk HMAC-SHA256 inbound webhook verification and event normalization."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Mapping

WEBHOOK_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
STRIPE_TOLERANCE_SECONDS = 300.0
MAX_WEBHOOK_HEADERS = 32
_FORWARDED_HEADER_PREFIXES = ("x-github-", "x-souk-", "x-webhook-", "stripe-")
_FORWARDED_EXACT = {"content-type", "user-agent"}


def valid_hook_name(name: str) -> str:
    if not WEBHOOK_NAME.fullmatch(name):
        raise ValueError("webhook name must be 1..32 lowercase letters, digits, _ or -")
    return name


def _header(headers: Mapping[str, str], target: str) -> str:
    lower = target.lower()
    for key, val in headers.items():
        if key.lower() == lower:
            return val.strip()
    return ""


def _verify_stripe(sig_header: str, body: bytes, secret: bytes, now: float) -> bool:
    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())
    ts_list = parts.get("t", [])
    v1_list = parts.get("v1", [])
    if not ts_list or not v1_list:
        return False
    try:
        ts = float(ts_list[0])
    except ValueError:
        return False
    if abs(now - ts) > STRIPE_TOLERANCE_SECONDS:
        return False
    signed_payload = f"{ts_list[0]}.".encode() + body
    expected = hmac.new(secret, signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, cand.lower()) for cand in v1_list)


def verify_signature(
    headers: Mapping[str, str], body: bytes, secret: bytes, *, now: float
) -> None:
    """Verify HMAC-SHA256 signature from X-Souk-Signature-256, X-Hub-Signature-256, or Stripe-Signature."""
    if stripe_sig := _header(headers, "Stripe-Signature"):
        if _verify_stripe(stripe_sig, body, secret, now):
            return
        raise PermissionError("invalid Stripe-Signature")
    raw_sig = _header(headers, "X-Souk-Signature-256") or _header(
        headers, "X-Hub-Signature-256"
    )
    if not raw_sig:
        raise PermissionError(
            "missing webhook signature header (X-Souk-Signature-256, X-Hub-Signature-256, or Stripe-Signature)"
        )
    given = raw_sig.removeprefix("sha256=").strip().lower()
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, given):
        raise PermissionError("invalid webhook signature")


def parse_delivery(
    hook: str,
    headers: Mapping[str, str],
    body: bytes,
    secret: bytes,
    *,
    now: float,
) -> dict[str, object]:
    """Verify HMAC signature and normalize the webhook payload into an Input event dict."""
    valid_hook_name(hook)
    verify_signature(headers, body, secret, now=now)
    delivery_id = (
        _header(headers, "X-Souk-Delivery")
        or _header(headers, "X-GitHub-Delivery")
        or ""
    )
    dedup_material = (
        f"{hook}:{delivery_id}".encode() if delivery_id else f"{hook}:".encode() + body
    )
    digest = hashlib.sha256(dedup_material).hexdigest()
    parsed: object
    try:
        parsed = cast(object, json.loads(body.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed = body.decode("utf-8", errors="replace")
    safe_headers: dict[str, str] = {}
    for key, val in headers.items():
        low = key.lower()
        if low in _FORWARDED_EXACT or low.startswith(_FORWARDED_HEADER_PREFIXES):
            safe_headers[low] = val.strip()[:256]
            if len(safe_headers) >= MAX_WEBHOOK_HEADERS:
                break
    return {
        "hook": hook,
        "digest": digest,
        "delivery_id": delivery_id or None,
        "headers": safe_headers,
        "body": parsed,
    }
