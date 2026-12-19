"""Per-run routing policy and evidence over the host's loopback router."""

import json
import logging
import os
import secrets
from collections.abc import Callable, Mapping
from typing import Any
from urllib.request import ProxyHandler, Request, build_opener

from router_secret import routing_secret
from runs import ModelRefused


def routing_call(
    url: str,
    token: str,
    policy: Mapping[str, Any] | None = None,
    *,
    method: str | None = None,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if policy is not None or method == "DELETE":
        secret = routing_secret()
        headers["Authorization"] = "Bearer " + secret
    request = Request(
        url + "/v1/routing/" + token,
        data=None if policy is None else json.dumps(policy).encode(),
        headers=headers,
        method=method,
    )
    with build_opener(ProxyHandler({})).open(request, timeout=30) as response:
        return json.load(response)


def route(
    identity: str, request: Mapping[str, Any], endpoint: object
) -> tuple[str, str] | None:
    strict = request.get("require_attested_e2ee", False)
    if type(strict) is not bool:
        raise ModelRefused("require_attested_e2ee must be a boolean")
    if not strict:
        return None
    url = os.environ.get("SOUK_MODEL_ROUTER", "")
    if request.get("model") or not url:
        raise ModelRefused(
            "attested E2EE routing requires the host router and no model override"
        )
    if (
        url != "http://127.0.0.1:8337"
        or str(getattr(endpoint, "base_url", "")).rstrip("/") != url + "/v1"
    ):
        raise ModelRefused("the runtime provider is not the loopback model router")
    return url, secrets.token_hex(16)


def record_routing(
    callback: Callable[[dict[str, Any]], object], record: dict[str, Any]
) -> bool:
    """Keep a completed run's result even when its evidence store is unavailable."""
    try:
        callback(record)
        return True
    except Exception as error:
        unavailable: dict[str, Any] = {
            "status": "evidence_unavailable",
            "token": record["token"],
            "require_attested_e2ee": True,
            "error": f"routing evidence write failed: {error}",
        }
        try:
            callback(unavailable)
        except Exception as fallback_error:
            logging.getLogger(__name__).error(
                "evidence_unavailable token=%s error=%s; fallback write failed: %s",
                record["token"],
                unavailable["error"],
                fallback_error,
            )
        return False
