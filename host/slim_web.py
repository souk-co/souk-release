"""Native web_fetch and web_search MCP tool adapters for SlimAgentRuntime."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any, cast

from runs import ModelRefused
from tools import native_dispatch, native_schema, runtime_natives
from web_types import (
    LEASE,
    SlimWebCallContext,
    WebFetchArguments,
    WebProviderError,
    WebSearchArguments,
)

if TYPE_CHECKING:
    from browser_fetch import BrowserFetch
    from searxng_search import SearxngSearch
    from shapes import JSON, CallResult, RunRequest

WEB_FETCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "Public HTTP or HTTPS URL to fetch"},
    },
    "required": ["url"],
    "additionalProperties": False,
}

WEB_SEARCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "query": {"type": "string", "description": "Search query string"},
        "include_domains": {"type": "array", "items": {"type": "string"}},
        "exclude_domains": {"type": "array", "items": {"type": "string"}},
        "after": {"type": "string"},
        "before": {"type": "string"},
        "limit": {"type": "integer"},
        "lang": {"type": "string"},
    },
    "required": ["query"],
    "additionalProperties": False,
}

_NATIVE_SPECS: dict[str, tuple[str, dict[str, Any]]] = {
    "web_fetch": (
        "Fetch a web page through the attested browser CVM.",
        WEB_FETCH_SCHEMA,
    ),
    "web_search": (
        "Search the web through the host's loopback SearXNG engine.",
        WEB_SEARCH_SCHEMA,
    ),
}


def slim_web_ports_from_env() -> tuple[BrowserFetch | None, SearxngSearch | None]:
    web_fetch: BrowserFetch | None = None
    web_search: SearxngSearch | None = None
    if os.environ.get("SOUK_SEARXNG_URL"):
        from searxng_search import SearxngSearch

        web_search = SearxngSearch(os.environ["SOUK_SEARXNG_URL"])
    if os.environ.get("SOUK_WEB_FETCH"):
        from browser_fetch import BrowserFetch

        max_bytes = int(os.environ.get("WEB_RESPONSE_MAX_BYTES", "5242880"))
        timeout = float(os.environ.get("WEB_FETCH_TIMEOUT_SECONDS", "30"))
        web_fetch = BrowserFetch.from_environment(max_bytes, timeout)
    return web_fetch, web_search


def native_mcp_tools(
    tool_names: Iterable[str],
    *,
    web_fetch: BrowserFetch | None,
    web_search: SearxngSearch | None,
) -> list[dict[str, Any]]:
    raw_natives = [
        name.removeprefix("runtime.")
        for name in tool_names
        if name.startswith("runtime.")
    ]
    mapped = runtime_natives(raw_natives)
    out: list[dict[str, Any]] = []
    for exposed, souk_name in mapped.items():
        if exposed not in _NATIVE_SPECS:
            continue
        if exposed == "web_fetch" and web_fetch is None:
            raise ModelRefused("this host has no web_fetch configured (SOUK_WEB_FETCH)")
        if exposed == "web_search" and web_search is None:
            raise ModelRefused(
                "this host has no web_search configured (SOUK_SEARXNG_URL)"
            )
        desc, schema = _NATIVE_SPECS[exposed]
        out.append(
            {
                "name": exposed,
                "souk_name": souk_name,
                "description": desc,
                "inputSchema": json.loads(json.dumps(schema)),
            }
        )
    return out


async def _run_web_fetch(
    port: BrowserFetch, lease: str, call_id: str, args: JSON
) -> dict[str, Any]:
    token = LEASE.set(lease)
    try:
        deadline = asyncio.get_running_loop().time() + port.fetch_seconds + 35.0
        ctx = SlimWebCallContext(tool_call_id=call_id, deadline=deadline)
        page = await port.fetch(WebFetchArguments(url=str(args["url"])), context=ctx)
        payload = {
            "status": "ok",
            "url": page.final_url,
            "title": page.title,
            "content": page.content,
        }
        return {"type": "tool", "content": json.dumps(payload, ensure_ascii=False)}
    except WebProviderError as err:
        payload = {"status": "failed", "error": err.kind}
        return {"type": "tool", "content": json.dumps(payload, ensure_ascii=False)}
    finally:
        LEASE.reset(token)


async def _run_web_search(
    port: SearxngSearch, call_id: str, args: JSON
) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + 15.0
    ctx = SlimWebCallContext(tool_call_id=call_id, deadline=deadline)
    inc = args.get("include_domains")
    exc = args.get("exclude_domains")
    limit_raw = args.get("limit")
    req = WebSearchArguments(
        query=str(args["query"]),
        include_domains=tuple(str(x) for x in cast("list[object]", inc))
        if isinstance(inc, list)
        else (),
        exclude_domains=tuple(str(x) for x in cast("list[object]", exc))
        if isinstance(exc, list)
        else (),
        after=str(args["after"]) if isinstance(args.get("after"), str) else None,
        before=str(args["before"]) if isinstance(args.get("before"), str) else None,
        limit=int(limit_raw)
        if isinstance(limit_raw, int) and not isinstance(limit_raw, bool)
        else 10,
        lang=str(args["lang"]) if isinstance(args.get("lang"), str) else None,
    )
    try:
        items = await port.search(req, context=ctx)
        payload = {
            "status": "ok",
            "results": [
                {
                    "url": item.url,
                    "title": item.title,
                    "published_at": item.published_at,
                    "excerpt": item.excerpt,
                }
                for item in items
            ],
        }
        return {"type": "tool", "content": json.dumps(payload, ensure_ascii=False)}
    except WebProviderError as err:
        payload = {"status": "failed", "error": err.kind}
        return {"type": "tool", "content": json.dumps(payload, ensure_ascii=False)}


def wrap_slim_executor(
    base_executor: Callable[[object, str, JSON], CallResult],
    *,
    souk_id: str,
    run_request: RunRequest,
    loop: asyncio.AbstractEventLoop,
    web_fetch: BrowserFetch | None,
    web_search: SearxngSearch | None,
) -> Callable[[object, str, JSON], CallResult]:
    lease = f"{souk_id}/{run_request.get('member') or ''}"

    def execute(call_id: object, souk_name: str, args: JSON) -> CallResult:
        if souk_name == "runtime.web_fetch" and web_fetch is not None:
            wf = web_fetch
            s_tok = native_schema.set((souk_name, WEB_FETCH_SCHEMA))
            d_tok = native_dispatch.set(
                lambda checked: asyncio.run_coroutine_threadsafe(
                    _run_web_fetch(wf, lease, str(call_id), checked), loop
                ).result(timeout=wf.fetch_seconds + 45.0)
            )
            try:
                return base_executor(call_id, souk_name, args)
            finally:
                native_dispatch.reset(d_tok)
                native_schema.reset(s_tok)
        if souk_name == "runtime.web_search" and web_search is not None:
            ws = web_search
            s_tok = native_schema.set((souk_name, WEB_SEARCH_SCHEMA))
            d_tok = native_dispatch.set(
                lambda checked: asyncio.run_coroutine_threadsafe(
                    _run_web_search(ws, str(call_id), checked), loop
                ).result(timeout=20.0)
            )
            try:
                return base_executor(call_id, souk_name, args)
            finally:
                native_dispatch.reset(d_tok)
                native_schema.reset(s_tok)
        return base_executor(call_id, souk_name, args)

    return execute
