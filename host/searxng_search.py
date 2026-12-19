"""`web_search` through the SearXNG container beside the host (ADR 0003).

Implements the runtime's `WebSearchPort`. SearXNG listens on loopback and fans a query out to the
engines its settings enable, through their egress; no search vendor sees the Souk's other traffic.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from web_types import WebProviderError, WebSearchItem, WebUsageEvidence

if TYPE_CHECKING:
    from typing import Protocol

    class WebCallContext(Protocol):
        tool_call_id: str
        deadline: float

        def record_usage(self, usage: Any) -> None: ...

    class WebSearchArguments(Protocol):
        query: str
        include_domains: Sequence[str]
        exclude_domains: Sequence[str]
        after: str | None
        before: str | None
        limit: int
        lang: str | None

    httpx: Any
else:
    import httpx


@dataclass(frozen=True)
class _Result:
    url: str
    title: str = ""
    content: str | None = None
    publishedDate: str | None = None

    @classmethod
    def model_validate(cls, obj: object) -> _Result:
        if not isinstance(obj, dict):
            raise ValueError("invalid search result")
        raw = cast("dict[str, object]", obj)
        url = raw.get("url")
        if not isinstance(url, str):
            raise ValueError("invalid result url")
        title = raw.get("title", "")
        content = raw.get("content")
        pub = raw.get("publishedDate")
        if not isinstance(title, str):
            raise ValueError("invalid result title")
        if content is not None and not isinstance(content, str):
            raise ValueError("invalid result content")
        if pub is not None and not isinstance(pub, str):
            raise ValueError("invalid result publishedDate")
        return cls(url=url, title=title, content=content, publishedDate=pub)


@dataclass(frozen=True)
class _Reply:
    results: list[_Result]
    unresponsive_engines: list[Any]

    @classmethod
    def model_validate(cls, obj: object) -> _Reply:
        if not isinstance(obj, dict):
            raise ValueError("invalid search reply")
        raw = cast("dict[str, object]", obj)
        raw_results = raw.get("results")
        if not isinstance(raw_results, list):
            raise ValueError("invalid results list")
        unresp = raw.get("unresponsive_engines", [])
        if not isinstance(unresp, list):
            raise ValueError("invalid unresponsive_engines")
        return cls(
            results=[
                _Result.model_validate(item)
                for item in cast("list[object]", raw_results)
            ],
            unresponsive_engines=list(cast("list[Any]", unresp)),
        )

    @classmethod
    def model_validate_json(cls, data: str | bytes | bytearray) -> _Reply:
        return cls.model_validate(json.loads(data))


def query_text(arguments: WebSearchArguments) -> str:
    """Domain and date filters as operators in the query, as the runtime's DeepSeek adapter sends them.
    Domains are also enforced on the results. shortcut: after/before are only operators, which
    engines may ignore; drop undated or out-of-range results if a run relies on them."""
    parts = [arguments.query]
    if arguments.include_domains:
        parts.append(
            "(" + " OR ".join(f"site:{d}" for d in arguments.include_domains) + ")"
        )
    parts += [f"-site:{d}" for d in arguments.exclude_domains]
    parts += [
        f"{name}:{value}"
        for name, value in (("after", arguments.after), ("before", arguments.before))
        if value is not None
    ]
    return " ".join(parts)


def in_domains(url: str, domains: Iterable[str]) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


class SearxngSearch:
    search_languages = frozenset({"en", "zh"})

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    async def search(
        self, arguments: WebSearchArguments, *, context: WebCallContext
    ) -> tuple[WebSearchItem, ...]:
        try:
            reply = await self._ask(arguments, context)
            items = [
                r
                for r in reply.results
                if not (
                    arguments.include_domains
                    and not in_domains(r.url, arguments.include_domains)
                )
                and not in_domains(r.url, arguments.exclude_domains)
            ]
            # Every engine failing is the vendor's failure, not an empty web.
            if not reply.results and reply.unresponsive_engines:
                raise WebProviderError("5xx")
            if not items:
                raise WebProviderError("zero_results")
            return tuple(
                WebSearchItem(
                    url=r.url,
                    title=r.title,
                    published_at=r.publishedDate,
                    excerpt=r.content or "",
                )
                for r in items[: arguments.limit]
            )
        finally:
            context.record_usage(
                WebUsageEvidence(
                    tool_call_id=context.tool_call_id,
                    provider="searxng",
                    operation="search",
                    billing_unit="successful_request",
                    billing_units=0,
                    billing_status="not_billed",
                    upstream_request_id=None,
                )
            )

    async def _ask(
        self, arguments: WebSearchArguments, context: WebCallContext
    ) -> _Reply:
        params = {"q": query_text(arguments), "format": "json"}
        if arguments.lang:
            params["language"] = arguments.lang
        remaining = context.deadline - asyncio.get_running_loop().time()
        try:
            async with httpx.AsyncClient(timeout=remaining, trust_env=False) as client:
                response = await client.get(f"{self.base_url}/search", params=params)
        except httpx.TimeoutException:
            raise WebProviderError("timeout") from None
        except httpx.HTTPError:
            raise WebProviderError("network") from None
        if response.status_code == 429:
            raise WebProviderError("429")
        if response.status_code != 200:
            raise WebProviderError(
                "5xx" if response.status_code >= 500 else "invalid_response"
            )
        try:
            return _Reply.model_validate_json(response.content)
        except ValueError:
            raise WebProviderError("invalid_response") from None
