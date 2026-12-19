"""Standalone pure-stdlib web tool contracts (web_fetch & web_search) decoupled from
managed-agent-runtime. Re-exports MAR's types only when MAR is already loaded."""

from __future__ import annotations

import contextvars
import importlib
import importlib.util
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

LEASE: contextvars.ContextVar[str] = contextvars.ContextVar(
    "souk_browser_lease", default=""
)


def _mar_loaded() -> bool:
    if sys.modules.get("managed_agent_runtime") is not None:
        return True
    try:
        return importlib.util.find_spec("managed_agent_runtime") is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


class _StandaloneWebProviderError(Exception):
    def __init__(
        self, kind: str, *, target_status_code: int | None = None, **_: object
    ) -> None:
        super().__init__(kind)
        self.kind = kind
        self.target_status_code = target_status_code


@dataclass
class _StandaloneWebFetchArguments:
    url: str


@dataclass(frozen=True)
class _StandaloneWebFetchPage:
    content: str
    final_url: str
    title: str | None = None


@dataclass(frozen=True)
class _StandaloneWebUsageEvidence:
    tool_call_id: str
    provider: str
    operation: str
    billing_unit: str
    billing_units: int
    billing_status: str
    upstream_request_id: str | None


@dataclass
class _StandaloneWebSearchArguments:
    query: str
    include_domains: Sequence[str] = ()
    exclude_domains: Sequence[str] = ()
    after: str | None = None
    before: str | None = None
    limit: int = 10
    lang: str | None = None


@dataclass(frozen=True)
class _StandaloneWebSearchItem:
    url: str
    title: str
    published_at: str | None
    excerpt: str


@dataclass
class SlimWebCallContext:
    tool_call_id: str
    deadline: float

    def record_usage(self, usage: Any) -> None:
        _ = usage


if TYPE_CHECKING:
    WebFetchArguments = _StandaloneWebFetchArguments
    WebFetchPage = _StandaloneWebFetchPage
    WebProviderError = _StandaloneWebProviderError
    WebUsageEvidence = _StandaloneWebUsageEvidence
    WebSearchArguments = _StandaloneWebSearchArguments
    WebSearchItem = _StandaloneWebSearchItem
elif _mar_loaded():
    _emb: Any = importlib.import_module("managed_agent_runtime.embedding")
    WebFetchArguments = _emb.WebFetchArguments
    WebFetchPage = _emb.WebFetchPage
    WebProviderError = _emb.WebProviderError
    WebUsageEvidence = _emb.WebUsageEvidence
    WebSearchArguments = _emb.WebSearchArguments
    WebSearchItem = _emb.WebSearchItem
else:
    WebFetchArguments = _StandaloneWebFetchArguments
    WebFetchPage = _StandaloneWebFetchPage
    WebProviderError = _StandaloneWebProviderError
    WebUsageEvidence = _StandaloneWebUsageEvidence
    WebSearchArguments = _StandaloneWebSearchArguments
    WebSearchItem = _StandaloneWebSearchItem
