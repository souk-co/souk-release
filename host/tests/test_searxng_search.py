"""SearXNG as the only web_search vendor: what the model gets when its engines fail."""

import asyncio
import importlib.util
import json
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("optional runtime checkout is absent", allow_module_level=True)

from managed_agent_runtime.contracts.runtime_trace import TraceWebVendorRequest
from managed_agent_runtime.embedding import WebSearchArguments
from managed_agent_runtime.services.web_research import WebResearchService
from managed_agent_runtime.web_tools_settings import WebToolsSettings
from searxng_search import SearxngSearch

HIT = {
    "url": "https://www.goldengate.org/stats",
    "title": "Stats",
    "content": "4,200 feet",
}


@pytest.fixture
def searxng():
    replies, queries = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            queries.append(self.path)
            status, body = replies.pop(0)
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", replies, queries
    server.shutdown()


def search(base, receipts, **arguments):
    service = WebResearchService(
        settings=WebToolsSettings(),
        search_ports=(SearxngSearch(base),),
        fetch_ports=(),
    )
    return asyncio.run(
        service.search(
            WebSearchArguments(**{"query": "golden gate main span"} | arguments),
            tool_call_id="call-1",
            record_usage=receipts.append,
        )
    )


def test_results_reach_the_model_with_their_receipt(searxng):
    base, replies, queries = searxng
    other = {"url": "https://example.com/x", "title": "x", "content": "y"}
    replies.append((200, {"results": [other, HIT], "unresponsive_engines": []}))
    receipts = []
    result = search(base, receipts, include_domains=("goldengate.org",))
    assert result.status == "ok"
    assert [(r.url, r.excerpt) for r in result.results] == [(HIT["url"], "4,200 feet")]
    assert "site%3Agoldengate.org" in queries[0]
    (receipt,) = receipts
    values = asdict(receipt)
    values["vendor"] = values.pop("provider")
    # The runtime drops a receipt its trace contract refuses.
    TraceWebVendorRequest.model_validate(values)


@pytest.mark.parametrize(
    "reply",
    [
        (200, {"results": [], "unresponsive_engines": [["google", "CAPTCHA"]]}),
        (500, {}),
        (200, {"unexpected": True}),
    ],
)
def test_failed_engines_answer_unavailable_not_no_results(searxng, reply):
    base, replies, _ = searxng
    replies.append(reply)
    assert search(base, []).status == "unavailable"


def test_an_empty_web_is_no_results(searxng):
    base, replies, _ = searxng
    replies.append((200, {"results": [], "unresponsive_engines": []}))
    assert search(base, []).status == "no_results"


def test_searxng_down_answers_unavailable():
    assert search("http://127.0.0.1:9", []).status == "unavailable"
