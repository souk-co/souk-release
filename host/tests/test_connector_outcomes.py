import importlib.util
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("souk_cli", ROOT / "connector/souk.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)


@pytest.fixture
def silent(monkeypatch):
    """A port the kernel accepts connections on that never reads or answers."""
    monkeypatch.setattr(connector, "TIMEOUT", 1)
    monkeypatch.setenv("SOUK_TOKEN", "t")
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server.getsockname()[1]


@pytest.fixture
def refused():
    """Bound, never listening: connects are refused and no other test's server can take it."""
    with socket.socket() as bound:
        bound.bind(("127.0.0.1", 0))
        yield bound.getsockname()[1]


def send(monkeypatch, url, text="hello", souk="0" * 36):
    # A whole ID by default, so the write is the only request.
    monkeypatch.setenv("SOUK_URL", url)
    return connector.call_tool("souk_send", {"souk_id": souk, "text": text})


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_connect_gets_5_s_and_the_socket_then_the_read_limit(
    monkeypatch, silent, scheme
):
    limits, sockets, create = [], [], connector.socket.create_connection

    def dropped(address, timeout, source_address=None):
        limits.append(timeout)
        raise TimeoutError("timed out")

    monkeypatch.setattr(connector.socket, "create_connection", dropped)
    assert send(monkeypatch, f"{scheme}://127.0.0.1:{silent}")["outcome"] == "not_sent"
    assert limits == [connector.CONNECT_TIMEOUT]
    monkeypatch.setattr(
        connector.socket,
        "create_connection",
        lambda *a: sockets.append(create(*a)) or sockets[-1],
    )
    monkeypatch.setattr(connector, "TIMEOUT", 2)
    send(monkeypatch, f"http://127.0.0.1:{silent}")
    assert [s.gettimeout() for s in sockets] == [2]


def test_a_failed_souk_id_lookup_is_raised_before_the_write(monkeypatch, refused):
    monkeypatch.setenv("SOUK_TOKEN", "t")
    monkeypatch.setattr(connector.time, "sleep", lambda _: None)
    with pytest.raises(connector.urllib.error.URLError, match="refused"):
        send(monkeypatch, f"http://127.0.0.1:{refused}", souk="s")


def test_refused_connect_and_stalled_tls_handshake_are_not_sent(
    monkeypatch, silent, refused
):
    assert send(monkeypatch, f"http://127.0.0.1:{refused}")["outcome"] == "not_sent"
    stalled = send(monkeypatch, f"https://127.0.0.1:{silent}")
    assert stalled["outcome"] == "not_sent" and "handshake" in stalled["error"]


def test_a_request_handed_to_the_socket_is_unknown(monkeypatch, silent):
    # Sent whole, no answer: getresponse times out outside urlopen's URLError.
    assert send(monkeypatch, f"http://127.0.0.1:{silent}")["outcome"] == "unknown"
    # Connected, then sendall times out partway: urlopen's URLError, yet still unknown.
    partial = send(monkeypatch, f"http://127.0.0.1:{silent}", "x" * 64_000_000)
    assert partial["outcome"] == "unknown" and "urlopen error" in partial["error"]


def test_a_read_exits_3_only_when_nothing_was_sent(monkeypatch, silent, refused):
    monkeypatch.setenv("SOUK_URL", f"http://127.0.0.1:{refused}")
    assert connector.main(["list"]) == 3
    monkeypatch.setenv("SOUK_URL", f"http://127.0.0.1:{silent}")
    assert connector.main(["list"]) == 1


def test_a_unique_start_of_a_souk_or_card_id_will_do(monkeypatch):
    souks = [{"souk_id": "1b2c" + "0" * 32}, {"souk_id": "1b9f" + "0" * 32}]
    card = "233:3:chatcmpl-tool-91e6f833fb860621"
    inbox = {"rows": [{"kind": "Question", "payload": {"id": card}}]}
    inbox["rows"].append({"kind": "Question", "payload": {"id": "233:30:x"}})
    sent = []

    def api(path, body=None):
        if path == "/api/souk_list":
            return souks
        if path == "/api/souk_inbox":
            return inbox
        sent.append(body)
        return {"event_id": 1}

    monkeypatch.setattr(connector, "api", api)
    connector.call_tool(
        "souk_answer", {"souk_id": "1b2", "question_id": "233:3", "value": "approve"}
    )
    assert sent == [
        {"souk_id": souks[0]["souk_id"], "question_id": card, "value": "approve"}
    ]
    with pytest.raises(ValueError, match="several Souk IDs"):
        connector.call_tool("souk_inbox", {"souk_id": "1b"})
    with pytest.raises(ValueError, match="several card IDs"):
        connector.call_tool(
            "souk_answer", {"souk_id": "1b2", "question_id": "233", "value": "x"}
        )
    # Inbox shows each card by its fewest whole parts that start no other open card.
    connector.readable(inbox)
    assert [r["payload"]["id"] for r in inbox["rows"]] == ["233:3", "233:30"]


def test_a_write_the_host_refused_while_handing_over_is_sent_again(monkeypatch):
    monkeypatch.setenv("SOUK_TOKEN", "t")
    answers = iter([503] + [200] * 5)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            status = next(answers)
            body = (
                b'{"error": "handing over", "applied": false}'
                if status == 503
                else b"{}"
            )
            self.send_response(status)
            if status == 503:
                self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    result = send(monkeypatch, f"http://127.0.0.1:{server.server_port}")
    server.shutdown()
    assert "outcome" not in result
