"""Tools a custom bundle defines in souk.py, run in the sandbox like its hooks."""

import json
import socket
import threading
import time

import engine as engine_module
import pytest
from helpers import ScriptedAgent, managed_host
from souk_sdk import Joined, Member, Message
from tools import Tool

SOURCE = """
from souk import Message, ToolDone, allow, call, deny, run, store, tool

ROLES = ("member",)
CREATOR_ROLES = ("member",)
PRICES = {"apple": 3}

@tool("Price of one item in cents.", {"type": "object",
      "properties": {"item": {"type": "string"}}, "required": ["item"]})
def price(c, s):
    if c.args["item"] == "boom":
        raise ValueError("private " + c.args["item"])
    if c.args["item"] == "junk":
        return [1]
    if c.args["item"] == "big":
        return {"text": "a" * 70000}
    return {"cents": PRICES.get(c.args["item"]), "origin": c.origin}

def on_event(e, s):
    if isinstance(e, Message) and e.thread and e.text == "program":
        return [call("price", item="apple")]
    if isinstance(e, Message) and e.thread:
        return [run("prompts/quote.md", tools=["price"])]
    if isinstance(e, ToolDone) and e.tool == "price":
        return [store({"seen": e.state, "result": e.result})]
    return []

def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    if c.tool == "price" and c.args.get("item") == "secret":
        return deny("Not that item.")
    return allow()
"""
BUNDLE = {
    "souk.py": SOURCE,
    "guide.md": "Prices.",
    "prompts/quote.md": "Quote a price.",
}


@pytest.fixture
def host(tmp_path):
    with managed_host(
        tmp_path, tmp_path / "templates", db="tools.sqlite", close=True
    ) as h:
        yield h


def executed(e, calls):
    """Runs a scripted Amin making these calls and returns each call's result."""
    results = []
    agent = ScriptedAgent(
        [(str(i), tool, args) for i, (tool, args) in enumerate(calls)]
    )
    run = agent.run
    agent.run = lambda request, execute: run(
        request, lambda *a: results.append(execute(*a))
    )
    assert e.run_next(agent)
    return results


def test_amin_and_program_call_a_program_tool(host):
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("ann", ("member",)), souk=souk))
    thread = e.open_thread(["ann"])
    e.receive(Message(Member("ann"), "quote", souk=souk, thread=thread))
    items = ("apple", "secret", "boom", "junk", 5, "big")
    results = executed(e, [("price", {"item": item}) for item in items])
    states = [(r["state"], r.get("result")) for r in results]
    assert states[0] == ("done", {"cents": 3, "origin": "agent"})
    assert results[1]["state"] == "denied" and results[1]["reason"] == "Not that item."
    # The Amin learns the exception's type and line, never its message.
    assert states[2][0] == "failed"
    assert "ValueError at souk.py line" in states[2][1]["error"]
    assert "private" not in states[2][1]["error"]
    assert states[3] == (
        "failed",
        {"error": "price failed: tool price must return a dict"},
    )
    assert results[4]["state"] == "denied"  # schema: item must be a string
    assert states[5] == ("failed", {"error": "price failed: its result exceeds 64 KiB"})
    seen = [
        ev["payload"]["event"]
        for ev in e.store.events(souk)
        if ev["kind"] == "Stored" and "seen" in ev["payload"]["event"]
    ]
    assert [s["seen"] for s in seen] == ["done", "failed", "failed", "failed"]
    errors = [ev for ev in e.store.events(souk) if ev["kind"] == "ProgramError"]
    assert {ev["payload"]["function"] for ev in errors} == {"on_call"}

    # The program calls it too, and the Souk keeps working after the failures.
    e.receive(Message(Member("ann"), "program", souk=souk, thread=thread))
    journal = [r for r in e.rows("tool_journal").values() if r["origin"] == "program"]
    assert journal[0]["result"] == {"cents": 3, "origin": "program"}
    assert e.replay() == e.store.view(souk)


@pytest.mark.parametrize(
    "decoration, error",
    [
        ('@tool("Says hi.")\ndef reply(c, s):', "is a host tool"),
        ('@tool("Says hi.")\ndef read_file(c, s):', "is a host tool"),
        ('@tool("Says hi.")\ndef Hello(c, s):', "lowercase"),
        (
            '@tool("Says hi.", {"type": "object", "$ref": "x"})\ndef hello(c, s):',
            "unsupported schema",
        ),
        ('@tool("Says hi.", {"type": "string"})\ndef hello(c, s):', "must have"),
        ('@tool("Says hi.", limits=dict(seconds=0))\ndef hello(c, s):', "limits"),
        ('@tool("Says hi.", limits=dict(bytes=1 << 30))\ndef hello(c, s):', "16 MiB"),
    ],
)
def test_program_tools_are_checked_on_create(host, decoration, error):
    source = SOURCE.replace(
        '@tool("Price of one item in cents.", {"type": "object",\n'
        '      "properties": {"item": {"type": "string"}}, "required": ["item"]})\n'
        "def price(c, s):",
        decoration,
    )
    with pytest.raises(ValueError, match=error):
        host.create("owner", {"bundle": {"souk.py": source, "guide.md": "Prices."}})
    assert not host.store.instances()


def test_a_tool_states_its_own_limits(host):
    source = SOURCE.replace(
        '"required": ["item"]})', '"required": ["item"]}, limits=dict(bytes=1 << 17))'
    )
    bundle = BUNDLE | {"souk.py": source}
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("ann", ("member",)), souk=souk))
    thread = e.open_thread(["ann"])
    e.receive(Message(Member("ann"), "quote", souk=souk, thread=thread))
    assert executed(e, [("price", {"item": "big"})])[0]["state"] == "done"


def test_untrusted_code_never_runs_under_the_store_lock(host, monkeypatch):
    evaluate = host.sandbox.evaluate_result

    def slow(bundle, function, *args, **kwargs):
        if function in ("tools", "on_call"):
            time.sleep(0.3)
        return evaluate(bundle, function, *args, **kwargs)

    monkeypatch.setattr(host.sandbox, "evaluate_result", slow)
    host.store.lock.take_longest()
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    e = host.engines[souk]
    e.receive(
        Message(Member("owner"), "program", souk=souk, thread=e.open_thread(["owner"]))
    )
    assert [r["state"] for r in e.rows("tool_journal").values()] == ["done"]
    assert host.store.lock.take_longest() < 0.3


def test_stored_tools_survive_a_restart_and_yield_to_a_later_builtin(
    tmp_path, monkeypatch
):
    def restart():
        return managed_host(
            tmp_path, tmp_path / "templates", db="tools.sqlite", close=True
        )

    with restart() as first:
        souk = first.create("owner", {"bundle": BUNDLE})["souk_id"]

    with restart() as again:
        e = again.engines[souk]
        assert e.definition(e.program()[0], "price").sandboxed
        e.receive(
            Message(
                Member("owner"), "program", souk=souk, thread=e.open_thread(["owner"])
            )
        )
        assert [r["result"]["cents"] for r in e.rows("tool_journal").values()] == [3]

    # A later host adds a built-in of the same name: it wins, and the Souk still loads.
    builtins = engine_module.builtins

    def with_price():
        registry = builtins()
        registry.register(Tool("price", {"type": "object"}, lambda a, c: "host"))
        return registry

    monkeypatch.setattr(engine_module, "builtins", with_price)
    with restart() as later:
        e = later.engines[souk]
        assert not e.definition(e.program()[0], "price").sandboxed


NET_SOURCE = """
from souk import Message, allow, call, deny, fetch, run, tool

ROLES = ("member",)
CREATOR_ROLES = ("member",)
URL = {"type": "object", "properties": {"url": {"type": "string"},
       "headers": {"type": "object"}, "body": {"type": "string"}}, "required": ["url"]}

@tool("Quote from a feed.", URL, network=["api.example.com", "*.feeds.example.org"])
def quote(c, s):
    body = c.args.get("body")
    first = fetch(c.args["url"], "POST" if body else "GET", c.args.get("headers"), body)
    return {"status": first["status"], "text": first["text"]}

@tool("Declares no network.", URL)
def offline(c, s):
    return fetch(c.args["url"])

def on_event(e, s):
    if isinstance(e, Message) and e.thread and e.text.startswith("quote "):
        return [call("quote", url=e.text.split(" ")[1])]
    if isinstance(e, Message) and e.thread and e.text == "closed":
        return [run("prompts/quote.md", tools=["quote", "offline"],
                    network=dict(deny_out=["0.0.0.0/0"], allow_out=["api.example.com"]))]
    if isinstance(e, Message) and e.thread:
        return [run("prompts/quote.md", tools=["quote", "offline"])]
    return []

def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""


@pytest.fixture
def network(monkeypatch):
    import tool_fetch

    addresses = {
        "api.example.com": ["93.184.216.34"],
        "x.feeds.example.org": ["93.184.216.35"],
        # NAT64 for 10.0.0.7: a private address behind a public-looking one.
        "lan.feeds.example.org": ["93.184.216.36", "64:ff9b::a00:7"],
    }
    pages = {
        "/price": (200, {"Content-Type": "text/plain"}, b"42"),
        "/moved": (302, {"Location": "https://evil.example.net/"}, b""),
        "/hop": (302, {"Location": "https://x.feeds.example.org/price"}, b""),
        "/keep": (307, {"Location": "https://x.feeds.example.org/price"}, b""),
        "/big": (200, {}, b"a" * 70000),
    }
    sent = []

    def send(host, address, port, method, target, headers, body, limit, deadline):
        assert (address, port) == (addresses[host][0], 443)
        sent.append((host, target, headers))
        return pages[target]

    monkeypatch.setattr(tool_fetch, "resolve", lambda host, port: addresses[host])
    monkeypatch.setattr(tool_fetch, "send", send)
    return sent


def amin_calls(e, souk, thread, text, calls):
    e.receive(Message(Member("owner"), text, souk=souk, thread=thread))
    return [(r["state"], r["result"]) for r in executed(e, calls)]


def test_a_program_tool_reaches_only_its_listed_hosts(host, network):
    bundle = {"souk.py": NET_SOURCE, "guide.md": "Quotes.", "prompts/quote.md": "Q."}
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    e = host.engines[souk]
    thread = e.open_thread(["owner"])
    big = "a" * (4 << 20)
    cases = [
        ("https://api.example.com/price", {}, None),
        (
            "https://evil.example.net/price",
            {},
            "evil.example.net is not in quote's network",
        ),
        ("http://api.example.com/price", {}, "https URLs only"),
        ("https://Secret.Example.com./", {}, "is not in quote's network"),
        ("secret.example.com:8443/x", {}, "https URLs only"),
        ("https://[secret.example.com]/", {}, ""),
        ("https://api.example.com:8443/price", {}, "port 443 only"),
        ("https://lan.feeds.example.org/", {}, "resolves to a private address"),
        (
            "https://api.example.com/moved",
            {},
            "a redirect left the tool's listed hosts",
        ),
        ("https://api.example.com/big", {}, "exceeds 64 KiB"),
        ("https://api.example.com/price", {"body": big}, "a request is at most"),
        ("https://api.example.com/keep", {"body": "x"}, "would send the body there"),
        (
            "https://api.example.com/price",
            {"headers": {"Transfer-Encoding": "chunked"}},
            "sets Transfer-Encoding itself",
        ),
        (
            "https://api.example.com/price",
            {"headers": {"Host ": "evil"}},
            "header names are tokens",
        ),
        (
            "https://api.example.com/price",
            {"headers": {"X": "a\r\n b"}},
            "values are one line",
        ),
        (
            "https://api.example.com/hop",
            {"headers": {"Authorization": "k", "Accept": "*/*"}},
            None,
        ),
    ]
    results = amin_calls(
        e, souk, thread, "open", [("quote", dict(url=u, **a)) for u, a, _ in cases]
    )
    for (url, _, reason), (state, result) in zip(cases, results):
        if reason is None:
            assert (state, result) == ("done", {"status": 200, "text": "42"}), url
        else:
            assert state == "failed" and reason in result["error"], (url, result)
    # Only allowed requests went out; a redirect to another host drops credentials.
    assert [(h, t) for h, t, _ in network] == [
        ("api.example.com", "/price"),
        ("api.example.com", "/moved"),
        ("api.example.com", "/big"),
        ("api.example.com", "/keep"),
        ("api.example.com", "/hop"),
        ("x.feeds.example.org", "/price"),
    ]
    assert network[-1][2] == {"User-Agent": "souk", "Accept": "*/*"}
    # The log keeps what was asked, never a body: 4 MiB of request leaves a small row.
    fetched = [ev["payload"] for ev in e.store.events(souk) if ev["kind"] == "Fetched"]
    assert len(fetched) == len(cases)  # one per fetch() call, redirects included
    assert all("body" not in f and "headers" not in f for f in fetched)
    # The sandbox replaced the 4 MiB request with a marker before it left the child.
    assert sum("url" not in f for f in fetched) == 1
    assert max(len(json.dumps(f)) for f in fetched) < 1000
    # The creator learns why a fetch failed, not where it went.
    errors = {
        ev["payload"]["error"]
        for ev in e.store.events(souk)
        if ev["kind"] == "ProgramError"
    }
    assert errors == {
        "fetch failed",
        "fetch refused",
        "fetch refused: the host is not listed",
        "fetch refused: the host resolves to a private address",
        "fetch failed: the response exceeds 64 KiB",
    }  # nothing a member could have put in a URL, the cases with "secret" included

    # A tool without network reaches nothing; a run's allowlist bounds its Amin's calls.
    results = amin_calls(
        e,
        souk,
        thread,
        "closed",
        [
            ("offline", {"url": "https://api.example.com/price"}),
            ("quote", {"url": "https://x.feeds.example.org/price"}),
            ("quote", {"url": "https://api.example.com/price"}),
        ],
    )
    assert "api.example.com is not in offline's network" in results[0][1]["error"]
    assert (
        "x.feeds.example.org is not in this run's allow_out" in results[1][1]["error"]
    )
    assert results[2] == ("done", {"status": 200, "text": "42"})


def test_a_fetch_stops_at_the_call_deadline(monkeypatch):
    import tool_fetch

    rules = {"t": ["api.example.com"]}
    request = dict(url="https://api.example.com/", method="GET", headers={}, body=None)

    # A resolver that never answers.
    monkeypatch.setattr(tool_fetch, "resolve", lambda h, p: time.sleep(5) or [])
    started = time.monotonic()
    with pytest.raises(ValueError, match="time limit"):
        tool_fetch.fetch(request, rules, 1 << 16, time.monotonic() + 0.5)
    assert time.monotonic() - started < 2

    # A server that trickles a TLS record a byte at a time: each read succeeds in time,
    # so only the call's deadline stops it.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def trickle():
        peer, _ = listener.accept()
        try:
            for byte in b"\x16\x03\x03\x40\x00" + b"\x00" * 100:
                peer.sendall(bytes([byte]))
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            peer.close()

    threading.Thread(target=trickle, daemon=True).start()
    send = tool_fetch.send
    port = listener.getsockname()[1]
    monkeypatch.setattr(tool_fetch, "resolve", lambda h, p: ["93.184.216.34"])
    monkeypatch.setattr(
        tool_fetch,
        "send",
        lambda host, address, _, *rest: send(host, "127.0.0.1", port, *rest),
    )
    started = time.monotonic()
    with pytest.raises(ValueError, match="time limit"):
        tool_fetch.fetch(request, rules, 1 << 16, time.monotonic() + 1)
    assert time.monotonic() - started < 3
    listener.close()


def test_only_public_addresses_count():
    import tool_fetch

    assert tool_fetch.public("93.184.216.34")
    for address in (
        "10.0.0.7",
        "64:ff9b::a00:7",  # NAT64
        "::a00:7",  # IPv4-compatible
        "::ffff:127.0.0.1",
        "2002:a00:7::1",  # 6to4
        "fec0::1",  # site-local
        "ff0e::1",  # multicast
        "224.0.0.1",
    ):
        assert not tool_fetch.public(address), address


@pytest.mark.parametrize("hosts", ['"https://x.example.org"', '"*.com"', '"*"'])
def test_tool_network_is_checked_on_create(host, hosts):
    source = NET_SOURCE.replace('"*.feeds.example.org"', hosts)
    with pytest.raises(ValueError, match="network lists hosts"):
        host.create("owner", {"bundle": {"souk.py": source, "guide.md": "Q."}})
