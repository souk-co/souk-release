"""An Amin that is code only: a program's own calls out, and keys the Souk holds for its tools."""

import base64
import json
import os
import threading
import time

import pytest
from helpers import managed_host
from souk_sdk import Member, Message

SECRET = "sk-tool-test-0123456789"
MARKER = "FREE-TEXT-MARKER-7f3a"

SOURCE = """
from souk import Message, ToolDone, allow, call, deny, fetch, reply, store, tool

ROLES = ("member",)
CREATOR_ROLES = ("member",)

@tool("A quote from the feed.", {"type": "object", "properties": {"url": {"type": "string"}},
      "required": ["url"]}, network=["api.example.com"], auth="feed")
def quote(c, s):
    return {"text": fetch(c.args["url"])["text"]}

def on_event(e, s):
    if isinstance(e, Message) and e.text.startswith("quote "):
        return [call("quote", url=e.text.split(" ")[1])]
    if isinstance(e, Message):
        return [reply(e.sender, "seen " + e.text)]
    if isinstance(e, ToolDone) and e.tool == "quote":
        return [store({"quoted": e.state, "result": e.result})]
    return []

def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""
BUNDLE = {"souk.py": SOURCE, "guide.md": "Quotes."}


@pytest.fixture
def host(tmp_path, monkeypatch):
    root = base64.urlsafe_b64encode(os.urandom(32)).decode()
    monkeypatch.setenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", root)
    with managed_host(tmp_path, db="code.sqlite", close=True) as h:
        yield h


@pytest.fixture
def wire(monkeypatch):
    """The outside world: what each request carried, and what it gets back."""
    import tool_fetch

    seen, replies, gate = [], [], threading.Event()
    gate.set()

    def send(host, address, port, method, target, headers, body, limit, deadline):
        gate.wait(10)
        seen.append(dict(host=host, target=target, headers=headers, body=body))
        return replies.pop(0) if replies else (200, {}, b"42")

    monkeypatch.setattr(tool_fetch, "resolve", lambda host, port: ["93.184.216.34"])
    monkeypatch.setattr(tool_fetch, "send", send)
    return seen, replies, gate


def quotes(e, tool="quote"):
    return [r for r in e.rows("tool_journal").values() if r["tool"] == tool]


def settled(e, timeout=20):
    """Wait for the host to finish the program's calls out."""
    end = time.monotonic() + timeout
    while any(r["state"] == "started" for r in e.rows("tool_journal").values()):
        assert time.monotonic() < end, "a call out never finished"
        time.sleep(0.05)
    e.deliver()


def test_a_program_calls_out_without_holding_the_souk_and_never_sees_the_key(
    host, wire
):
    seen, _, gate = wire
    with pytest.raises(ValueError, match='tool_keys=\\{"feed"'):
        host.call("owner", "souk_create", {"bundle": BUNDLE})
    created = host.call(
        "owner",
        "souk_create",
        {"bundle": BUNDLE, "tool_keys": {"feed": SECRET}, "listed": True},
    )
    souk = created["souk_id"]
    e = host.engines[souk]

    # The request is held open: the Souk keeps delivering meanwhile.
    gate.clear()
    e.receive(Message(Member("owner"), "quote https://api.example.com/p", souk=souk))
    (call,) = quotes(e)
    assert call["state"] == "started"
    e.receive(Message(Member("owner"), "hello", souk=souk))
    outputs = [x for x in e.store.events(souk) if x["kind"] == "Output"]
    assert any("seen hello" in x["payload"]["text"] for x in outputs)
    assert not seen
    gate.set()
    settled(e)
    (call,) = quotes(e)
    assert (call["state"], call["result"]) == ("done", {"text": "42"})
    stored = [
        x["payload"]["event"] for x in e.store.events(souk) if x["kind"] == "Stored"
    ]
    assert stored == [{"quoted": "done", "result": {"text": "42"}}]
    # The host added the key; the program's own request never held it.
    assert seen[0]["headers"] == {
        "User-Agent": "souk",
        "Authorization": "Bearer " + SECRET,
    }

    # A host the tool doesn't list gets nothing, the key least of all.
    e.receive(Message(Member("owner"), "quote https://evil.example.net/p", souk=souk))
    settled(e)
    last = quotes(e)[-1]
    assert last["state"] == "failed"
    assert "evil.example.net is not in quote's network" in last["result"]["error"]
    assert [s["host"] for s in seen] == ["api.example.com"]

    # Replay reads the journal: no request goes out again.
    assert e.replay() == e.store.view(souk)
    assert len(seen) == 1

    statement = (
        "This Souk's program sends data to api.example.com through its tool quote,"
        " with this Souk's key feed."
    )
    program = host.call("owner", "souk_program", {"souk_id": souk})
    guide = host.call("owner", "souk_guide", {"souk_id": souk})
    (listed,) = host.call("stranger", "souk_discover", {})
    assert program["network"] == [statement] and listed["network"] == [statement]
    assert statement in guide
    replaced = host.call(
        "owner", "souk_revise", {"souk_id": souk, "tool_keys": {"feed": SECRET + "2"}}
    )
    dump = "\n".join(host.store.db.iterdump())
    responses = json.dumps([created, program, guide, listed, replaced])
    assert SECRET not in dump and SECRET not in responses


def test_a_key_goes_only_in_an_auth_header_and_no_refusal_names_a_redirect(host, wire):
    seen, replies, _ = wire
    echoed = BUNDLE | {
        "souk.py": SOURCE.replace(
            'auth="feed")', 'auth="feed", auth_header="X-Forwarded-Host")'
        )
    }
    with pytest.raises(ValueError, match="x-goog-api-key"):
        host.call(
            "owner", "souk_create", {"bundle": echoed, "tool_keys": {"feed": SECRET}}
        )
    souk = host.call(
        "owner", "souk_create", {"bundle": BUNDLE, "tool_keys": {"feed": SECRET}}
    )["souk_id"]
    e = host.engines[souk]
    # A listed server redirects to a host built from what it was sent.
    replies.append((301, {"Location": f"https://{SECRET}.evil.example/p"}, b""))
    e.receive(Message(Member("owner"), "quote https://api.example.com/p", souk=souk))
    settled(e)
    (call,) = quotes(e)
    assert "a redirect left the tool's listed hosts" in call["result"]["error"]
    assert SECRET not in json.dumps([x["payload"] for x in e.store.events(souk)])


def test_a_souks_program_calls_out_a_few_at_a_time_and_all_finish(host, wire):
    import engine

    seen, _, gate = wire
    souk = host.call(
        "owner", "souk_create", {"bundle": BUNDLE, "tool_keys": {"feed": SECRET}}
    )["souk_id"]
    e = host.engines[souk]
    gate.clear()
    for i in range(12):
        e.receive(
            Message(Member("owner"), f"quote https://api.example.com/{i}", souk=souk)
        )
    time.sleep(0.3)
    running = [t for t in threading.enumerate() if t.name == "souk-tool-fetch"]
    assert len(running) <= engine.PROGRAM_FETCH_CALLS and e.fetch_queue
    gate.set()
    settled(e)
    assert [c["state"] for c in quotes(e)] == ["done"] * 12
    assert sorted(s["target"] for s in seen) == sorted(f"/{i}" for i in range(12))
    # A worker counts itself out just after its last call settles.
    for _ in range(200):
        if e.fetch_workers == 0:
            break
        time.sleep(0.01)
    assert e.fetch_workers == 0
