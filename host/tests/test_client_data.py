"""A program's data for members' clients rides on its posts, replies and cards."""

from engine import Engine
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message
from store import Store

SOURCE = """
from souk import Message, allow, ask, open_thread, post, reply


def on_event(e, s):
    if not isinstance(e, Message):
        return []
    if e.text == "open":
        return [open_thread(members=[e.sender.person], key="t")]
    if e.text == "go":
        data = {"type": "locked", "until": 1796750000, "challenge": "souk-1"}
        return [
            post(e.thread, "Locked. Go.", data=data),
            reply(e.sender, "Just you.", data={"type": "note"}),
            ask([e.sender], "Agree?", options=["Agree", "No"], data={"type": "agree"}),
        ]
    if e.text == "list":
        return [post(e.thread, "Bad.", data=[1, 2])]
    if e.text == "big":
        return [post(e.thread, "Big.", data={"x": "y" * 5000})]
    return []


def before_tool(c, s):
    return allow()
"""


def souk(tmp_path):
    e = Engine(
        Store(tmp_path / "souk.sqlite"),
        "test",
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: 10,
    )
    e.install(SOURCE, created_by="alice")
    e.receive(Joined(Member("alice"), souk=e.souk))
    return e


def send(e, text, thread=None):
    e.receive(
        Message(
            Member("alice"), text, souk=e.souk, thread=thread, at=10, kind="message"
        )
    )


def test_posts_replies_and_cards_carry_the_programs_data(tmp_path):
    e = souk(tmp_path)
    send(e, "open")
    (t,) = e.rows("threads")
    send(e, "go", thread=t)
    rows = e.inbox("alice")
    out = {
        r["payload"]["text"]: r["payload"].get("data")
        for r in rows
        if r["kind"] == "Output"
    }
    assert out["Locked. Go."] == {
        "type": "locked",
        "until": 1796750000,
        "challenge": "souk-1",
    }
    assert out["Just you."] == {"type": "note"}
    (card,) = [r["payload"] for r in rows if r["kind"] == "Question"]
    assert card["prompt"] == "Agree?" and card["data"] == {"type": "agree"}
    # Data is an object, and small.
    for bad in ("list", "big"):
        send(e, bad, thread=t)
    errors = [
        x["payload"]["result"]["error"]
        for x in e.store.events(e.souk)
        if x["kind"] == "ToolDone" and x["payload"]["state"] == "failed"
    ]
    assert errors == ["data is a JSON object", "data is at most 4096 bytes as JSON"]
    texts = [r["payload"]["text"] for r in e.inbox("alice") if r["kind"] == "Output"]
    assert "Bad." not in texts and "Big." not in texts
