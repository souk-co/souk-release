"""What a program can reach: attachment bytes, releasing them, threads that follow revisions,
the posts in a thread and resident records by key."""

import base64

import pytest
from engine import Engine
from helpers import managed_host, message
from runtime_session import workspace_files
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message
from store import Store

SOURCE = """
from souk import *
REVISION_NOTICE = 0
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if not isinstance(e, Message):
        return []
    if e.kind == "share":
        return [store(e), reply(e.sender, s.attachment(e.files[0]).decode())]
    shared = [m for m in s.messages(None) if m.kind == "share"][0]
    if e.kind == "release":
        return [reply(e.text, "yours", files=shared.files)]
    if e.kind == "work":
        return [open_thread(members=[e.sender]),
                run("prompts/work.md", tools=["reply", "runtime.read_file"],
                    files={"source.txt": shared.files[0]}, thread="new")]
    return []
def before_tool(c, s):
    if c.tool == "revise":
        return deny("no")
    return allow()
"""


@pytest.fixture
def souk(tmp_path):
    with managed_host(tmp_path, tmp_path, db=None, close=True) as host:
        id = host.create(
            "ann",
            {
                "bundle": {
                    "guide.md": "A test.",
                    "souk.py": SOURCE,
                    "prompts/work.md": "w",
                }
            },
        )["souk_id"]
        e = host.engines[id]
        for person in ("bo", "cy"):
            e.receive(Joined(Member(person, ("member",)), souk=id))
        yield host, e


def send(e, person, kind, text="", files=()):
    return message(e, person, text, kind=kind, files=files, at=0)


def file(text):
    data = base64.b64encode(text.encode()).decode()
    return dict(filename="src.txt", mime_type="text/plain", data_base64=data)


def outputs(e, person):
    return [r["payload"] for r in e.inbox(person) if r["kind"] == "Output"]


def test_attachments_are_read_handed_to_runs_and_released_only_by_the_program(souk):
    host, e = souk
    shared = send(e, "ann", "share", files=[file("x" * 100_000)])
    assert outputs(e, "ann")[-1]["text"] == "x" * 100_000
    ref = dict(souk_id=e.souk, message_id=shared, file_index=0)
    assert (
        host.call("ann", "souk_file", ref)["data_base64"]
        == file("x" * 100_000)["data_base64"]
    )
    with pytest.raises(PermissionError):
        host.call("bo", "souk_file", ref)

    send(e, "bo", "work")
    seeded = {}

    class Amin:
        def run(self, request, execute):
            seeded.update(workspace_files(e, request))
            # The Amin can't release a file, whatever its guard allows.
            execute("1", "reply", dict(member="bo", text="here", files=[ref]))

    assert e.run_next(Amin())
    assert seeded["source.txt"] == b"x" * 100_000
    assert not any(o.get("files") for o in outputs(e, "bo"))
    assert [
        j["state"] for j in e.rows("tool_journal").values() if j["origin"] == "agent"
    ] == ["failed"]
    with pytest.raises(PermissionError):
        host.call("bo", "souk_file", ref)

    send(e, "ann", "release", "bo")
    assert outputs(e, "bo")[-1]["files"] == [
        dict(
            message_id=shared, file_index=0, filename="src.txt", mime_type="text/plain"
        )
    ]
    assert host.call("bo", "souk_file", ref)["filename"] == "src.txt"
    with pytest.raises(PermissionError):
        host.call("cy", "souk_file", ref)
    assert e.replay() == e.store.view(e.souk)


FOLLOW = """
from souk import *
REVISION_NOTICE = 0
ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "open":
        return [open_thread(members=[e.sender], key="kept"),
                open_thread(members=[e.sender], key="moves", follow=True)]
    if isinstance(e, Message) and e.kind == "join":
        return [open_thread(members=[e.sender], key=e.text)]
    if isinstance(e, Message) and e.thread:
        return [post(e.thread, "VERSION")]
    return []
def before_tool(c, s):
    return allow()
"""


def test_a_following_thread_takes_new_revisions_and_members(tmp_path):
    e = Engine(
        Store(tmp_path / "host.sqlite"),
        "test",
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: 0,
    )
    e.install(FOLLOW.replace("VERSION", "one"))
    for person in ("ann", "bo"):
        e.receive(Joined(Member(person, ("member",)), souk="test"))
    send(e, "ann", "open")
    kept, moves = (
        next(id for id, t in e.rows("threads").items() if t["key"] == key)
        for key in ("kept", "moves")
    )
    revision = e.install(FOLLOW.replace("VERSION", "two"))
    assert e.program(kept)[0] != revision == e.program(moves)[0]
    assert "now runs program revision" in outputs(e, "ann")[-1]["text"]
    for thread in (kept, moves):
        e.receive(Message(Member("ann"), "hi", souk="test", thread=thread))
    assert [o["text"] for o in outputs(e, "ann")[-2:]] == ["one", "two"]
    # The new revision adds a member to the following thread, not to the kept one.
    send(e, "bo", "join", "moves")
    send(e, "bo", "join", "kept")
    assert "bo" in e.rows("threads")[moves]["members"]
    assert "bo" not in e.rows("threads")[kept]["members"]
    assert e.replay() == e.store.view(e.souk)


POSTS = """
from souk import *
ROLES = ("member",)
def on_event(e, s):
    if not isinstance(e, Message):
        return []
    if e.kind == "open":
        return [open_thread(members=[e.sender]), post("new", "opened"),
                store({"n": 1}, resident=True, key="count"),
                run("work", see=("resident",), tools=["post"], thread="new")]
    if e.kind == "count":
        return [store({"n": s.resident("count")["n"] + 1}, resident=True, key="count")]
    t = s.threads()[0]
    said = [p.by + ":" + p.kind + ":" + p.text for p in s.posts(t)]
    return [reply(e.sender, " | ".join(said) + " | " + str(s.resident_fields("n")))]
def before_tool(c, s):
    return allow()
"""


def test_a_program_reads_the_amins_posts_and_its_records_by_key(tmp_path):
    e = Engine(
        Store(tmp_path / "host.sqlite"),
        "test",
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: 0,
    )
    e.install(POSTS, bundle={"work": "w"})
    e.receive(Joined(Member("ann", ("member",)), souk="test"))
    send(e, "ann", "open")
    contexts = []

    class Amin:
        def run(self, request, execute):
            contexts.append(e.agent_context(request))
            execute("1", "post", dict(text="the recipe"))

    assert e.run_next(Amin())
    send(e, "ann", "count")
    send(e, "ann", "ask")
    assert outputs(e, "ann")[-1]["text"] == (
        "program:post:opened | amin:post:the recipe | [{'n': 2}]"
    )
    assert contexts == [[{"n": 1}]]
    later = dict(see=["resident"], thread=contexts and "thread-1", sender=None)
    assert e.agent_context(later) == [{"n": 2}]
    assert e.replay() == e.store.view(e.souk)
