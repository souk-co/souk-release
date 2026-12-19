"""What the host refuses or survives at its edges: member input sizes, unknown names, bad records."""

from pathlib import Path

import pytest
from api import MESSAGE_LIMIT
from engine import NAME_LIMIT
from helpers import ScriptedAgent, managed_host
from mail import FileSender

PROGRAM = """
from souk import Message, allow, call, deny, open_thread, run, store

ROLES = ("member",)
CREATOR_ROLES = ("member",)


def on_event(e, s):
    if isinstance(e, Message) and e.thread is None and e.kind == "case":
        return [open_thread(e, members=[e.sender])]
    if isinstance(e, Message) and e.kind == "bad_store":
        return [store({"kind": "note", "files": None}), run("prompts/p.md")]
    if isinstance(e, Message) and e.kind == "bad_tool":
        return [call("nope")]
    return []


def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""


@pytest.fixture
def service(tmp_path):
    with managed_host(
        tmp_path,
        Path(__file__).resolve().parents[2] / "templates",
        sender=FileSender(tmp_path / "mail"),
    ) as host:
        for person in ("owner", "stranger"):
            host.store.db.execute(
                "INSERT INTO persons (id,email) VALUES (?,?)",
                (person, person + "@example.com"),
            )
        yield host


def created(host, **more):
    bundle = {
        "guide.md": "A test Souk.",
        "souk.py": PROGRAM,
        "prompts/p.md": "Do nothing.",
    }
    return host.call("owner", "souk_create", {"bundle": bundle} | more)["souk_id"]


def test_member_input_kept_in_the_log_is_bounded(service):
    host = service
    with pytest.raises(ValueError, match="name"):
        created(host, name="n" * (NAME_LIMIT + 1))
    with pytest.raises(ValueError, match="name"):
        created(host, name="two\nlines")
    souk = created(host, listed=True)
    before = len(host.store.events(souk))
    with pytest.raises(ValueError, match="64 KiB"):
        host.call(
            "stranger", "souk_join", {"souk_id": souk, "note": "n" * MESSAGE_LIMIT}
        )
    with pytest.raises(ValueError, match="64 KiB"):
        host.call(
            "stranger",
            "souk_join",
            {"souk_id": souk, "roles": ["r" * MESSAGE_LIMIT]},
        )
    assert len(host.store.events(souk)) == before


def test_a_program_names_only_kits_the_host_has(service):
    for kits in ('("sdk",)', '("credits", "nope")'):
        with pytest.raises(ValueError, match="kit names from"):
            service.call(
                "owner",
                "souk_create",
                {
                    "bundle": {
                        "guide.md": "A test Souk.",
                        "souk.py": f"KITS = {kits}\n" + PROGRAM,
                    }
                },
            )


def test_a_message_to_a_thread_that_does_not_exist_reads_like_one_i_am_not_in(service):
    souk = created(service)
    with pytest.raises(PermissionError, match="aren't in a thread"):
        service.call(
            "owner", "souk_send", {"souk_id": souk, "text": "x", "thread_id": "nowhere"}
        )


def thread_of(host, souk):
    host.call("owner", "souk_send", {"souk_id": souk, "text": "x", "kind": "case"})
    return next(iter(host.engines[souk].rows("threads")))


def test_an_unknown_tool_is_named_to_the_creator(service):
    souk = created(service)
    thread = thread_of(service, souk)
    service.call(
        "owner",
        "souk_send",
        {"souk_id": souk, "text": "x", "kind": "bad_tool", "thread_id": thread},
    )
    errors = [
        row["payload"]["error"]
        for row in service.call("owner", "souk_inbox", {"souk_id": souk})
        if row.get("kind") == "ProgramError"
    ]
    assert errors == ["unknown tool nope"]


def test_a_record_the_context_cannot_show_does_not_leave_its_run_active(service):
    souk = created(service)
    engine = service.engines[souk]
    thread = thread_of(service, souk)
    service.call(
        "owner",
        "souk_send",
        {"souk_id": souk, "text": "x", "kind": "bad_store", "thread_id": thread},
    )
    engine.run_next(ScriptedAgent([]))
    assert {r["state"] for r in engine.rows("runs").values()} == {"done"}
