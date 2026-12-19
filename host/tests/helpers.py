import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from engine import Engine
from sandbox import Sandbox
from souk_credits import ledger
from souk_sdk import Joined, Member, Message
from store import Store

from host import template_bundle


@contextmanager
def managed_host(
    tmp_path=None,
    templates=None,
    *,
    db="host.sqlite",
    agent=None,
    close=False,
    **kwargs,
):
    from api import Host

    store = Store() if tmp_path is None or db is None else Store(tmp_path / db)
    host = Host(
        store,
        templates,
        agent or (lambda e: ScriptedAgent([])),
        sandbox=Sandbox(local_unconfined=True),
        **kwargs,
    )
    if close:
        host.close()
    try:
        yield host
    finally:
        if not close:
            host.close()
        store.db.close()


@contextmanager
def serve_host(host, addr=None):
    server = host.server() if addr is None else host.server(addr)
    thread = Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def http_json(port, path, body=None, token=None, timeout=10):
    data = None if body is None else json.dumps(body).encode()
    request = Request(f"http://127.0.0.1:{port}{path}", data)
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        return error.code, json.loads(error.read())


@dataclass
class ScriptedAgent:
    calls: list[tuple[str, str, dict]]
    final_text: str | None = None

    def run(self, run_request, tool_executor):
        for tool_call_id, tool, args in self.calls:
            tool_executor(tool_call_id, tool, args)
        return self.final_text


def link_wallet(e, person, address=None):
    """Link a wallet as a member does; the templates' fakes recover the signature as the address."""
    e.receive(
        Message(
            Member(person),
            json.dumps({"signature": address or person}),
            kind="wallet",
            souk=e.souk,
        )
    )


def install_template(engine, root, created_by=None, members=()):
    bundle = template_bundle(root)
    engine.template = root.name
    engine.install(bundle["souk.py"], created_by=created_by, bundle=bundle)
    for name, roles in members:
        engine.receive(Joined(Member(name, roles), souk=engine.souk))


ROOT = Path(__file__).resolve().parents[2] / "templates"


def private_templates():
    """Location of the separate souk-templates repository, if checked out."""
    if env := os.environ.get("SOUK_TEMPLATES_DIR"):
        return Path(env)
    return ROOT.parents[1] / "souk-templates"


LAB = private_templates()


def folder(name):
    """A built-in template's folder, or a program in souk-templates if checked out."""
    if (ROOT / name).is_dir():
        return ROOT / name
    lab_root = private_templates()
    if (lab_root / name).is_dir():
        return lab_root / name
    if (lab_root / "tests" / "fixtures" / name).is_dir():
        return lab_root / "tests" / "fixtures" / name
    pytest.skip("souk-templates is not checked out")


# A small orders program, for tests of the host rather than of one Souk.
ORDERS_SOURCE = """
from souk import Decision, Invite, admit, allow, deny, reply

ROLES = ("buyer", "vendor", "warehouse", "organizer")
CREATOR_ROLES = ("organizer",)


def on_event(e, s):
    if isinstance(e, Invite):
        if "organizer" in e.sender.roles or set(e.roles) <= set(e.sender.roles):
            return [admit(e.invitee, e.roles)]
        return [reply(e.sender, "You can only invite with roles you hold.")]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        if c.origin == "member" and c.args.get("by") == c.args.get("creator"):
            return Decision("allow", {"rule": "governance"})
        return deny("Only this Souk's creator revises its program.")
    return allow()
"""
ORDERS = {"bundle": {"souk.py": ORDERS_SOURCE, "guide.md": "Orders."}, "name": "orders"}

# A minimal generic template fixture for host-level template tests (no specific Souk in repo).
SAMPLE_SOURCE = """
from souk import Decision, Invite, Joined, JoinRequest, Message, admit, allow, deny, open_thread, reply, store

ROLES = ("lead", "member")
CREATOR_ROLES = ("lead", "member")


def on_event(e, s):
    if isinstance(e, Invite):
        if "lead" in e.sender.roles:
            return [admit(e.invitee, e.roles)]
        return [reply(e.sender, "Only a lead may invite.")]
    if isinstance(e, JoinRequest):
        note = f": {e.note}" if e.note else ""
        return [
            reply(m, f"{e.requester} asks to join{note}")
            for m in s.members_with("lead")
        ]
    if isinstance(e, Joined):
        people = [m.person for m in s.members_with("member")]
        return [
            open_thread(None, members=people, data=t.data, key=t.key)
            for t in s.threads()
            if t.key
        ]
    if isinstance(e, Message):
        if e.kind == "open_week":
            return [
                open_thread(
                    None,
                    members=[m.person for m in s.members_with("member")],
                    data={"title": "Week 1"},
                    key="week-1",
                )
            ]
        if e.thread is not None:
            return [store(e)]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        if c.origin == "member" and c.args.get("by") == c.args.get("creator"):
            return Decision("allow", {"rule": "governance"})
        return deny("Only this Souk's creator revises its program.")
    return allow()
"""
SAMPLE_BUNDLE = {
    "souk.py": SAMPLE_SOURCE,
    "guide.md": (
        "Sample Souk.\n\nA minimal template fixture for host tests.\n\n"
        'Send evidence with `souk_send(souk_id, thread_id="<thread>", text="...")`.\n'
    ),
    "prompts/note.md": "Keep replies brief.",
}


def sample_templates(tmp_path):
    """Write a minimal generic template directory for host tests."""
    root = tmp_path / "templates"
    dest = root / "sample"
    (dest / "prompts").mkdir(parents=True, exist_ok=True)
    for rel, content in SAMPLE_BUNDLE.items():
        (dest / rel).write_text(content)
    return root


def lab(program, **args):
    """souk_create's arguments for a team program in templates-private, named as its template was."""
    return {"bundle": template_bundle(folder(program)), "name": program} | args


def setup(tmp_path, name, members):
    path = folder(name)
    e = Engine(
        Store(tmp_path / "host.sqlite"),
        name,
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: 10,
    )
    bundle = template_bundle(path)
    e.install(bundle["souk.py"], bundle=bundle)
    from mail import FileSender

    e.auth.sender = FileSender(tmp_path / "mail")

    def credits():
        return ledger(e)

    for member in members:
        e.store.db.execute(
            "INSERT INTO persons (id, email) VALUES (?,?)",
            (member.person, member.person.lower() + "@example.com"),
        )
        e.receive(Joined(member, souk=e.souk), deliver=False)
        e.guarded(
            None,
            "credits.grant",
            dict(member=member.person, amount=1000),
            call_id="grant:" + member.person,
        )
        e.deliver()
    return e, credits


def clean(e):
    assert not [x for x in e.store.events(e.souk) if x["kind"] == "ActionError"]
    assert {j["state"] for j in e.rows("tool_journal").values()} <= {"done", "denied"}
    state = ledger(e)
    assert sum(state["accounts"].values()) + sum(state["pools"].values()) + sum(
        v["amount"] for k in ("holds", "bonds") for v in state[k].values()
    ) == 1000 * len(e.rows("members"))
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()


def message(e, person, text, thread=None, kind="message", files=(), at=10):
    return e.receive(
        Message(
            Member(person),
            json.dumps(text) if isinstance(text, dict) else text,
            souk=e.souk,
            thread=thread,
            kind=kind,
            files=files,
            at=at,
        )
    )


def cases(e):
    # The host's help threads answer members; only program threads are cases.
    return [t for t in e.rows("threads").values() if not t.get("help")]


MONDAY = datetime(2026, 11, 2, 9, tzinfo=UTC).timestamp()


def cards(e):
    """The week threads' cards; a template whose grants need approval adds top-level ones."""
    return {k: q for k, q in e.rows("questions").items() if q["thread"] is not None}


def week(e):
    e.advance(MONDAY - 60)
    e.advance(MONDAY)
    e.clock = lambda: MONDAY
    t = next(iter(e.rows("threads")))
    fund = dict(pool=e.rows("threads")[t]["data"]["title"], member="Abe", amount=100)
    e.guarded(t, "credits.fund", fund, call_id="fund")
    return t


class FailingRun:
    def run(self, request, execute):
        raise RuntimeError("runtime run failed")


def qualified(e, offender):
    assert e.run_next(
        ScriptedAgent(
            [
                (
                    "finding",
                    "record",
                    dict(
                        finding="incident",
                        state="qualified",
                        offender=offender,
                        reason="why it qualifies",
                    ),
                )
            ]
        )
    )
