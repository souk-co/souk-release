"""Discovery publishes rules, never member data or admission authority."""

import json

import pytest
from api import AT_ONCE, TOOLS
from helpers import ORDERS, lab, managed_host, sample_templates
from mail import FileSender
from souk_sdk import Joined, Member, Message, event_from

pytestmark = pytest.mark.usefixtures("fake_chain_creation")
# Admits nobody; only its creator revises it.
CLOSED = (
    "from souk import allow, deny\nROLES = ('member',)\nCREATOR_ROLES = ('member',)\n"
    "def on_event(e, s): return []\ndef before_tool(c, s):\n"
    "    creator = c.args.get('by') == c.args.get('creator')\n"
    "    return allow() if c.tool == 'revise' and creator else deny('Closed.')"
)


@pytest.fixture
def service(tmp_path):
    with managed_host(
        tmp_path,
        sample_templates(tmp_path),
        db="discover.sqlite",
        sender=FileSender(tmp_path / "mail"),
    ) as host:
        for person in ("owner", "stranger", "other"):
            host.store.db.execute(
                "INSERT INTO persons (id,email) VALUES (?,?)",
                (person, person + "@example.com"),
            )
        yield host


def test_credit_pools_show_to_the_roles_the_program_names(service):
    from test_host import BASE

    host = service
    souk = host.call(
        "owner",
        "souk_create",
        {
            "bundle": {
                "guide.md": "A test Souk.",
                "souk.py": 'REVISION_NOTICE = 0\nKITS = ("credits",)\n'
                + 'POOLS_SEEN_BY = ("member",)\n'
                + BASE,
            }
        },
    )["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("other"), souk=souk))
    args = {"souk_id": souk}

    def pools():
        inbox = host.call("owner", "souk_inbox", args)
        return next(r["payload"] for r in inbox if r["kind"] == "CreditsPools")

    assert pools() == {"pools": {}}
    for tool, params in (
        ("credits.grant", dict(member="owner", amount=100)),
        ("credits.open_pool", dict(name="starter")),
        ("credits.fund", dict(pool="starter", member="owner", amount=100)),
        ("credits.pay", dict(pool="starter", payouts={"other": 50})),
    ):
        assert e.guarded(None, tool, params, call_id=tool)["state"] == "done"
    e.deliver()
    before = len(e.store.events(souk))
    assert pools() == {"pools": {"starter": 50}}
    other = host.call("other", "souk_inbox", args)
    assert not any(r["kind"] == "CreditsPools" for r in other)
    assert next(r["payload"]["balance"] for r in other if r["kind"] == "Credits") == 50
    assert len(e.store.events(souk)) == before
    assert e.replay() == e.store.view(souk)
    e.store.rebuild()
    assert pools() == {"pools": {"starter": 50}}


def test_a_bad_pools_seen_by_refuses_creation_and_revision(service):
    from test_host import BASE

    def bundle(seen):
        souk = f'REVISION_NOTICE = 0\nKITS = ("credits",)\nPOOLS_SEEN_BY = {seen}\n'
        return {"guide.md": "A test Souk.", "souk.py": souk + BASE}

    for seen in ('("nobody",)', "ROLES"):
        with pytest.raises(ValueError, match="POOLS_SEEN_BY"):
            service.call("owner", "souk_create", {"bundle": bundle(seen)})
    souk = service.call("owner", "souk_create", {"bundle": bundle("()")})["souk_id"]
    with pytest.raises(ValueError, match="POOLS_SEEN_BY"):
        service.call(
            "owner", "souk_revise", {"souk_id": souk, "bundle": bundle('("x",)')}
        )


def test_listing_visibility_and_creator_control(service):
    host = service
    souk = host.call("owner", "souk_create", ORDERS | {"name": "Invoice Club"})[
        "souk_id"
    ]
    args = {"souk_id": souk}
    e = host.engines[souk]
    revision = e.program()[0]
    thread = e.open_thread(["owner"])
    host.call(
        "owner",
        "souk_send",
        args | {"text": "private member message", "thread_id": thread},
    )
    assert host.call("stranger", "souk_discover", {}) == []
    for tool in ("souk_guide", "souk_program", "souk_join", "souk_inbox"):
        with pytest.raises(PermissionError):
            host.call("stranger", tool, args)
    with pytest.raises(PermissionError):
        host.call("stranger", "souk_revise", args | {"listed": True})
    host.call("owner", "souk_revise", args | {"listed": True})
    assert e.program()[0] == revision
    rows = host.call("stranger", "souk_discover", {})
    assert rows == [
        {
            "souk_id": souk,
            "name": "Invoice Club",
            "template": None,
            "summary": rows[0]["summary"],
            "member_count": 1,
            "last_activity_at": rows[0]["last_activity_at"],
            "active_member_count": 1,
            "not_working_since": None,
            "roles": ["buyer", "vendor", "warehouse", "organizer"],
            "revisions": AT_ONCE,
        }
    ]
    # The Souk's own work can add an event after the directory was read.
    assert rows[0]["last_activity_at"] in {x["at"] for x in e.store.all_events(souk)}
    assert rows[0]["summary"] == "Orders."
    # Exact fields only: the agent reading the directory judges fit, not the host.
    assert host.call("stranger", "souk_discover", {"template": "gpu-prices"}) == []
    assert host.call("stranger", "souk_discover", {"template": "bonus"}) == []
    with pytest.raises(ValueError, match="unsupported: query"):
        host.call("stranger", "souk_discover", {"query": "invoice"})
    assert host.call("stranger", "souk_list", {}) == []
    assert "warehouse" in host.call("stranger", "souk_guide", args)
    assert "souk.py" in host.call("stranger", "souk_program", args)["bundle"]
    for tool, extra in (
        ("souk_inbox", {}),
        ("souk_read", {"thread_id": thread}),
        ("souk_send", {"text": "hi"}),
    ):
        with pytest.raises(PermissionError):
            host.call("stranger", tool, args | extra)
    host.call("owner", "souk_revise", args | {"listed": False})
    assert host.call("stranger", "souk_discover", {}) == []
    with pytest.raises(PermissionError):
        host.call("stranger", "souk_program", args)


@pytest.mark.parametrize(
    "template,role",
    [
        ("patch-my-box", "researcher"),
        ("peptide-escrow", "buyer"),
        ("bonus", None),
        ("dining-matching", None),
        ("recursive-souk", None),
    ],
)
def test_template_admission_cannot_escalate(service, template, role):
    host = service
    created = (
        {"template": template, "listed": True}
        if template in host.templates
        else lab(template, listed=True)
    )
    souk = host.call("owner", "souk_create", created)["souk_id"]
    args = {"souk_id": souk}
    e = host.engines[souk]
    result = host.call(
        "stranger",
        "souk_join",
        args | {"note": "please join", "roles": ["lead", "warehouse", "reporter"]},
    )
    assert result["admitted"] is (role is not None)
    event = e.store.event(souk, result["event_id"])
    assert event_from(event["kind"], event["payload"]).requester == "stranger"
    assert event["payload"]["note"] == "please join"
    if role is None:
        assert "aren't admitted yet" in result["answer"]
        assert "stranger" not in e.rows("members")
        return
    assert result["roles"] == [role]
    assert e.rows("members")["stranger"]["referred_by"] is None
    before = len(e.store.events(souk))
    again = host.call("stranger", "souk_join", args | {"roles": ["lead"]})
    assert again["roles"] == [role]
    assert len(e.store.events(souk)) == before
    with pytest.raises(
        ValueError, match="email_or_person must be an email address|roles must be among"
    ):
        host.call(
            "stranger",
            "souk_invite",
            args | {"email_or_person": "other", "roles": ["warehouse"]},
        )
    assert "other" not in e.rows("members")
    private = e.open_thread(["owner"])
    with pytest.raises(PermissionError):
        host.call("stranger", "souk_read", args | {"thread_id": private})
    host.store.rebuild()
    assert e.rows("members")["stranger"]["roles"] == [role]
    assert host.store.instances()[souk]["listed"]


def test_unhandled_join_and_tool_contract(service):
    host = service
    souk = host.call(
        "owner",
        "souk_create",
        {
            "bundle": {
                "guide.md": "A test Souk.",
                "souk.py": CLOSED,
            },
            "listed": True,
        },
    )["souk_id"]
    answer = host.call("stranger", "souk_join", {"souk_id": souk})
    assert not answer["admitted"]
    assert "aren't admitted yet" in answer["answer"]
    assert "stranger" not in host.engines[souk].rows("members")
    for name, args in (("souk_discover", {}), ("souk_join", {"souk_id": souk})):
        with pytest.raises(PermissionError):
            host.call(None, name, args)
    _, response = host.mcp(
        "stranger", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    for tool in response["result"]["tools"]:
        assert tool["description"] == TOOLS[tool["name"]][0]


def test_a_revision_cannot_silently_remove_files(service):
    host = service
    source = "from souk import allow, deny\nROLES = ('member',)\nCREATOR_ROLES = ('member',)\ndef on_event(e, s): return []\ndef before_tool(c, s): return allow() if c.args.get('by') == c.args.get('creator') else deny('No.')"
    souk = host.call(
        "owner",
        "souk_create",
        {"bundle": {"guide.md": "# Guide", "souk.py": source, "prompts/a.md": "A"}},
    )["souk_id"]
    no_prompt = {"souk_id": souk, "bundle": {"guide.md": "# Guide", "souk.py": source}}
    with pytest.raises(ValueError, match=r"would remove prompts/a\.md"):
        host.call("owner", "souk_revise", no_prompt)
    host.call("owner", "souk_revise", no_prompt | {"removes": ["prompts/a.md"]})


def test_a_join_request_reaches_who_can_invite_and_is_named_only_to_its_sender(
    service,
):
    host = service
    souk = host.call("owner", "souk_create", {"template": "sample", "listed": True})[
        "souk_id"
    ]
    args = {"souk_id": souk}
    host.call("stranger", "souk_join", args | {"note": "On the Harbor team"})
    inbox = host.call("owner", "souk_inbox", args)
    assert any(
        "asks to join" in r["payload"].get("text", "")
        and "Harbor" in r["payload"]["text"]
        for r in inbox
        if r["kind"] == "Output"
    )
    with pytest.raises(PermissionError, match="waiting for an answer"):
        host.call("stranger", "souk_inbox", args)
    with pytest.raises(PermissionError, match="not a member of this Souk, or no such"):
        host.call("other", "souk_inbox", args)


def test_the_old_template_id_names_the_new_one(service):
    with pytest.raises(ValueError, match="souk-souk is now recursive-souk"):
        service.call("owner", "souk_create", {"template": "souk-souk"})


def test_discovery_lists_the_most_active_then_the_fullest(service):
    host = service
    bundle = {"souk.py": CLOSED, "guide.md": "A desk."}
    quiet, recent, busy, active = (
        host.call("owner", "souk_create", {"bundle": bundle, "listed": True})["souk_id"]
        for _ in range(4)
    )
    engine = host.engines[busy]
    engine.receive(Joined(Member("someone"), souk=busy, at=0))
    host.engines[recent].receive(
        Message(Member("owner"), "hi", souk=recent, at=10**10), deliver=False
    )
    host.engines[active].receive(
        Message(Member("owner"), "hi", souk=active, at=host.clock() - 100),
        deliver=False,
    )
    found = host.call("stranger", "souk_discover", {})
    assert [r["souk_id"] for r in found] == [active, busy, recent, quiet]
    assert [r["active_member_count"] for r in found] == [1, 0, 0, 0]
    assert found[2]["last_activity_at"] == 10**10
    assert host.call("stranger", "souk_discover", {"template": "bonus"}) == []


def test_a_souk_failing_on_every_event_for_a_day_sinks_and_says_so(service):
    host = service
    working = {
        "souk.py": "from souk import *\nROLES = ('member',)\nCREATOR_ROLES = ('member',)\ndef on_event(e, s): return []\n"
        "def before_tool(c, s): return deny('Closed.')",
        "guide.md": "Fine.",
    }
    broken = working | {
        "souk.py": working["souk.py"].replace(
            "return []", "return [] if isinstance(e, Joined) else 1 / 0"
        )
    }
    quiet, bad = (
        host.call("owner", "souk_create", {"bundle": b, "listed": True})["souk_id"]
        for b in (working, broken)
    )
    e = host.engines[bad]
    e.receive(Message(Member("owner"), "hi", souk=bad, at=host.clock()))
    found = host.call("stranger", "souk_discover", {})
    assert [(r["souk_id"], r["not_working_since"]) for r in found] == [
        (bad, None),
        (quiet, None),
    ]
    failed_at = host.clock()
    host.advance_clock(2 * 86400)
    found = host.call("stranger", "souk_discover", {})
    assert [r["souk_id"] for r in found] == [quiet, bad]
    assert failed_at - 5 < found[1]["not_working_since"] <= failed_at
    (week,) = host.call("stranger", "souk_discover", {"window": "week"})
    assert week["souk_id"] == bad and week["not_working_since"] is not None
    # One event the program handles puts it back.
    e.receive(Joined(Member("someone"), souk=bad, at=host.clock()))
    assert host.call("stranger", "souk_discover", {})[0]["not_working_since"] is None


def test_another_listed_souk_from_a_listed_template_is_created(service):
    # The directory shows what runs; whether one fits is the member's agent's call.
    host, args = service, {"template": "sample", "listed": True}
    first = host.call("owner", "souk_create", args)["souk_id"]
    second = host.call("other", "souk_create", args)["souk_id"]
    found = host.call("stranger", "souk_discover", {"template": "sample"})
    assert {r["souk_id"] for r in found} == {first, second}


def test_active_directory_counts_members_without_unlisted_influence(service):
    from types import SimpleNamespace

    from web import Handler

    host = service
    now = host.clock()
    host.clock = lambda: now
    bundle = {
        "souk.py": CLOSED,
        "guide.md": "A desk for repairs.",
    }
    listed = [
        host.call(
            "owner",
            "souk_create",
            {"bundle": bundle, "listed": True, "name": f"Desk {i}"},
        )["souk_id"]
        for i in range(12)
    ]

    def send(souk, person, at):
        engine = host.engines[souk]
        engine.receive(Joined(Member(person), souk=souk, at=at))
        engine.receive(Message(Member(person), "private", souk=souk, at=at))

    for i, souk in enumerate(listed):
        send(souk, "owner", now - 100 - i)
    for souk in listed[:2]:
        send(souk, "other", now - 200)
    send(listed[1], "stranger", now - 2 * 86400)
    send(listed[2], "expired", now - 8 * 86400)
    for _ in range(20):
        send(listed[-1], "owner", now - 1)
    host.engines[listed[2]].log("Output", {"text": "not member activity"}, at=now)

    def discover(window):
        return host.call("stranger", "souk_discover", {"window": window})

    day, week = discover("day"), discover("week")
    assert len(day) == len(week) == 10
    assert [r["souk_id"] for r in day[:3]] == [listed[0], listed[1], listed[-1]]
    assert [r["active_member_count"] for r in day] == [2, 2] + [1] * 8
    assert [r["souk_id"] for r in week[:2]] == [listed[1], listed[0]]
    assert week[0]["active_member_count"] == 3
    assert day[2]["last_message_at"] == now - 1
    plain = host.call("stranger", "souk_discover", {})
    assert len(plain) == 12
    assert [r["souk_id"] for r in plain[:2]] == [listed[1], listed[0]]
    assert [r["active_member_count"] for r in plain[:2]] == [3, 2]
    assert "last_message_at" not in plain[0]
    assert (
        host.call("stranger", "souk_discover", {"window": "day", "template": "bonus"})
        == []
    )
    handler = Handler.__new__(Handler)
    handler.server = SimpleNamespace(host=host)
    page = handler.directory_sections()

    hidden = host.call(
        "owner", "souk_create", {"bundle": bundle, "name": "Secret desk"}
    )["souk_id"]
    for person in ("owner", "other", "stranger", "fourth"):
        send(hidden, person, now)
    assert discover("day") == day
    assert discover("week") == week
    assert handler.directory_sections() == page
    assert hidden not in json.dumps([day, week, page])
    host.call("owner", "souk_revise", {"souk_id": listed[0], "listed": False})
    assert listed[0] not in [r["souk_id"] for r in discover("day")]


def test_a_creator_who_isnt_a_member_is_treated_like_anyone(service):
    from test_host import BASE

    host = service
    source = BASE.replace('CREATOR_ROLES = ("member",)\n', "")
    souk = host.call(
        "owner", "souk_create", {"bundle": {"guide.md": "A.", "souk.py": source}}
    )["souk_id"]
    assert "owner" not in host.engines[souk].rows("members")
    for person in ("owner", "stranger"):
        with pytest.raises(PermissionError, match="not a listed Souk"):
            host.call(person, "souk_join", {"souk_id": souk})
        with pytest.raises(PermissionError, match="only a member"):
            host.call(person, "souk_revise", {"souk_id": souk, "listed": True})
        with pytest.raises(PermissionError):
            host.call(person, "souk_revise", {"souk_id": souk, "model_keys": {}})
    assert not host.store.instances()[souk]["listed"]
