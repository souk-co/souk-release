"""Leaving a Souk: souk_leave ends a membership at once, with no program rule, and the program
hears Left; kind exit only takes credits out."""

import pytest
from helpers import managed_host, message, setup
from souk_credits import ledger
from souk_sdk import Left, Member

SOURCE = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
def on_event(e, s):
    if isinstance(e, Invite):
        return [admit(e.invitee, ["member"])]
    if isinstance(e, Left):
        return [store({"left": e.member.person}, resident=True)]
    return []
"""


@pytest.fixture
def host(tmp_path):
    with managed_host(tmp_path) as h:
        yield h


def test_a_member_leaves_at_once_and_the_program_hears_it(host):
    for person in ("owner", "ana"):
        host.store.db.execute(
            "INSERT INTO persons (id, email) VALUES (?,?)",
            (person, person + "@example.com"),
        )
    bundle = {"souk.py": SOURCE, "guide.md": "A desk."}
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    host.call(
        "owner",
        "souk_invite",
        {"souk_id": souk, "email_or_person": "ana@example.com", "roles": []},
    )
    host.call("ana", "souk_accept", {"souk_id": souk})
    e = host.engines[souk]
    thread = e.open_thread(["owner", "ana"])

    left = host.call("ana", "souk_leave", {"souk_id": souk})
    assert left == {"souk_id": souk, "left": True}
    # Gone from their list, invitation included, and from every thread.
    assert host.call("ana", "souk_list", {}) == []
    assert e.rows("threads")[thread]["members"] == ["owner"]
    for tool, args in (("souk_inbox", {}), ("souk_send", {"text": "hi"})):
        with pytest.raises(PermissionError):
            host.call("ana", tool, {"souk_id": souk, **args})
    with pytest.raises(PermissionError):
        host.call("ana", "souk_leave", {"souk_id": souk})
    assert e.store.view(souk)["resident"] == [{"left": "ana"}]
    assert e.replay() == e.store.view(souk)
    # The creator can leave too; the Souk stays, with nobody in it.
    host.call("owner", "souk_leave", {"souk_id": souk})
    assert souk in host.engines and not e.rows("members")
    assert e.replay() == e.store.view(souk)


def test_exit_keeps_the_member_and_leaving_withdraws_their_credits(tmp_path):
    e, c = setup(tmp_path, "bonus", [Member("Ada", ("lead",)), Member("Cy", ("lead",))])
    message(e, "Ada", "", kind="exit")
    assert "Ada" in e.rows("members")
    said = [
        x["payload"]["text"]
        for x in e.store.events(e.souk)
        if x["kind"] == "Output" and x["payload"]["recipients"] == ["Ada"]
    ][-1]
    assert said.startswith("You took out 1000 credits; you're still a member.")
    # Cy leaves without sending exit: leaving takes their credits out all the same.
    e.receive(Left(Member("Cy"), souk=e.souk, at=10))
    assert "Cy" not in e.rows("members")
    assert c()["accounts"]["exited:Cy"] == 1000 and not c()["accounts"]["Cy"]
    assert not [x for x in e.store.events(e.souk) if x["kind"] == "ProgramError"]
    assert e.replay() == e.store.view(e.souk)
    assert ledger(e) == c()


CARDS = """from souk import *
KITS = ("credits",)
ROLES = ("member",)
CREATOR_ROLES = ("member",)
REVISION_NOTICE = 0
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    if c.tool == "credits.grant" and c.origin == "program":
        # Everyone approves a grant of 5; only its receiver approves one of 7.
        every = c.args["amount"] == 5
        return approve_by(sorted(s.snapshot["members"]) if every else [c.args["member"]])
    return allow()
def on_event(e, s):
    if isinstance(e, Invite):
        return [admit(e.invitee, ["member"])]
    if isinstance(e, Message) and e.kind == "grant":
        return [call("credits.grant", member=e.sender.person, amount=int(e.text))]
    if isinstance(e, Message) and e.kind == "poll":
        return [ask(sorted(s.snapshot["members"]), "Lunch?", options=["yes", "no"])]
    if isinstance(e, Answer) and e.value == "expired":
        return [store({"lapsed": e.question}, resident=True)]
    return []
"""


def test_open_cards_go_on_without_someone_who_left(host):
    people = ("owner", "ana", "bob")
    for person in people:
        host.store.db.execute(
            "INSERT INTO persons (id, email) VALUES (?,?)",
            (person, person + "@example.com"),
        )
    bundle = {"souk.py": CARDS, "guide.md": "A desk."}
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    for person in people[1:]:
        invite = {"souk_id": souk, "email_or_person": person + "@example.com"}
        host.call("owner", "souk_invite", invite | {"roles": []})
        host.call(person, "souk_accept", {"souk_id": souk})
    e = host.engines[souk]

    def card(tool_args):
        (id,) = [
            k
            for k, p in e.rows("pending_calls").items()
            if p["args"] == tool_args and p["state"] == "pending"
        ]
        return id

    host.call("owner", "souk_send", {"souk_id": souk, "kind": "grant", "text": "5"})
    host.call("ana", "souk_send", {"souk_id": souk, "kind": "grant", "text": "7"})
    host.call("owner", "souk_send", {"souk_id": souk, "kind": "poll", "text": ""})
    everyone = card({"member": "owner", "amount": 5})
    hers = card({"member": "ana", "amount": 7})
    (poll,) = [k for k, q in e.rows("questions").items() if q["prompt"] == "Lunch?"]
    for person in ("owner", "bob"):
        host.call(
            person,
            "souk_answer",
            {"souk_id": souk, "question_id": everyone, "value": "approve"},
        )
    assert e.rows("pending_calls")[everyone]["state"] == "pending"

    host.call("ana", "souk_leave", {"souk_id": souk})
    # Everyone still here had approved: the grant goes through.
    assert ledger(e)["accounts"]["owner"] == 5
    # Nobody is left to approve hers: it is turned down, and the program hears the card lapse.
    assert e.rows("pending_calls")[hers]["state"] == "rejected"
    assert e.rows("questions")[hers]["expired"]
    assert [
        x["payload"]["event"]
        for x in e.store.events(souk)
        if x["kind"] == "Stored" and "lapsed" in x["payload"]["event"]
    ] == [{"lapsed": hers}]
    # A plain question goes on with who remains.
    assert e.rows("questions")[poll]["members"] == ["bob", "owner"]
    assert not e.rows("questions")[poll]["expired"]
    assert e.replay() == e.store.view(e.souk)
