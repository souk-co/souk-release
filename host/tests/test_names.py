"""Names people tell apart: a Souk's label in souk_list where names repeat, and the name a
member sets for themself, which every member sees at once."""

import pytest
from api import labels
from helpers import managed_host
from souk_sdk import Joined, Member

SOURCE = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
def on_event(e, s): return []
"""


@pytest.fixture
def host(tmp_path):
    with managed_host(tmp_path) as h:
        yield h


def made(host, name="", members=()):
    bundle = {"souk.py": SOURCE, "guide.md": "A desk."}
    souk = host.create("owner", {"bundle": bundle, "name": name})["souk_id"]
    e = host.engines[souk]
    for person in ("owner", *members):
        e.receive(Joined(Member(person, ("member",)), souk=souk))
    return e


def test_souks_with_the_same_name_are_told_apart(host):
    desk, lower, other = (made(host, n).souk for n in ("Desk", "desk", "Other"))
    shown = {r["souk_id"]: r["label"] for r in host.call("owner", "souk_list", {})}
    assert shown == {
        desk: f"Desk · {desk[:4]}",
        lower: f"desk · {lower[:4]}",
        other: "Other",
    }
    # Four characters that still collide grow until they don't; no name shows the ID alone.
    assert labels([("abcd1", "Desk"), ("abcd2", "desk"), ("ffff0", "")]) == {
        "abcd1": "Desk · abcd1",
        "abcd2": "desk · abcd2",
        "ffff0": "ffff",
    }


def test_a_member_renames_themself_and_every_member_sees_it(host):
    e = made(host, "Desk", ["ana", "bo"])
    thread = e.open_thread(["ana", "bo"])
    host.call(
        "ana", "souk_send", {"souk_id": e.souk, "text": "hi", "thread_id": thread}
    )

    def rename(who, name):
        return host.call(who, "souk_rename", {"souk_id": e.souk, "name": name})

    assert rename("ana", "  Kim ")["member_name"] == "Kim"
    bo = e.rows("members")["bo"]["name"]
    for who, name in (
        ("bo", "kim"),
        ("ana", bo.upper()),
        ("ana", "the AMIN"),
        ("bo", "ANA"),
        ("bo", " "),
        ("bo", "x" * 41),
        ("bo", "a\nb"),
    ):
        with pytest.raises(ValueError, match="name"):
            rename(who, name)
    with pytest.raises(PermissionError):
        rename("stranger", "Lee")
    # Past posts show the current name, in another member's view too.
    rows = host.call("bo", "souk_read", {"souk_id": e.souk, "thread_id": thread})
    seen = [
        r["member_names"]["ana"] for r in rows if "ana" in r.get("member_names", {})
    ]
    assert seen and set(seen) == {"Kim"}
    (mine,) = host.call("ana", "souk_list", {})
    assert mine["member_name"] == "Kim"
    assert e.replay() == e.store.view(e.souk)
