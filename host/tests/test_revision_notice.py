"""Public revision notice protects the whole Souk, including old private data."""

import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from engine import ENGAGED_BEFORE, Engine
from helpers import managed_host
from souk_sdk import Joined, Member, Message

SOURCE = """from souk import Message, reply, allow, deny
REVISION_NOTICE = 100
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message):
        return [reply(e.sender, "old")]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""
BUNDLE = {"guide.md": "A test Souk.", "souk.py": SOURCE}


@pytest.fixture
def service(tmp_path, monkeypatch):
    assert True
    with managed_host(
        tmp_path,
        tmp_path / "templates",
        db="notice.sqlite",
        clock=lambda: 1000,
        close=True,
    ) as host:
        souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
        monkeypatch.setenv("SOUK_ENV", "prod")
        host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
        yield host, host.engines[souk]


def join(e, person="other"):
    e.receive(Joined(Member(person), souk=e.souk, at=e.clock()))


def revise(host, e, source):
    bundle = {"souk.py": source, "guide.md": "Public change"}
    return host.call("owner", "souk_revise", {"souk_id": e.souk, "bundle": bundle})


def test_notice_clock_running_program_and_replay(service):
    host, e = service
    join(e)
    old = e.program()[0]
    thread = e.open_thread(["other"])
    # Lowering the notice waits the old one; the next revision then waits the new one.
    source = SOURCE.replace('"old"', '"new"').replace("= 100", "= 0")
    result = revise(host, e, source)
    assert result["effective_at"] == 1100
    assert e.program()[0] == old
    pending = host.call("other", "souk_program", {"souk_id": e.souk})
    assert pending["information_flow"]["verdict"] == "verified_no_direct_leak"
    assert {k: v for k, v in pending.items() if k != "information_flow"} == {
        "bundle": BUNDLE,
        "revision": old,
        "earlier": [],
        "notice": 100,
        "notice_engaged": True,
        "pending": {
            "bundle": {"souk.py": source, "guide.md": "Public change"},
            "revision": result["revision"],
            "effective_at": 1100,
        },
    }
    for member in ("owner", "other"):
        notice = next(
            r
            for r in e.inbox(member)
            if r["kind"] == "RevisionNotice" and "revision" in r["payload"]
        )
        assert notice["payload"]["effective_at"] == 1100
        assert "souk_program" in notice["payload"]["text"]
        # A reader sees only themselves: members can't list each other.
        assert notice["payload"]["recipients"] == [member]
        assert set(notice.get("member_names", {})) <= {member}
    join(e, "late")
    assert host.call("late", "souk_program", {"souk_id": e.souk}) == pending
    with pytest.raises(PermissionError):
        host.call("outsider", "souk_program", {"souk_id": e.souk})
    host.advance_clock(99)
    e.receive(Message(Member("other"), "before", souk=e.souk))
    assert [
        r["payload"]["text"] for r in e.inbox("other") if r["kind"] == "Output"
    ] == ["old"]
    e.store.rebuild()
    restored = Engine(e.store, e.souk, sandbox=e.sandbox, clock=e.clock)
    assert restored.program()[0] == old
    assert restored.rows("souks")["pending"]["program_sha"] == result["revision"]
    host.advance_clock(1)
    assert e.program()[0] == result["revision"]
    assert e.program(thread)[0] == old
    e.receive(Message(Member("other"), "after", souk=e.souk))
    assert [
        r["payload"]["text"] for r in e.inbox("other") if r["kind"] == "Output"
    ] == ["old", "new"]
    assert host.call("other", "souk_program", {"souk_id": e.souk})["pending"] is None
    assert revise(host, e, source + "\n# next")["effective_at"] == 1100
    assert e.program()[1] == source + "\n# next"
    assert e.replay() == e.store.view(e.souk)
    e.store.rebuild()
    assert e.program()[1] == source + "\n# next"


def test_creator_alone_can_iterate(service):
    host, e = service
    source = SOURCE.replace('"old"', '"new"')
    assert revise(host, e, source)["effective_at"] == 1000
    assert e.program()[1] == source
    assert not e.rows("souks")["pending"]


def test_replace_cancel_and_repin(service):
    host, e = service
    join(e)
    old = e.program()[0]
    thread = e.open_thread(["other"])
    e.program_error("on_event", old, "broken", thread)
    first = revise(host, e, SOURCE + "\n# first")
    with pytest.raises(ValueError, match="already uses the current"):
        host.call("other", "souk_repin", {"souk_id": e.souk, "thread_id": thread})
    host.advance_clock(50)
    second = revise(host, e, SOURCE + "\n# second")
    assert second["effective_at"] == 1150
    assert first["revision"] != second["revision"]
    host.advance_clock(50)
    assert e.program()[0] == old
    with pytest.raises(PermissionError):
        host.call("other", "souk_revise", {"souk_id": e.souk, "cancel": True})
    assert host.call("owner", "souk_revise", {"souk_id": e.souk, "cancel": True})[
        "cancelled"
    ]
    host.advance_clock(50)
    assert e.program()[0] == old
    assert host.call("other", "souk_program", {"souk_id": e.souk})["pending"] is None
    third = revise(host, e, SOURCE + "\n# third")
    host.advance_clock(100)
    fourth = revise(host, e, SOURCE + "\n# fourth")
    result = host.call("other", "souk_repin", {"souk_id": e.souk, "thread_id": thread})
    assert result["revision"] == third["revision"] != fourth["revision"]
    assert e.replay() == e.store.view(e.souk)


def test_value_requires_notice_and_invalid_revision_preserves_pending(service):
    host, e = service
    join(e)
    revise(host, e, SOURCE + "\n# pending")
    before = list(e.store.events(e.souk))
    source = SOURCE.replace("REVISION_NOTICE = 100\n", "") + '\nKITS = ("credits",)'
    for action in (
        lambda: host.create("owner", {"bundle": BUNDLE | {"souk.py": source}}),
        lambda: revise(host, e, source),
        lambda: e.install(source),
    ):
        with pytest.raises(ValueError, match="can hold value.*0 is allowed"):
            action()
    assert e.store.events(e.souk) == before
    host.create(
        "owner", {"bundle": BUNDLE | {"souk.py": "REVISION_NOTICE = 0\n" + source}}
    )


def test_old_sealed_data_is_exposed_only_after_notice(service):
    host, e = service
    sealed = SOURCE.replace(
        "Message, reply, allow", "Message, reply, allow, store"
    ).replace(
        'return [reply(e.sender, "old")]',
        'return [store(e, resident=True, sealed=("text",))]',
    )
    revise(host, e, sealed)
    join(e)
    e.receive(Message(Member("other"), "private evidence", souk=e.souk))
    exposing = sealed.replace(
        'return [store(e, resident=True, sealed=("text",))]',
        'return [reply("owner", str(s.resident_fields("text")))]',
    )
    revise(host, e, exposing)
    e.receive(Message(Member("owner"), "read", souk=e.souk))
    assert "private evidence" not in str(e.inbox("owner"))
    host.advance_clock(100)
    e.receive(Message(Member("owner"), "read", souk=e.souk))
    assert "private evidence" in str(e.inbox("owner"))
    assert e.replay() == e.store.view(e.souk)


def test_notice_set_at_launch_holds_until_a_revision_changes_it(service):
    host, _ = service
    create = {"bundle": BUNDLE, "revision_notice": 5}
    souk = host.call("owner", "souk_create", create)["souk_id"]
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    join(host.engines[souk])
    assert host.call("owner", "souk_program", {"souk_id": souk})["notice"] == 5
    # A revision that leaves REVISION_NOTICE alone keeps the launch notice.
    same = BUNDLE | {"souk.py": SOURCE + "\n# guide tweak"}
    host.call("owner", "souk_revise", {"souk_id": souk, "bundle": same})
    host.advance_clock(10)
    host.engines[souk].receive(Message(Member("owner"), "read", souk=souk))
    assert host.call("owner", "souk_program", {"souk_id": souk})["notice"] == 5
    # One that changes it replaces the launch notice, after the current notice.
    lowered = SOURCE.replace("REVISION_NOTICE = 100", "REVISION_NOTICE = 0")
    host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk, "bundle": BUNDLE | {"souk.py": lowered}},
    )
    assert host.call("owner", "souk_program", {"souk_id": souk})["notice"] == 5
    host.advance_clock(10)
    host.engines[souk].receive(Message(Member("owner"), "read", souk=souk))
    assert host.call("owner", "souk_program", {"souk_id": souk})["notice"] == 0
    with pytest.raises(ValueError, match="revision_notice: expected integer from 0"):
        host.call("owner", "souk_create", create | {"revision_notice": -1})


def test_members_can_read_an_earlier_program_an_open_thread_still_runs(service):
    host, e = service
    thread = e.open_thread(["owner"])
    old = e.program()[0]
    revise(host, e, SOURCE.replace('"old"', '"new"'))
    join(e)
    assert e.program()[0] != old and e.program(thread)[0] == old
    shown = host.call("other", "souk_program", {"souk_id": e.souk})
    assert shown["earlier"] == [{"revision": old, "bundle": BUNDLE}]


def fresh(host, source=SOURCE):
    souk = host.create("owner", {"bundle": BUNDLE | {"souk.py": source}})["souk_id"]
    return host.engines[souk]


def test_a_new_souk_engages_notice_by_default_with_zero_wait_while_solo(
    service,
):
    host, _ = service
    e = fresh(host)
    # New Souks engage revision notice by default so prospective members see the real notice.
    shown = host.call("owner", "souk_program", {"souk_id": e.souk})
    assert shown["notice"] == 100 and shown["notice_engaged"] is True
    assert "take effect at once" not in host.call(
        "owner", "souk_guide", {"souk_id": e.souk}
    )
    # While only the creator is in the room, revisions still apply immediately (0s solo grace).
    first = revise(host, e, SOURCE + "\n# first")
    assert first["effective_at"] == 1000 and e.program()[0] == first["revision"]
    # Once any non-creator joins, the declared revision notice applies automatically.
    join(e, "other")
    assert revise(host, e, SOURCE + "\n# second")["effective_at"] == 1100
    assert e.program()[0] == first["revision"]
    # Releasing notice is always refused; re-engaging is idempotent for the creator only.
    with pytest.raises(PermissionError, match="only the creator"):
        host.call("other", "souk_revise", {"souk_id": e.souk, "engage_notice": True})
    with pytest.raises(ValueError, match="can't be released"):
        host.call("owner", "souk_revise", {"souk_id": e.souk, "engage_notice": False})
    engaged = host.call(
        "owner", "souk_revise", {"souk_id": e.souk, "engage_notice": True}
    )
    assert engaged == {"souk_id": e.souk, "notice_engaged": True}

    # Legacy unengaged Souks (notice_engaged=False) auto-engage when the first non-creator joins.
    e2 = fresh(host)
    e2.put("souks", "launch", {"notice_engaged": False})
    assert e2.notice_engaged() is False
    assert revise(host, e2, SOURCE + "\n# solo")["effective_at"] == 1000
    join(e2, "other")
    assert e2.notice_engaged() is True
    assert "engaged automatically" in e2.inbox("other")[-1]["payload"]["text"]
    assert revise(host, e2, SOURCE + "\n# after-join")["effective_at"] == 1100


def test_discover_and_join_show_engaged_notice_by_default(service):
    host, _ = service
    admitting = SOURCE.replace(
        "Message, reply", "Message, JoinRequest, admit, reply"
    ).replace(
        "def on_event(e, s):\n",
        'def on_event(e, s):\n    if isinstance(e, JoinRequest):\n        return [admit(e.requester, ("member",))]\n',
    )
    e = fresh(host, admitting)
    host.call("owner", "souk_revise", {"souk_id": e.souk, "listed": True})
    row = next(
        r for r in host.call("other", "souk_discover", {}) if r["souk_id"] == e.souk
    )
    assert "revisions" not in row
    host.auth.sender = SimpleNamespace(send_code=lambda *args: None)
    challenge = host.auth.request("joiner@else.co")["challenge_id"]
    person = host.auth.verify(challenge, host.auth.challenges[challenge][1])["person"]
    joined = host.call(person, "souk_join", {"souk_id": e.souk})
    assert joined["admitted"] and "take effect at once" not in joined["answer"]
    assert e.notice_engaged() is True


def test_a_souk_from_before_engaging_existed_keeps_its_notice(service):
    host, _ = service
    e = fresh(host)
    # An older Souk's launch row: no engagement flag.
    e.put("souks", "launch", {"revision_notice": 50})
    join(e)
    assert e.notice_engaged()
    assert revise(host, e, SOURCE + "\n# later")["effective_at"] == 1050
    # A revision that changes REVISION_NOTICE replaces it and keeps the Souk engaged.
    revise(host, e, SOURCE.replace("REVISION_NOTICE = 100", "REVISION_NOTICE = 7"))
    host.advance_clock(100)
    e.receive(Message(Member("owner"), "read", souk=e.souk))
    assert e.notice_engaged() and e.revision_notice() == 7


def test_a_souk_created_on_the_cutoff_day_without_the_flag_is_high_velocity_while_solo(
    tmp_path, monkeypatch
):
    assert True
    monkeypatch.setenv("SOUK_ENV", "prod")
    # As Prod's Growth: created on 22 Nov, before the flag existed; solo threads follow until another member joins.
    with managed_host(
        tmp_path,
        tmp_path / "templates",
        db="cutoff.sqlite",
        clock=lambda: ENGAGED_BEFORE + 66600,
        close=True,
    ) as host:
        e = fresh(host)
        old = e.program()[0]
        revise(host, e, SOURCE + "\n# current")
        e.put("souks", "launch", {})
        thread = e.open_thread(["owner"], revision=old)
        assert not e.notice_engaged()
        # The host's next visit moves a thread left behind while solo, with no revision sent.
        host.advance_clock(1)
        assert e.program(thread)[0] == e.program()[0] != old
        # Joining a non-creator permanently engages notice.
        join(e)
        assert e.notice_engaged()


def test_staging_applies_revisions_at_once_even_when_engaged(service, monkeypatch):
    host, e = service
    join(e)
    monkeypatch.setenv("SOUK_ENV", "staging")
    result = revise(host, e, SOURCE + "\n# staging")
    assert result["effective_at"] == 1000 and e.program()[0] == result["revision"]
    assert e.notice_engaged()


def test_the_member_interface_names_no_environment():
    import api

    revise = api.TOOLS["souk_revise"]
    assert "now" not in revise[1] and "engage_notice" in revise[1]
    for name, (description, *_) in api.TOOLS.items():
        assert not re.search(r"\b(Dev|Staging|Prod)\b", description), name
    help = (Path(__file__).resolve().parents[2] / "connector/souk.py").read_text()
    assert "--now" not in help and "--engage-notice" in help


def test_open_threads_keep_revision_once_another_member_joins(service):
    host, _ = service
    week = SOURCE.replace(
        "Message, reply", "Message, Joined, open_thread, reply"
    ).replace(
        "def on_event(e, s):\n",
        "def on_event(e, s):\n"
        "    if isinstance(e, Joined):\n"
        '        return [open_thread(members=[e.member], key="week")]\n',
    )
    e = fresh(host, week)
    join(e, "a")
    (thread,) = e.rows("threads")
    before_sha = e.rows("threads")[thread]["program_sha"]
    scheduled = revise(host, e, week + "\n# v2")
    # Revision is pending (100s notice), NOT immediately applied over member "a".
    assert scheduled["effective_at"] == 1100
    assert e.program()[0] == before_sha
    # After the 100s notice expires, open threads without follow=True remain pinned to before_sha
    # and refuse adding new members under the newer revision (RevisionBlocked).
    host.advance_clock(100)
    join(e, "b")
    row = e.rows("threads")[thread]
    assert e.program()[0] == scheduled["revision"]
    assert row["program_sha"] == before_sha and "b" not in row["members"]


def test_programmable_revision_notice_by_changed_files_and_approvals(
    service,
):
    host, _ = service
    prog = """from souk import Message, allow, approve_by, creator_only, deny, modify, reply
REVISION_NOTICE = 100
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    return [reply(e.sender, "ok")] if isinstance(e, Message) else []
def before_tool(c, s):
    if c.tool == "revise":
        changed = c.args.get("changed_files") or []
        if changed == ["prompts/a.md"]:
            return creator_only(c, notice=10)
        if changed == ["prompts/b.md"]:
            return approve_by(sorted(s.snapshot["members"]), notice=40)
        if changed == ["prompts/c.md"]:
            if c.args.get("notice") != 25:
                return modify(**{**c.args, "notice": 25})
            return creator_only(c)
        return creator_only(c, notice=500)
    return allow()
"""
    base_bundle = {
        "souk.py": prog,
        "guide.md": "Programmable notice test.",
        "prompts/a.md": "v1",
        "prompts/b.md": "v1",
        "prompts/c.md": "v1",
    }
    souk_id = host.create("owner", {"bundle": base_bundle})["souk_id"]
    e = host.engines[souk_id]
    join(e, "other")

    # 1. Prompt-only tweak -> shorter programmable notice (10s < REVISION_NOTICE=100s).
    r1 = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk_id, "bundle": base_bundle | {"prompts/a.md": "v2"}},
    )
    assert r1["effective_at"] == 1010
    host.advance_clock(10)
    assert e.program()[0] == r1["revision"]

    # 2. Core souk.py change -> longer programmable notice (500s > REVISION_NOTICE=100s).
    cur = e.bundle(e.program()[0])
    r2 = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk_id, "bundle": cur | {"souk.py": prog + "\n# core"}},
    )
    assert r2["effective_at"] == 1510
    host.call("owner", "souk_revise", {"souk_id": souk_id, "cancel": True})

    # 3. modify(**c.args, notice=25) -> programmable 25s notice.
    r3 = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk_id, "bundle": cur | {"prompts/c.md": "v2"}},
    )
    assert r3["effective_at"] == 1035
    host.advance_clock(25)
    assert e.program()[0] == r3["revision"]

    # 4. approve_by(..., notice=40) -> waits 40s AFTER final approval.
    cur = e.bundle(e.program()[0])
    r4 = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk_id, "bundle": cur | {"prompts/b.md": "v2"}},
    )
    assert r4["approval"] == "pending"
    q_id = next(iter(e.rows("questions")))
    host.call(
        "owner",
        "souk_answer",
        {"souk_id": souk_id, "question_id": q_id, "value": "approve"},
    )
    host.call(
        "other",
        "souk_answer",
        {"souk_id": souk_id, "question_id": q_id, "value": "approve"},
    )
    pending = host.call("other", "souk_program", {"souk_id": souk_id})["pending"]
    assert pending is not None and pending["effective_at"] == 1075
    host.advance_clock(40)
    assert e.program()[0] == r4["revision"]
    assert e.replay() == e.store.view(e.souk)


def test_programmable_key_rotation_deny_timelock_and_cancel(service, monkeypatch):
    import base64

    import tool_keys

    monkeypatch.setenv(
        tool_keys.ROOT, base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
    )
    host, _ = service

    # Case A: Souk forbids key rotation once another member is present.
    frozen_src = """from souk import Message, allow, creator_only, deny, open_thread, run
REVISION_NOTICE = 100
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message):
        return [open_thread(e, (e.sender,)), run("prompts/a.md", harness="claude-code", thread="new")]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("keys_only"):
        return deny("key rotation is frozen")
    return creator_only(c) if c.tool == "revise" else allow()
"""
    s1 = host.create(
        "owner",
        {
            "bundle": {"souk.py": frozen_src, "guide.md": "g", "prompts/a.md": "p"},
            "tool_keys": {"claude-code": "initial-secret"},
        },
    )["souk_id"]
    with pytest.raises(PermissionError, match="key rotation is frozen"):
        host.call(
            "owner",
            "souk_revise",
            {"souk_id": s1, "tool_keys": {"claude-code": "rotated-secret"}},
        )
    assert tool_keys.read(host.store, s1, "claude-code") == "initial-secret"

    # Case B: Souk requires a 60s timelock for key rotation; supports cancel & activation.
    timelocked_src = frozen_src.replace(
        'return deny("key rotation is frozen")',
        "return creator_only(c, notice=60)",
    )
    s2 = host.create(
        "owner",
        {
            "bundle": {"souk.py": timelocked_src, "guide.md": "g", "prompts/a.md": "p"},
            "tool_keys": {"claude-code": "secret-v1"},
        },
    )["souk_id"]
    e2 = host.engines[s2]
    join(e2, "other")

    sched = host.call(
        "owner",
        "souk_revise",
        {"souk_id": s2, "tool_keys": {"claude-code": "secret-v2"}},
    )
    assert sched["pending_keys"] is True and sched["effective_at"] == 1060
    assert tool_keys.read(host.store, s2, "claude-code") == "secret-v1"
    prog_view = host.call("other", "souk_program", {"souk_id": s2})
    assert prog_view["pending_keys"] == {
        "tool_keys": ["claude-code"],
        "model_keys": [],
        "effective_at": 1060,
    }
    assert "secret-v2" not in str(prog_view)

    # Cancel before effective_at shreds pending sealed key.
    host.call("owner", "souk_revise", {"souk_id": s2, "cancel": True})
    host.advance_clock(70)
    assert tool_keys.read(host.store, s2, "claude-code") == "secret-v1"
    assert "pending_keys" not in host.call("other", "souk_program", {"souk_id": s2})

    # Re-schedule and let the 60s timelock elapse -> activates secret-v3.
    sched2 = host.call(
        "owner",
        "souk_revise",
        {"souk_id": s2, "tool_keys": {"claude-code": "secret-v3"}},
    )
    assert sched2["effective_at"] == 1130
    host.advance_clock(59)
    assert tool_keys.read(host.store, s2, "claude-code") == "secret-v1"
    host.advance_clock(1)
    assert tool_keys.read(host.store, s2, "claude-code") == "secret-v3"
    assert "pending_keys" not in host.call("other", "souk_program", {"souk_id": s2})
    assert e2.replay() == e2.store.view(e2.souk)
