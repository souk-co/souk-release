"""Creator authority and atomic rejection of untrusted bundles."""

import sqlite3

import pytest
from helpers import managed_host
from sandbox import with_manifest
from souk_sdk import Joined, Member
from store import Store

pytestmark = pytest.mark.usefixtures("fake_chain_creation")

SOURCE = '''"""My program."""
from souk import Message, open_thread, post, allow, deny
REVISION_NOTICE = 0
ROLES = ("owner", "reader")
CREATOR_ROLES = ("owner", "reader")
def on_event(e, s):
    if isinstance(e, Message):
        if e.thread is None:
            return [open_thread(members=[e.sender])]
        return [post(e.thread, "old")]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
'''
BUNDLE = {"guide.md": "A test Souk.", "souk.py": SOURCE}


@pytest.fixture
def host(tmp_path):
    with managed_host(tmp_path, tmp_path / "templates", db="create.sqlite") as h:
        yield h


def test_revision_authority_and_bundle_validation(host, monkeypatch):
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    monkeypatch.setenv("SOUK_ENV", "prod")
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    e = host.engines[souk]
    thread = e.open_thread(["owner"])
    revision = e.program(thread)[0]
    e.receive(Joined(Member("other", ("reader",)), souk=souk))
    changed = BUNDLE | {"souk.py": SOURCE.replace('"old"', '"new"')}
    with pytest.raises(PermissionError):
        host.call("other", "souk_revise", {"souk_id": souk, "bundle": changed})
    assert e.program()[0] == revision
    host.call("owner", "souk_revise", {"souk_id": souk, "bundle": changed})
    assert e.program(thread)[0] == revision != e.program()[0]
    # The clock's writes are not the refusals' to make.
    host.stopped.set()
    host.advancer.join()
    before = list(host.store.db.iterdump())
    for bundle in (
        BUNDLE | {"../bad.py": ""},
        BUNDLE | {"souk.py": "import os"},
        BUNDLE
        | {"souk.py": SOURCE.replace("isinstance(e, Message)", "hasattr(e, 'thread')")},
    ):
        for name, args in (
            ("souk_create", {"bundle": bundle}),
            ("souk_revise", {"souk_id": souk, "bundle": bundle}),
        ):
            with pytest.raises(
                ValueError,
                match="unsupported bundle path|ImportError at souk.py line 1|hasattr",
            ):
                host.call("owner", name, args)
            assert list(host.store.db.iterdump()) == before


def test_custom_tool_code_rejected_create_and_revise(host):
    bundle = {
        "guide.md": "A test Souk.",
        "souk.py": "from souk import deny\nROLES = ('member',)\nCREATOR_ROLES = ('member',)\n"
        "def on_event(e,s): return []\ndef before_tool(c,s): return deny('Closed.')",
    }
    souk = host.create("owner", {"bundle": bundle})["souk_id"]
    bad = bundle | {"tools/dead.py": "def run(): pass"}
    for name, args in (
        ("souk_create", {"bundle": bad}),
        ("souk_revise", {"souk_id": souk, "bundle": bad}),
    ):
        with pytest.raises(ValueError, match="unsupported bundle path"):
            host.call("owner", name, args)
    assert len(host.store.instances()) == 1


def test_oversized_inputs_are_rejected_before_parsing(host):
    from engine import Engine

    over = SOURCE + "#" * (256 << 10)
    for bundle in (
        BUNDLE | {"souk.py": over},
        BUNDLE | {"prompts/long.md": "x" * ((64 << 10) + 1)},
        BUNDLE | {"souk.py": 'KITS = ("credits", "credits")\n' + SOURCE},
    ):
        with pytest.raises(ValueError, match="exceeds|KITS must not repeat"):
            host.call("owner", "souk_create", {"bundle": bundle})
    assert not host.store.instances()
    with pytest.raises(ValueError, match="exceeds"):
        Engine(host.store, "direct", sandbox=host.sandbox).install(over)
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    send = {"souk_id": souk, "text": "x" * ((64 << 10) + 1)}
    with pytest.raises(ValueError, match="text"):
        host.call("owner", "souk_send", send)
    host.call("owner", "souk_send", send | {"text": "x" * (64 << 10)})


def grant(person):
    return dict(person=person, id=None, souks=None, access="act", session=False)


def test_creator_deletes_a_test_souk_and_its_log(tmp_path):
    # A store written before deletes existed still carries the unconditional trigger.
    old = Store(tmp_path / "old.sqlite")
    old.db.executescript("""
        DROP TRIGGER events_no_delete;
        CREATE TRIGGER events_no_delete BEFORE DELETE ON events
            BEGIN SELECT RAISE(ABORT, 'append-only'); END;""")
    old.db.close()
    with managed_host(
        tmp_path, tmp_path / "templates", db="old.sqlite", environment="dev"
    ) as host:
        store = host.store
        souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
        kept = host.create("owner", {"bundle": BUNDLE})["souk_id"]
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store.db.execute("DELETE FROM events WHERE souk=?", (souk,))
        with pytest.raises(PermissionError):
            host.delete_souk(grant("other"), souk)
        engine = host.engines[souk]
        assert host.delete_souk(grant("owner"), souk)["deleted"]
        host._run_one(engine)  # a worker pass that began before the delete
        assert souk not in host.engines and souk not in store.instances()
        for table in ("events", "members", "souks"):
            count = f"SELECT COUNT(*) FROM {table} WHERE souk=?"
            assert store.db.execute(count, (souk,)).fetchone()[0] == 0
            assert store.db.execute(count, (kept,)).fetchone()[0] > 0
        host.environment = "prod"
        with pytest.raises(PermissionError, match="only on Dev and Staging"):
            host.delete_souk(grant("owner"), kept)
        # A Souk that failed to load at boot still goes.
        host.environment = "dev"
        host.engines.built[kept] = None
        host.delete_souk(grant("owner"), kept)
        assert store.instances() == {}


def test_a_manifest_replaces_its_literal_around_non_ascii_text():
    source = 'x = "é"; MANIFEST = {"a": "ü",\n "b": "ö"}  # ñ\ny = 1\n'
    assert with_manifest(source, {"goal": "ok"}) == (
        "x = \"é\"; MANIFEST = {'goal': 'ok'}  # ñ\ny = 1\n"
    )


def test_a_program_from_a_folder_takes_a_manifest_as_a_template_does(host):
    bundle = BUNDLE | {"souk.py": SOURCE + 'MANIFEST = {"goal": "default"}\n'}
    souk = host.call(
        "owner", "souk_create", {"bundle": bundle, "manifest": {"goal": "ours"}}
    )["souk_id"]
    program = host.call("owner", "souk_program", {"souk_id": souk})["bundle"]
    assert "MANIFEST = {'goal': 'ours'}" in program["souk.py"]
    with pytest.raises(ValueError, match="declares no MANIFEST"):
        host.call(
            "owner", "souk_create", {"bundle": BUNDLE, "manifest": {"goal": "ours"}}
        )


# The program alone schedules a revision: a member's bundle stays a candidate.
PROGRAM_RULED = "from souk import Decision\n" + SOURCE.replace(
    "def before_tool(c, s):\n",
    "def before_tool(c, s):\n"
    "    if c.tool == 'revise':\n"
    "        return Decision('allow', {'rule': 'governance'}) if c.origin == 'program' else deny('program only')\n",
)


@pytest.fixture
def revisions(tmp_path):
    now = [1000.0]
    with managed_host(
        tmp_path,
        tmp_path / "templates",
        db="revisions.sqlite",
        clock=lambda: now[0],
        concurrency=0,
        interval=3600,
    ) as host:
        yield host, now


def test_revision_preview_excludes_private_bundles(revisions, monkeypatch):
    h, now = revisions
    monkeypatch.setenv("SOUK_ENV", "prod")
    souk = h.create("owner", {"bundle": BUNDLE, "listed": True})["souk_id"]
    h.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    e = h.engines[souk]
    e.receive(Joined(Member("member", ("reader",)), souk=souk))
    old = e.program()[0]
    e.open_thread(["owner"])
    changed = BUNDLE | {"souk.py": SOURCE.replace('"old"', '"new"')}
    h.call("owner", "souk_revise", {"souk_id": souk, "bundle": changed})
    later = BUNDLE | {
        "souk.py": changed["souk.py"].replace(
            "REVISION_NOTICE = 0", "REVISION_NOTICE = 3600"
        )
    }
    e.install(later["souk.py"], bundle=later, created_by="owner")
    pending = e.install(SOURCE + "\n# pending\n", created_by="owner")
    for sha in (e.program()[0], pending):
        assert (
            h.call("outsider", "souk_program", {"souk_id": souk, "revision": sha})[
                "revision"
            ]
            == sha
        )
    assert (
        h.call("outsider", "souk_program", {"souk_id": souk})["pending"]["revision"]
        == pending
    )
    assert (
        h.call("owner", "souk_program", {"souk_id": souk, "revision": old})["revision"]
        == old
    )
    with pytest.raises(ValueError, match="no such revision"):
        h.call("outsider", "souk_program", {"souk_id": souk, "revision": old})
    earlier = h.call("outsider", "souk_program", {"souk_id": souk})["earlier"]
    assert [row["revision"] for row in earlier] == [old]


def test_empty_revision_hides_unlisted_souk(revisions, monkeypatch):
    h, _ = revisions
    souk = h.create("owner", {"bundle": BUNDLE})["souk_id"]
    delivered = []
    monkeypatch.setattr(h.engines[souk], "deliver", lambda: delivered.append(True))
    before = list(h.store.db.iterdump())
    errors = []
    for id in (souk, "missing"):
        with pytest.raises(PermissionError) as error:
            h.call("outsider", "souk_revise", {"souk_id": id})
        errors.append(str(error.value))
    assert errors[0] == errors[1]
    assert not delivered and list(h.store.db.iterdump()) == before


# The creator publishes candidates under the same hourly limit as any member.
@pytest.mark.parametrize("who", ["m", "owner"])
def test_candidate_resend_consumes_hour_before_validation(revisions, monkeypatch, who):
    h, now = revisions
    souk = h.create("owner", {"bundle": BUNDLE | {"souk.py": PROGRAM_RULED}})["souk_id"]
    h.engines[souk].receive(Joined(Member("m"), souk=souk))
    args = {
        "souk_id": souk,
        "bundle": BUNDLE | {"souk.py": PROGRAM_RULED + "# candidate\n"},
    }
    h.call(who, "souk_revise", args)
    now[0] += 3600
    h.call(who, "souk_revise", args)
    validated = []
    validate = h.validated_bundle
    monkeypatch.setattr(
        h, "validated_bundle", lambda *a: (validated.append(True), validate(*a))[1]
    )
    with pytest.raises(ValueError, match="last hour"):
        h.call(who, "souk_revise", args)
    assert not validated
    assert h.engines[souk].replay() == h.store.view(souk)


def test_concurrent_candidates_share_hour(revisions, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    h, _ = revisions
    souk = h.create("owner", {"bundle": BUNDLE | {"souk.py": PROGRAM_RULED}})["souk_id"]
    e = h.engines[souk]
    e.receive(Joined(Member("m"), souk=souk))
    start = Barrier(2)
    validate = h.validated_bundle

    def checked(*args):
        assert e.delivery_lock._is_owned()
        return validate(*args)

    monkeypatch.setattr(h, "validated_bundle", checked)

    def publish(i):
        start.wait(timeout=5)
        try:
            bundle = BUNDLE | {"souk.py": PROGRAM_RULED + f"# {i}\n"}
            h.call("m", "souk_revise", {"souk_id": souk, "bundle": bundle})
            return "published"
        except ValueError as error:
            assert "last hour" in str(error)
            return "limited"

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(publish, range(2))) == ["limited", "published"]


def test_a_new_bundle_needs_a_guide_but_a_running_souk_without_one_keeps_running(
    host,
):
    for guide in ({}, {"guide.md": " \n"}):
        with pytest.raises(ValueError, match="guide is what members"):
            host.call("owner", "souk_create", {"bundle": {"souk.py": SOURCE} | guide})
    assert not host.store.instances()
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    e = host.engines[souk]
    # A Souk created before guides were required.
    e.install(SOURCE, bundle={"souk.py": SOURCE}, created_by="owner")
    host.call("owner", "souk_send", {"souk_id": souk, "text": "hello"})
    assert e.rows("threads")
    with pytest.raises(ValueError, match="guide is what members"):
        host.call(
            "owner", "souk_revise", {"souk_id": souk, "bundle": {"souk.py": SOURCE}}
        )
