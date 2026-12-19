"""The host's loops leave a quiet Souk alone, and still fire what it is owed on time."""

import sqlite3
import time
import uuid
from pathlib import Path

import pytest
from api import Host
from engine import Engine
from helpers import ScriptedAgent, lab
from sandbox import Sandbox
from souk_credits import ledger
from souk_sdk import Invite, Joined, Member, Message
from store import Store

SOUKS = Path(__file__).resolve().parents[2] / "templates"
WEEK = 7 * 86400
SOURCE = """
from souk import *
REVISION_NOTICE = 10800
ROLES = ("member",)
CREATOR_ROLES = ("member",)
SCHEDULES = []
def on_event(e, s):
    if isinstance(e, Message) and e.thread:
        return [store(e), run("prompts/work.md")]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""
BUNDLE = {"guide.md": "A test Souk.", "souk.py": SOURCE, "prompts/work.md": "Work."}
HOURLY = SOURCE.replace("SCHEDULES = []", 'SCHEDULES = [cron("45 * * * *", "hourly")]')


@pytest.fixture
def start(tmp_path):
    """Starts a host whose loops really run, on a clock only the test moves; again to restart."""
    now, hosts = [6000.0], []

    def start():
        if hosts:
            hosts[-1].close()
            hosts[-1].store.db.close()
        host = Host(
            Store(tmp_path / "host.sqlite"),
            SOUKS,
            lambda e: ScriptedAgent([]),
            sandbox=Sandbox(local_unconfined=True),
            environment="dev",
            interval=0.01,
            clock=lambda: now[0],
        )
        hosts.append(host)
        return host

    yield start, now
    hosts[-1].close()
    hosts[-1].store.db.close()


def until(check):
    deadline = time.monotonic() + 20
    while not check():
        assert time.monotonic() < deadline, "the host's loops never got there"
        time.sleep(0.01)


def asleep(host):
    """The clock has nothing left to visit, and has ticked at the present time."""

    def idle():
        with host.clock_inflight_lock, host.due_lock:
            return not host.touched and not host.clock_inflight

    until(lambda: host.ticked == host.clock() and idle())


def kinds(host, souk, kind):
    return [e for e in host.store.all_events(souk) if e["kind"] == kind]


def test_a_sleeping_dining_bond_returns_once_across_restarts(start):
    start, now = start
    host = start()
    souk = host.call("creator", "souk_create", lab("dining-matching"))["souk_id"]
    e = host.engines[souk]
    host.store.db.execute(
        "INSERT INTO persons (id, email) VALUES ('Mei', 'mei@example.com')"
    )
    e.receive(Joined(Member("Mei", ("member",)), souk=souk), deliver=False)
    e.guarded(None, "credits.grant", dict(member="Mei", amount=1000), call_id="grant")
    e.deliver()
    asleep(host)
    balance = ledger(e)["accounts"]["Mei"]
    e.receive(Invite(Member("Mei"), "late@example.com", ("member",), souk=souk))
    until(lambda: any(not t["fired"] for t in e.rows("timers").values()))
    assert ledger(e)["accounts"]["Mei"] == balance - 100
    asleep(host)
    assert host.wake_at[souk] == now[0] + WEEK

    def released(host):
        return [
            row
            for row in host.engines[souk].rows("tool_journal").values()
            if row["tool"] == "credits.release_bond"
        ]

    # Nobody constructs, messages or advances this Souk from here on: only the host's clock.
    host = start()
    asleep(host)
    now[0] += WEEK - 1
    asleep(host)
    assert not released(host)
    now[0] += 1
    until(lambda: ledger(host.engines[souk])["accounts"]["Mei"] == balance)
    asleep(host)
    host = start()
    now[0] += WEEK
    asleep(host)
    (release,) = released(host)
    assert release["state"] == "done" and release["result"]["amount"] == 100
    assert len(kinds(host, souk, "Timer")) == 1
    state = ledger(host.engines[souk])
    assert state["accounts"]["Mei"] == balance
    assert not sum(b["amount"] for b in state["bonds"].values() if b.get("vouch_for"))
    assert souk not in host.wake_at


def test_deadline_notice_and_cron_fire_on_a_souk_nobody_touched(start, monkeypatch):
    start, now = start
    host = start()
    souk = host.create("owner", {"bundle": BUNDLE | {"souk.py": HOURLY}})["souk_id"]
    monkeypatch.setenv("SOUK_ENV", "prod")
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    e = host.engines[souk]
    e.receive(Joined(Member("other", ("member",)), souk=souk, at=now[0]))
    thread = e.open_thread(["other"])
    e.guarded(
        thread,
        "ask",
        dict(members=["other"], question="yes?", options=["yes"], until=6030),
        call_id="ask-1",
    )
    bundle = BUNDLE | {"souk.py": HOURLY + "# revised\n"}
    revised = host.call("owner", "souk_revise", {"souk_id": souk, "bundle": bundle})
    assert revised["effective_at"] == 6000 + 3 * 3600
    asleep(host)
    assert not kinds(host, souk, "Answer") and not kinds(host, souk, "Tick")

    now[0] = 6030
    until(lambda: kinds(host, souk, "Answer"))
    assert kinds(host, souk, "Answer")[0]["payload"]["value"] == "expired"
    # 01:45 UTC, the next slot of the hourly schedule.
    now[0] = 6300
    until(lambda: kinds(host, souk, "Tick"))
    asleep(host)
    assert e.program()[0] != revised["revision"]
    now[0] = 6000 + 3 * 3600
    until(lambda: e.program()[0] == revised["revision"])
    asleep(host)
    assert len(kinds(host, souk, "Answer")) == 1
    # A clock that jumps fires a schedule once, for the latest slot it passed.
    assert [t["at"] for t in kinds(host, souk, "Tick")] == [6300, 13500]


def test_a_schedule_a_revision_adds_starts_when_the_revision_does(start):
    start, now = start
    host = start()
    souk = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("other", ("member",)), souk=souk, at=now[0]))
    bundle = BUNDLE | {"souk.py": HOURLY}
    revised = host.call("owner", "souk_revise", {"souk_id": souk, "bundle": bundle})
    asleep(host)
    # The Souk sleeps through three hourly slots its old program never declared.
    now[0] = revised["effective_at"] - 60
    asleep(host)
    now[0] = revised["effective_at"] + 1
    until(lambda: e.program()[0] == revised["revision"])
    asleep(host)
    assert not kinds(host, souk, "Tick")
    now[0] = 17100
    until(lambda: kinds(host, souk, "Tick"))
    asleep(host)
    assert [t["at"] for t in kinds(host, souk, "Tick")] == [17100]


def test_idle_souks_are_not_visited_while_an_active_one_is_served(
    start, tmp_path, monkeypatch
):
    start, now = start
    host = start()
    seed = host.create("owner", {"bundle": BUNDLE})["souk_id"]
    asleep(host)
    host.close()
    host.store.db.close()
    db = sqlite3.connect(tmp_path / "host.sqlite")
    events = db.execute(
        "SELECT seq, thread, kind, payload, author, at FROM events WHERE souk=?",
        (seed,),
    ).fetchall()
    # The revision the seed's clock found without schedules, as each clone's would.
    (unscheduled,) = db.execute(
        "SELECT unscheduled FROM instances WHERE id=?", (seed,)
    ).fetchone()
    for _ in range(300):
        clone = str(uuid.uuid4())
        db.executemany(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?)",
            [
                (clone, s, t, k, p.replace(seed, clone), a, at)
                for s, t, k, p, a, at in events
            ],
        )
        db.execute(
            "INSERT INTO instances (id,template,name,created_by,created_at,unscheduled)"
            " VALUES (?,NULL,'idle',?,0,?)",
            (clone, clone, unscheduled),
        )
    db.commit()
    db.close()
    host = start()
    assert len(host.store.instances()) == 301
    asleep(host)
    until(lambda: not host.runnable)
    # Each engine is a few small objects; no idle Souk's log is read into memory.
    assert not host.store.decoded

    visits = []
    for name in ("advance", "run_next", "next_wake"):
        method = getattr(Engine, name)

        def counted(self, *args, method=method, **kwargs):
            visits.append(self.souk)
            return method(self, *args, **kwargs)

        monkeypatch.setattr(Engine, name, counted)
    e = host.engines[seed]
    thread = e.open_thread(["owner"])
    e.receive(Message(Member("owner"), "hello", souk=seed, thread=thread, at=now[0]))
    host.wake.set()
    until(lambda: [r["state"] for r in e.rows("runs").values()] == ["done"])
    for _ in range(5):
        now[0] += 61
        asleep(host)
    until(lambda: not host.runnable)
    assert visits and set(visits) == {seed}
    assert not host.touched and not host.runnable and not host.wake_at
    host.call("owner", "souk_list", {})
    host.call("owner", "souk_discover", {})
    assert len(host.idle_souks(0)) == 301
    # Only the Souk with work was built: the idle ones' engines wait for their first use.
    assert host.engines.built.keys() == {seed}


def test_workers_take_the_souk_that_has_waited_longest():
    import contextlib
    from threading import Event, Lock, Thread

    from host import Host

    order, gate = [], Event()

    class Engine:
        def __init__(self, souk, runs):
            self.souk, self.left = souk, runs

        def run_next(self, runner):
            if not self.left:
                return False
            order.append(self.souk)
            if self.souk == "a" and len(order) == 1:
                gate.wait(5)
            self.left -= 1
            return True

        def queued(self):
            return self.left > 0

    host = Host.__new__(Host)
    host.due_lock, host.touched, host.runnable = Lock(), set(), {}
    host.wake, host.stopped, host.interval = Event(), Event(), 0.01
    host.engines = {s: Engine(s, 2 if s == "a" else 1) for s in "abcd"}
    host.runners = dict.fromkeys("abcd", object())
    host.slot = contextlib.nullcontext
    host.last_run_at = None
    for souk in "abc":
        host.touch(souk)
    worker = Thread(target=host._work, daemon=True)
    worker.start()
    until(lambda: order == ["a"])
    # d arrives while a runs; touching b again doesn't move it back.
    host.touch("d")
    host.touch("b")
    gate.set()
    until(lambda: len(order) == 5)
    host.stopped.set()
    host.wake.set()
    worker.join(2)
    # a ran once and went to the back, behind d, which came in while it ran.
    assert order == ["a", "b", "c", "d", "a"]
