import json
import subprocess

import pytest
from engine import Engine, digest
from sandbox import EvaluationUnavailable, Sandbox
from souk_credits import ledger, member_account
from souk_sdk import Joined, Member, Message, Souk
from store import Store

PLAIN = "REVISION_NOTICE = 0\nKITS = ('credits',)\nfrom souk import allow\ndef before_tool(c, s): return allow()\ndef on_event(e, s): return []"
GRANTING = """
REVISION_NOTICE = 0
KITS = ("credits",)
from souk import *
def on_event(e, s):
    return [call("credits.grant", member="a", amount=100)] if isinstance(e, Message) else []
def before_tool(c, s):
    return %s
"""


@pytest.fixture
def engine(tmp_path):
    e = Engine(
        Store(tmp_path / "credits.sqlite"),
        "credits",
        sandbox=Sandbox(local_unconfined=True),
    )
    e.install(PLAIN)
    for name in ("a", "b", "c", "d"):
        e.receive(Joined(Member(name), souk=e.souk))
    yield e
    for row in e.completed("credits.grant"):
        assert e.call_origin(row["call_id"], row["origin"]) == "program"
    e.store.db.close()


@pytest.mark.parametrize("origin", ["agent", "approved"])
def test_agents_cannot_grant_even_with_approval(engine, origin):
    e = engine
    args = dict(member="a", amount=100)
    kwargs = {}
    if origin == "approved":
        e.put(
            "pending_calls",
            "grant",
            dict(
                call_id="grant",
                tool="credits.grant",
                args=args,
                args_hash=digest(args),
                thread=None,
                origin="agent",
                approvers=["b"],
                approved=["b"],
                state="authorized",
            ),
        )
        kwargs["approved_hash"] = digest(args)
    before = ledger(e)
    result = e.guarded(
        None, "credits.grant", args, call_id="grant", origin=origin, **kwargs
    )
    assert result["state"] == "denied"
    assert ledger(e) == before
    assert not list(e.completed("credits.grant"))


def test_approval_preserves_a_programs_authority_to_grant(engine):
    e = engine
    e.install(GRANTING % 'approve_by(("b",)) if c.tool == "credits.grant" else allow()')
    seq = e.receive(Message(Member("a"), "fund", souk=e.souk))
    assert not ledger(e)["accounts"]
    assert e.answer(f"{seq}:0", "b", "approve", at=e.clock())["state"] == "done"
    assert ledger(e)["accounts"] == {"a": 100}
    assert (
        e.guarded(
            None,
            "credits.grant",
            dict(member="a", amount=100),
            call_id=f"{seq}:0",
        )["state"]
        == "done"
    )
    assert ledger(e)["accounts"] == {"a": 100}
    assert e.replay() == e.store.view(e.souk)


def test_an_account_shows_what_others_staked_on_its_member(engine):
    state = dict(
        accounts={"a": 5},
        pools={},
        holds={},
        bonds={
            "1:0": dict(amount=10, owner="b", vouch_for="a"),
            "2:0": dict(amount=0, owner="c", vouch_for="a"),
            "3:0": dict(amount=7, owner="a", vouch_for="b"),
        },
    )
    account = member_account(engine, "a", state)
    assert account["staked_on_you"] == 10 and list(account["bonds"]) == ["3:0"]
    assert "staked_on_you" not in member_account(engine, "c", state)


def test_one_stalled_on_event_is_evaluated_again(engine, monkeypatch):
    e = engine
    e.install(GRANTING % "allow()")
    run, stalls = e.sandbox.run, []

    def stall_once(payload):
        if json.loads(payload)["function"] == "on_event" and not stalls:
            stalls.append(payload)
            raise subprocess.TimeoutExpired("souk program", 10)
        return run(payload)

    monkeypatch.setattr(e.sandbox, "run", stall_once)
    e.receive(Message(Member("a"), "fund", souk=e.souk))
    assert stalls and ledger(e)["accounts"] == {"a": 100}
    assert not [x for x in e.store.events(e.souk) if x["kind"] == "ProgramError"]


@pytest.mark.one_delivery
def test_delivery_retries_a_program_call_when_the_guard_is_unavailable(
    engine, monkeypatch
):
    e = engine
    e.install(GRANTING % "allow()")
    run = e.sandbox.run

    def unavailable(payload):
        if json.loads(payload)["function"] == "before_tool":
            raise EvaluationUnavailable("launcher unavailable")
        return run(payload)

    monkeypatch.setattr(e.sandbox, "run", unavailable)
    seq = e.receive(Message(Member("a"), "fund", souk=e.souk))
    assert e.rows("decisions")[str(seq)]["applied"] == 0
    assert not e.rows("tool_journal")
    assert not ledger(e)["accounts"]
    assert not [
        x
        for x in e.store.events(e.souk)
        if x["kind"] in {"ActionError", "ProgramError"}
    ]
    monkeypatch.setattr(e.sandbox, "run", run)
    e.deliver()
    e.deliver()
    assert e.rows("decisions")[str(seq)]["applied"] == 1
    assert ledger(e)["accounts"] == {"a": 100}
    assert len(list(e.completed("credits.grant"))) == 1
    assert e.replay() == e.store.view(e.souk)
    monkeypatch.setattr(e.sandbox, "run", unavailable)
    denied = e.guarded(
        None, "credits.balance", dict(member="a"), call_id="agent", origin="agent"
    )
    assert denied["state"] == "denied"
    assert denied["reason"] == "sandbox unavailable"
    assert ledger(e)["accounts"] == {"a": 100}


def invoke(e, tool, **args):
    return e.guarded(
        None, "credits." + tool, args, call_id=str(len(e.rows("tool_journal")))
    )


def total(e):
    s = ledger(e)
    values = (
        list(s["accounts"].values())
        + list(s["pools"].values())
        + [v["amount"] for k in ("holds", "bonds") for v in s[k].values()]
    )
    assert all(n >= 0 for n in values)
    return sum(values)


def test_conservation_restart_and_exactly_once(engine):
    e = engine
    invoke(e, "grant", member="a", amount=100)
    result = e.guarded(
        None, "credits.hold", dict(member="a", amount=40), call_id="once"
    )
    assert (
        e.guarded(None, "credits.hold", dict(member="a", amount=40), call_id="once")
        == result
    )
    assert ledger(e)["accounts"]["a"] == 60
    invoke(e, "pay_hold", hold=result["result"]["hold"], split={"b": 30, "c": 10})
    assert total(e) == 100
    held = invoke(e, "hold", member="b", amount=20)["result"]["hold"]
    invoke(e, "release_hold", hold=held)
    invoke(e, "open_pool", name="week")
    invoke(e, "fund", pool="week", member="a", amount=50)
    invoke(e, "pay", pool="week", payouts={"b": 40})
    assert total(e) == 100
    before = ledger(e)
    path = e.store.db.execute("PRAGMA database_list").fetchone()[2]
    restarted = Engine(Store(path), e.souk, sandbox=e.sandbox)
    assert ledger(restarted) == before
    assert (
        restarted.guarded(
            None, "credits.hold", dict(member="a", amount=40), call_id="once"
        )
        == result
    )
    assert ledger(restarted) == before
    assert restarted.replay() == restarted.store.view(e.souk)
    restarted.store.db.close()
    assert invoke(e, "balance", member="b")["result"] == {"balance": 70}


def test_failures_apply_nothing(engine):
    e = engine
    invoke(e, "grant", member="a", amount=10)
    invoke(e, "open_pool", name="p")
    held = invoke(e, "hold", member="a", amount=5)["result"]["hold"]
    for name, args in [
        ("hold", dict(member="a", amount=6)),
        ("bond", dict(member="a", amount=6)),
        ("fund", dict(member="a", pool="p", amount=6)),
        ("pay", dict(pool="p", payouts={"b": 1})),
        ("pay_hold", dict(hold=held, split={"b": 4})),
        ("pay_hold", dict(hold=held, split={"b": 5, "stranger": 0})),
        ("grant", dict(member="a", amount=-1)),
        ("grant", dict(member="a", amount=True)),
    ]:
        before = ledger(e)
        result = invoke(e, name, **args)
        if args.get("amount") is True:
            assert result["state"] == "denied"
            assert result["reason"] == dict(
                code="invalid_tool_arguments", path="$.amount", expected="integer"
            )
        else:
            assert result["state"] == "failed"
        assert ledger(e) == before
        assert total(e) == 10
    invoke(e, "release_hold", hold=held)
    before = ledger(e)
    assert invoke(e, "pay_hold", hold=held, split={"b": 5})["state"] == "failed"
    assert ledger(e) == before


def test_chain_slash_caps_and_unrelated_bonds(engine):
    e = engine
    for person in ("a", "b", "c"):
        invoke(e, "grant", member=person, amount=100)
    own = invoke(e, "bond", member="a", amount=20)["result"]["bond"]
    unrelated = invoke(e, "bond", member="b", amount=10)["result"]["bond"]
    voucher = invoke(e, "bond", member="b", amount=30, vouch_for="a")["result"]["bond"]
    invoke(e, "bond", member="c", amount=40, vouch_for="b")
    invoke(e, "bond", member="a", amount=5, vouch_for="c")
    invoke(e, "slash", offender="a", to="d", chain=True, amount=35)
    state = ledger(e)
    assert state["bonds"][own]["amount"] == 0
    assert state["bonds"][voucher]["amount"] == 20
    assert state["bonds"][unrelated]["amount"] == 10
    assert state["accounts"]["d"] == 35
    assert total(e) == 300
    invoke(e, "slash", offender="a", to="d", chain=False)
    assert ledger(e)["accounts"]["d"] == 35
    invoke(e, "slash", offender="a", to="d", chain=True)
    assert ledger(e)["accounts"]["d"] == 95
    assert total(e) == 300


def test_partial_hold_and_keyed_bond_payments_conserve_credits(engine):
    e = engine
    invoke(e, "grant", member="a", amount=1200)
    held = invoke(e, "hold", member="a", amount=900)["result"]["hold"]
    bonds = [
        invoke(e, "bond", member="a", amount=150, key=key)["result"]["bond"]
        for key in ("question:1", "question:2")
    ]
    invoke(e, "pay_hold", hold=held, amount=180, split={"b": 60, "c": 60, "d": 60})
    assert ledger(e)["holds"][held]["amount"] == 720
    for amount, split in ((721, {"b": 721}), (180, {"b": 181})):
        before = ledger(e)
        assert (
            invoke(e, "pay_hold", hold=held, amount=amount, split=split)["state"]
            == "failed"
        )
        assert ledger(e) == before
    invoke(e, "release_hold", hold=held)
    invoke(e, "pay_bond", bond=bonds[0], split={"b": 50, "c": 50, "d": 50})
    before = ledger(e)
    assert invoke(e, "pay_bond", bond=bonds[0], split={"a": 150})["state"] == "failed"
    assert ledger(e) == before
    assert before["bonds"][bonds[1]]["amount"] == 150
    assert (
        invoke(e, "bond", member="a", amount=150, key="question:1")["result"]["bond"]
        == bonds[0]
    )
    assert ledger(e) == before
    assert total(e) == 1200


def test_only_a_vouch_nobody_took_up_is_released_and_only_once(engine):
    e = engine
    invoke(e, "grant", member="a", amount=1000)
    e.store.db.execute(
        "INSERT INTO persons (id, email) VALUES ('signed', 'signed@example.com')"
    )

    def bond(**args):
        return invoke(e, "bond", member="a", amount=100, **args)["result"]["bond"]

    # A plain bond and a joined member's stay.
    for held in (bond(), bond(vouch_for="b")):
        assert not invoke(e, "release_bond", bond=held)["result"]["released"]
    assert ledger(e)["accounts"]["a"] == 800
    # An account that never accepted is treated as no account, so the release can't tell
    # the inviter whether the address has one.
    signed = invoke(e, "release_bond", bond=bond(vouch_for="Signed@Example.com"))
    assert signed["result"]["released"]
    assert ledger(e)["accounts"]["a"] == 800
    unclaimed = bond(vouch_for="new@example.com", key="vouch:new")
    released = invoke(e, "release_bond", bond=unclaimed)["result"]
    assert (released["released"], released["owner"]) == (True, "a")
    assert ledger(e)["accounts"]["a"] == 800
    before = ledger(e)
    assert not invoke(e, "release_bond", bond=unclaimed)["result"]["released"]
    assert ledger(e) == before and total(e) == 1000
    assert (
        invoke(e, "bond", member="a", amount=100, key="vouch:new")["result"]["bond"]
        != unclaimed
    )
    assert ledger(e)["accounts"]["a"] == 700


def test_an_exit_takes_the_balance_out_and_what_settles_later_follows(engine):
    e = engine
    invoke(e, "grant", member="a", amount=100)
    held = invoke(e, "hold", member="a", amount=30)["result"]["hold"]
    bonded = invoke(e, "bond", member="a", amount=20)["result"]["bond"]
    assert invoke(e, "exit", member="a")["result"]["amount"] == 50
    assert member_account(e, "a") | dict(holds={}, bonds={}) == dict(
        balance=0, withdrawn=50, holds={}, bonds={}
    )
    # Nothing can take from an account that has left, and what reaches it goes out.
    invoke(e, "open_pool", name="p")
    refused = invoke(e, "fund", pool="p", member="a", amount=1)
    assert refused["result"]["error"] == "insufficient funds"
    invoke(e, "release_hold", hold=held)
    invoke(e, "pay_bond", bond=bonded, split={"a": 20})
    assert member_account(e, "a")["withdrawn"] == 100
    assert ledger(e)["accounts"]["a"] == 0 and total(e) == 100
    assert invoke(e, "exit", member="a")["result"]["amount"] == 0
    assert "withdrawn" not in member_account(e, "b")


def test_souks_are_isolated(engine):
    invoke(engine, "grant", member="a", amount=10)
    other = Engine(engine.store, "other", sandbox=engine.sandbox)
    assert ledger(other) == dict(accounts={}, pools={}, holds={}, bonds={})


@pytest.mark.parametrize("top_level", [False, True])
@pytest.mark.parametrize(
    "tool", ["pay_hold", "release_hold", "pay_bond", "pay", "fund"]
)
def test_funds_remain_bound_to_creating_thread(engine, top_level, tool):
    e = engine
    invoke(e, "grant", member="a", amount=200)
    old = None if top_level else e.open_thread(["a", "b"])

    def call(thread, tool_name, **args):
        return e.guarded(
            thread,
            "credits." + tool_name,
            args,
            call_id=str(len(e.rows("tool_journal"))),
        )

    if tool in {"pay", "fund"}:
        call(old, "open_pool", name="pool")
        call(old, "fund", pool="pool", member="a", amount=100)
        args = dict(
            pool="pool",
            **(
                dict(payouts={"b": 100})
                if tool == "pay"
                else dict(member="a", amount=100)
            ),
        )
    else:
        kind = "bond" if tool == "pay_bond" else "hold"
        key = call(old, kind, member="a", amount=100)["result"][kind]
        args = {kind: key}
        if tool != "release_hold":
            args["split"] = {"b": 100}
    e.install(PLAIN + "\n# new revision")
    new = e.open_thread(["a", "b"])
    before = ledger(e)
    for attacker in [new] if top_level else [None, new]:
        result = call(attacker, tool, **args)
        assert result["state"] == "failed"
        assert "different thread" in result["result"]["error"]
        assert ledger(e) == before
    assert call(old, tool, **args)["state"] == "done"
    assert e.replay() == e.store.view(e.souk)


def test_a_later_revision_cannot_call_into_an_older_thread(tmp_path):
    from test_host import BASE, engine, message

    e = engine(tmp_path, BASE)
    thread = e.open_thread(["alice"])
    e.install(
        BASE.replace(
            "return []",
            f'return [call("reply", thread="{thread}", member="alice", text="x")]'
            " if isinstance(e, Message) else []",
        )
    )
    message(e, None, "go")
    errors = [x for x in e.store.events(e.souk) if x["kind"] == "ActionError"]
    assert "another program revision" in errors[-1]["payload"]["error"]
    e.store.db.close()


def test_a_stake_under_notice_counts_until_released_and_conserves_credits(tmp_path):
    now = [1000]
    e = Engine(
        Store(tmp_path / "notice.sqlite"),
        "notice",
        sandbox=Sandbox(local_unconfined=True),
        clock=lambda: now[0],
    )
    e.install(PLAIN)
    for name in ("a", "b", "c"):
        e.receive(Joined(Member(name), souk=e.souk))
    invoke(e, "grant", member="a", amount=300)
    on_b = invoke(e, "bond", member="a", amount=100, vouch_for="b")["result"]["bond"]
    on_c = invoke(e, "bond", member="a", amount=100, vouch_for="c")["result"]["bond"]
    assert invoke(e, "unstake", bond=on_b, until=999)["state"] == "failed"
    gave = invoke(e, "unstake", bond=on_b, until=2000, pins=["week"])["result"]
    assert (gave["until"], gave["amount"]) == (2000, 100)
    assert invoke(e, "unstake", bond=on_b, until=3000)["state"] == "failed"
    # Under notice the stake still counts for b and is still there to lose.
    snapshot = e.store.view(e.souk)
    assert Souk(snapshot).vouches == {"b": {"a": 100}, "c": {"a": 100}}
    assert snapshot["bonds"][on_b]["pins"] == ["week"]
    assert not invoke(e, "release_bond", bond=on_b)["result"]["released"]
    assert ledger(e)["accounts"]["a"] == 100 and total(e) == 300
    now[0] = 2000
    released = invoke(e, "release_bond", bond=on_b)["result"]
    assert (released["released"], released["amount"]) == (True, 100)
    assert not invoke(e, "release_bond", bond=on_b)["result"]["released"]
    assert ledger(e)["accounts"]["a"] == 200 and total(e) == 300
    # A stake under notice is still forfeited whole, once.
    invoke(e, "unstake", bond=on_c, until=5000)
    took = invoke(e, "forfeit", bond=on_c, to="b", reason="second account of c")
    assert took["result"]["amount"] == 100
    assert invoke(e, "forfeit", bond=on_c, to="b")["state"] == "failed"
    now[0] = 6000
    assert not invoke(e, "release_bond", bond=on_c)["result"]["released"]
    assert ledger(e)["accounts"] == {"a": 200, "b": 100} and total(e) == 300
    assert e.replay() == e.store.view(e.souk)
    e.store.db.close()
