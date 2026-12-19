"""Per-Souk credits, folded solely from completed host tool journal deltas."""

# What a member took out with credits.exit sits in this account. No tool takes it as a
# member, so nothing here can move it again.
EXITED = "exited:"


def releasable(bond, now, still_open=()):
    """Whether a stake under notice (``credits.unstake``) may go back to its owner: its
    notice has run, and none of the work open when notice was given (its ``pins``) is still
    open. Until then it still counts and can still be lost."""
    return (
        bond.get("leaving_at") is not None
        and now >= bond["leaving_at"]
        and not set(bond.get("pins") or ()) & set(still_open)
    )


def unstake(s, sponsor, person, until, pins=()):
    """A program's calls giving notice on every live stake ``sponsor`` has on ``person``."""
    from souk import call

    return [
        call("credits.unstake", bond=k, until=until, pins=list(pins))
        for k, b in sorted(s.snapshot.get("bonds", {}).items())
        if b["owner"] == sponsor
        and b.get("vouch_for") == person
        and b["amount"] > 0
        and b.get("leaving_at") is None
    ]


def release_due(s, bond, now, still_open=(), retry=86400):
    """What a timer named after a stake under notice does: release it once ``releasable``,
    else look again ``retry`` seconds later. Nothing for a stake already gone."""
    from souk import call, set_timer

    b = s.snapshot.get("bonds", {}).get(bond)
    if not b or b["amount"] <= 0:
        return []
    if releasable(b, now, still_open):
        return [call("credits.release_bond", bond=bond)]
    return [set_timer(at=now + retry, name="unstake:" + bond)]


def exit_call(e):
    """credits.exit for a member's top-level kind="exit" message, or for their leaving the
    Souk (Left): either way their spendable balance leaves it. [] for any other event."""
    from souk import Left, Message, call

    if isinstance(e, Left):
        return [call("credits.exit", member=e.member.person)]
    if isinstance(e, Message) and e.kind == "exit" and e.thread is None:
        return [call("credits.exit", member=e.sender.person)]
    return []


def exit_reply(e, held):
    """The reply to a done credits.exit, then ``held``, what still settles by the program's
    rules. The host drops it for someone who has left."""
    from souk import reply

    n = e.result["amount"]
    took = f"You took out {n} credits" if n else "You had no credits here to take out"
    return reply(
        e.args["member"],
        f"{took}; you're still a member. To leave this Souk, use souk_leave. {held}",
    )


def pool_balance(t):
    """What thread ``t``'s pool, named by its ``title``, holds after its funds, forfeits into
    it and payments."""
    return sum(
        r["delta"]["pools"].get(t.data["title"], 0)
        for tool in ("credits.fund", "credits.forfeit", "credits.pay")
        for r in t.tool_results(tool)
    )


def funders(t):
    """What each account put into thread ``t``'s pool."""
    put_in = {}
    for r in t.tool_results("credits.fund"):
        for person, change in r["delta"]["accounts"].items():
            put_in[person] = put_in.get(person, 0) - change
    return put_in


def invite_bonds(s, person):
    """The live bonds vouching for a person, or for an invitee who hasn't joined: {bond: bond}."""
    return {
        k: b
        for k, b in s.snapshot.get("bonds", {}).items()
        if b.get("vouch_for") == person and b["amount"] > 0
    }


def return_bond(s, bond, b, joined=False):
    """A vouching bond back to its owner: paid back once its invitee joined (``joined`` says so
    for one who has left since), or released if they never did."""
    from souk import call

    if joined or s.member(b["vouch_for"]):
        return [call("credits.pay_bond", bond=bond, split={b["owner"]: b["amount"]})]
    return [call("credits.release_bond", bond=bond)]


# An owed queue: settlements a program computed but a standing pool pays later, oldest first.
# Each is a resident `owed` record {key, url, at, payouts, paid, failed, issued}; a payment's
# ToolDone finds its settlement by cause. One whose payment failed is skipped by later funds.


def owed_unpaid(s):
    """Owed settlements, oldest first."""
    rows = s.resident_fields("kind", "key", "paid")
    keys = [r["key"] for r in rows if r.get("kind") == "owed" and not r["paid"]]
    return sorted((s.resident(f"owed:{k}") for k in keys), key=lambda o: o["at"])


def owed_payable(s, but=None):
    """Unpaid settlements not yet issued and never failed, oldest first. One in flight, whose
    payment or approval card is pending, is left alone, so it is never issued twice."""
    return [
        o
        for o in owed_unpaid(s)
        if not o["failed"] and not o["issued"] and o["key"] != but
    ]


def owed_in_flight(s):
    """The settlement whose payment or card is pending; at most one at a time."""
    return [o for o in owed_unpaid(s) if o["issued"] and not o["failed"]]


def owed_covers(s, pool, owed):
    t = s.thread_for(pool)
    return t is not None and pool_balance(t) >= sum(owed["payouts"].values())


def owed_pay(e, s, pool, owed):
    """Pay an owed settlement from the pool, in the pool's thread."""
    from souk import call, store

    owed = dict(owed, issued=e.id)
    return [
        store(owed, resident=True, key=f"owed:{owed['key']}"),
        call(
            "credits.pay",
            thread=s.thread_for(pool).id,
            pool=pool,
            payouts=owed["payouts"],
            returned={},
        ),
    ]


def owed_paid(e, s, pool, leads):
    """A pool payment finished: mark its settlement paid, or failed and tell the leads, and
    pay the next one the pool covers."""
    from souk import post, reply, store

    owed = next(o for o in owed_unpaid(s) if o["issued"] == e.cause)
    if e.state != "done":
        return [
            store(dict(owed, failed=True), resident=True, key=f"owed:{owed['key']}"),
            *[
                reply(
                    lead,
                    f"Rewards for {owed['url']} weren't paid ({e.state}): {e.result}. "
                    "Later funds skip them.",
                )
                for lead in leads
            ],
        ]
    names = ", ".join(f"{s.name(p)}: {n}" for p, n in sorted(owed["payouts"].items()))
    rest = owed_payable(s, but=owed["key"])
    return [
        store(dict(owed, paid=True), resident=True, key=f"owed:{owed['key']}"),
        post(e.thread, f"Paid for {owed['url']}'s reading: {names}."),
        *(
            owed_pay(e, s, pool, rest[0])
            if rest and owed_covers(s, pool, rest[0])
            else []
        ),
    ]


def owed_refused(e, s, pool, leads):
    """The leads refused the in-flight payment's card, or it lapsed: it failed, like a payment
    that didn't complete, and the next one the pool covers is paid."""
    from souk import reply, store

    flying = owed_in_flight(s)
    if not flying:
        return []
    owed = flying[0]
    rest = owed_payable(s, but=owed["key"])
    covered = rest and owed_covers(s, pool, rest[0])
    return [
        store(dict(owed, failed=True), resident=True, key=f"owed:{owed['key']}"),
        *[
            reply(
                lead,
                f"Rewards for {owed['url']} weren't paid: the leads refused them. "
                "Later funds skip them.",
            )
            for lead in leads
        ],
        *(owed_pay(e, s, pool, rest[0]) if covered else []),
    ]


def owed_funded(e, s, pool, leads):
    """A fund reached the pool: report each failed settlement it skips, and pay the oldest
    payable one it covers."""
    from souk import reply

    waiting = [] if owed_in_flight(s) else owed_payable(s)
    skipped = [
        reply(lead, f"Skipped: rewards for {o['url']}, whose payment failed before.")
        for o in owed_unpaid(s)
        if o["failed"]
        for lead in leads
    ]
    covered = waiting and owed_covers(s, pool, waiting[0])
    return skipped + (owed_pay(e, s, pool, waiting[0]) if covered else [])


def ledger(engine):
    state = dict(accounts={}, pools={}, holds={}, bonds={})
    # Rebinding changes metadata, so fold completed deltas in commit order.
    for row in engine.completed("credits."):
        for kind, entries in row["result"].get("delta", {}).items():
            for key, value in entries.items():
                if kind in {"accounts", "pools"}:
                    state[kind][key] = state[kind].get(key, 0) + value
                else:
                    old = state[kind].get(key, dict(value, amount=0))
                    state[kind][key] = dict(
                        old, **(value | {"amount": old["amount"] + value["amount"]})
                    )
    return state


def member_account(engine, member, state=None):
    state = ledger(engine) if state is None else state
    exited = state["accounts"].get(EXITED + member)
    # Other members' credits locked on this member: theirs, not this member's to spend.
    staked = sum(
        b["amount"]
        for b in state["bonds"].values()
        if b.get("vouch_for") == member and b["amount"] > 0
    )
    return dict(
        balance=state["accounts"].get(member, 0),
        **({} if exited is None else dict(withdrawn=exited)),
        **(dict(staked_on_you=staked) if staked else {}),
        **{
            # A vouch bond's key and vouch_for hold the invitee's email until they join. An
            # inviter who named a person ID was never given it, so only a member ID shows.
            kind: {
                key: {
                    k: v
                    for k, v in row.items()
                    if k != "key" and (k != "vouch_for" or v in engine.rows("members"))
                }
                for key, row in state[kind].items()
                if row["owner"] == member
            }
            for kind in ("holds", "bonds")
        },
    )


class _CreditsOp:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = ledger(ctx.engine)
        self.delta = dict(accounts={}, pools={}, holds={}, bonds={})
        self.result = dict(delta=self.delta)

    def amount(self, value):
        if type(value) is not int or value < 0:
            raise ValueError("amount must be a non-negative integer")
        return value

    def member(self, value):
        # Someone who left is still owed what their holds and bonds settle to them.
        if not isinstance(value, str) or (
            value not in self.ctx.engine.rows("members")
            and value not in self.ctx.engine.ever_members()
        ):
            raise ValueError("unknown member")
        return value

    def move(self, kind, key, change):
        # Credits reaching a member who exited leave the Souk with them.
        if kind == "accounts" and change > 0 and EXITED + key in self.state["accounts"]:
            key = EXITED + key
        balance = self.state[kind].get(key, 0) + self.delta[kind].get(key, 0) + change
        if balance < 0:
            raise ValueError("insufficient funds")
        self.delta[kind][key] = self.delta[kind].get(key, 0) + change

    def pay(self, payouts):
        if not isinstance(payouts, dict):
            raise ValueError("invalid payouts")
        for person, units in payouts.items():
            self.move("accounts", self.member(person), self.amount(units))
        return sum(payouts.values())

    def same_thread(self, kind, key):
        for row in self.ctx.engine.completed("credits."):
            if key in row["result"].get("delta", {}).get(kind, {}):
                if row["thread"] != self.ctx.thread:
                    raise ValueError("funds belong to a different thread")
                return
        raise ValueError("missing funds' creating journal row")

    def withdraw_invite(self, bond):
        """Withdraw the invite a vouch bond stands on, unless it was taken up; whether it was.
        The invite goes with its bond, or a late sign-in would join with nothing at risk."""
        target = bond.get("vouch_for") or ""
        email = target.strip().lower()
        # Taken up means joined: an account that hasn't accepted the invite is no different
        # from no account, so the inviter can't learn which one it was.
        person = self.ctx.engine.store.db.execute(
            "SELECT id FROM persons WHERE email=?", (email,)
        ).fetchone()
        members = self.ctx.engine.rows("members")
        if target in members or (person and person["id"] in members):
            return False
        self.ctx.engine.scoped.execute(
            "DELETE FROM invites WHERE souk=? AND email=?", (email,)
        )
        return True

    def pool(self, key):
        if not isinstance(key, str) or key not in self.state["pools"]:
            raise ValueError("unknown pool")
        self.same_thread("pools", key)
        return key

    def hold_or_bond(self, name, args):
        owner, units = self.member(args["member"]), self.amount(args["amount"])
        key = args.get("key") if name == "bond" else None
        if key is not None:
            if not isinstance(key, str) or not key:
                raise ValueError("invalid bond key")
            for bond_id, bond in self.state["bonds"].items():
                if bond["owner"] == owner and bond.get("key") == key:
                    return dict(self.result, bond=bond_id)
        self.move("accounts", owner, -units)
        entry = dict(owner=owner, amount=units)
        if name == "bond":
            target = args.get("vouch_for")
            if target is not None and (not isinstance(target, str) or not target):
                raise ValueError("invalid vouch target")
            entry["vouch_for"] = target
            if key is not None:
                entry["key"] = key
        self.delta[name + "s"][self.ctx.call_id] = entry
        self.result[name] = self.ctx.call_id
        return self.result

    def settle_escrow(self, name, args):
        kind = "bonds" if name == "pay_bond" else "holds"
        key = args["bond" if name == "pay_bond" else "hold"]
        self.same_thread(kind, key)
        hold = self.state[kind][key]
        units = (
            self.amount(args.get("amount", hold["amount"]))
            if name == "pay_hold"
            else hold["amount"]
        )
        if units > hold["amount"]:
            raise ValueError("payment exceeds escrow")
        if hold["amount"] <= 0:
            raise ValueError("hold already consumed")
        if name == "release_hold":
            self.move("accounts", hold["owner"], hold["amount"])
        elif self.pay(args["split"]) != units:
            raise ValueError("split must equal hold")
        self.delta[kind][key] = dict(hold, amount=-units)
        return self.result

    def release_bond(self, args):
        key = args["bond"]
        self.same_thread("bonds", key)
        bond = self.state["bonds"][key]
        if bond.get("leaving_at") is not None:
            # A stake under notice goes back once its notice has run, never earlier.
            if bond["amount"] <= 0 or self.ctx.at < bond["leaving_at"]:
                return dict(self.result, released=False)
        elif (
            not bond["vouch_for"]
            or bond["amount"] <= 0
            or not self.withdraw_invite(bond)
        ):
            return dict(self.result, released=False)
        self.move("accounts", bond["owner"], bond["amount"])
        # Without its key, inviting them again posts a new bond rather than reusing this one.
        self.delta["bonds"][key] = dict(bond, amount=-bond["amount"], key=None)
        self.result.update(released=True, owner=bond["owner"], amount=bond["amount"])
        return self.result

    def slash(self, name, args):
        offender, recipient = self.member(args["offender"]), self.member(args["to"])
        if type(args["chain"]) is not bool:
            raise ValueError("chain must be boolean")
        remaining = (
            self.amount(args["amount"])
            if "amount" in args
            else sum(b["amount"] for b in self.state["bonds"].values())
        )
        selected = [
            key
            for key, b in sorted(self.state["bonds"].items())
            if b["owner"] == offender
        ]
        people = {offender}
        if args["chain"]:
            while True:
                upstream = [
                    key
                    for key, b in sorted(self.state["bonds"].items())
                    if b["vouch_for"] in people and key not in selected
                ]
                if not upstream:
                    break
                selected.extend(upstream)
                people.update(self.state["bonds"][key]["owner"] for key in upstream)
        vouch = args.get("vouch")
        if vouch is not None:
            if args["chain"]:
                raise ValueError("direct vouch cannot combine with chain")
            voucher = self.member(vouch["member"])
            liability = self.amount(vouch["amount"])
            destination = vouch["pool"]
            if not isinstance(destination, str) or not destination:
                raise ValueError("invalid pool")
        inventory = {}
        for key in selected:
            bond = self.state["bonds"][key]
            units = min(remaining, bond["amount"])
            # A bond's key is an idempotency token, not something an approver needs.
            inventory[key] = {k: v for k, v in bond.items() if k != "key"} | dict(
                amount=units
            )
            remaining -= units
        if vouch is not None:
            for key, bond in inventory.items():
                bond["to"] = recipient
                bond["balance"] = self.state["bonds"][key]["amount"]
            for key, bond in sorted(self.state["bonds"].items()):
                if (
                    key not in inventory
                    and bond["owner"] == voucher
                    and bond["vouch_for"] == offender
                ):
                    units = min(liability, bond["amount"])
                    inventory[key] = {
                        k: v for k, v in bond.items() if k != "key"
                    } | dict(amount=units, balance=bond["amount"], pool=destination)
                    liability -= units
        if name == "slash_inventory":
            return dict(self.result, inventory=inventory)
        if "inventory" in args and args["inventory"] != inventory:
            raise ValueError("bonds changed since approval; request a new inventory")
        total = sum(b["amount"] for b in inventory.values())
        for key, bond in inventory.items():
            self.delta["bonds"][key] = dict(
                self.state["bonds"][key], amount=-bond["amount"]
            )
            if "pool" in bond:
                self.move("pools", bond["pool"], bond["amount"])
        self.move(
            "accounts",
            recipient,
            sum(b["amount"] for b in inventory.values() if "pool" not in b),
        )
        self.result["amount"] = total
        return self.result


def execute(name, args, ctx):
    op = _CreditsOp(ctx)
    if name == "balance":
        return dict(balance=op.state["accounts"].get(op.member(args["member"]), 0))
    if name == "open_pool":
        key = args["name"]
        if not isinstance(key, str) or not key or key in op.state["pools"]:
            raise ValueError("invalid or existing pool")
        op.delta["pools"][key] = 0
    elif name == "grant":
        op.move("accounts", op.member(args["member"]), op.amount(args["amount"]))
    elif name == "exit":
        person = op.member(args["member"])
        units = op.state["accounts"].get(person, 0)
        op.move("accounts", person, -units)
        op.move("accounts", EXITED + person, units)
        op.result["amount"] = units
    elif name == "fund":
        units = op.amount(args["amount"])
        op.move("accounts", op.member(args["member"]), -units)
        op.move("pools", op.pool(args["pool"]), units)
    elif name in {"hold", "bond"}:
        return op.hold_or_bond(name, args)
    elif name in {"release_hold", "pay_hold", "pay_bond"}:
        return op.settle_escrow(name, args)
    elif name == "unstake":
        key = args["bond"]
        op.same_thread("bonds", key)
        bond = op.state["bonds"][key]
        until, pins = args["until"], args.get("pins", [])
        if type(until) is not int or until < ctx.at:
            raise ValueError("until is a whole Unix time no earlier than now")
        if not isinstance(pins, list) or not all(isinstance(p, str) for p in pins):
            raise ValueError("pins is a list of names")
        if bond["amount"] <= 0 or bond.get("leaving_at") is not None:
            raise ValueError("bond already consumed or leaving")
        # Nothing moves: the stake still counts and can still be lost until released.
        op.delta["bonds"][key] = dict(bond, amount=0, leaving_at=until, pins=pins)
        op.result.update(until=until, owner=bond["owner"], amount=bond["amount"])
    elif name == "release_bond":
        return op.release_bond(args)
    elif name == "bind_vouch":
        person = op.member(args["member"])
        referred_by = ctx.engine.rows("members").get(person, {}).get("referred_by")
        row = ctx.engine.store.db.execute(
            "SELECT email FROM persons WHERE id=?", (person,)
        ).fetchone()
        if row and referred_by:
            for key, bond in op.state["bonds"].items():
                if (
                    bond["owner"] == referred_by
                    and (bond["vouch_for"] or "").strip().lower() == row["email"]
                ):
                    op.delta["bonds"][key] = dict(bond, amount=0, vouch_for=person)
    elif name == "forfeit":
        # One named bond, slashed whole to a member (`to`) from any thread, or into a pool
        # (`pool`) from the pool's own thread.
        key = args["bond"]
        if ("to" in args) == ("pool" in args):
            raise ValueError("a forfeit names to or pool")
        into = ("pools", op.pool(args["pool"])) if "pool" in args else None
        into = into or ("accounts", op.member(args["to"]))
        bond = op.state["bonds"].get(key)
        if bond is None or bond["amount"] <= 0:
            raise ValueError("bond already consumed")
        op.move(*into, bond["amount"])
        op.delta["bonds"][key] = dict(bond, amount=-bond["amount"])
        if bond.get("vouch_for"):
            op.withdraw_invite(bond)
        op.result["amount"] = bond["amount"]
    elif name == "pay":
        paid = op.pay(args["payouts"]) + op.pay(args.get("returned", {}))
        op.move("pools", op.pool(args["pool"]), -paid)
    elif name in {"slash", "slash_inventory"}:
        return op.slash(name, args)
    else:
        raise ValueError("unknown credits tool")
    return op.result


_TEXT = {"type": "string"}
_INT = {"type": "integer"}
_AMOUNTS = {"type": "object", "additionalProperties": _INT}
_FIELDS = dict(
    member=_TEXT | {"description": "A member's person ID."},
    amount=_INT | {"description": "Whole credits."},
    pool=_TEXT | {"description": "The pool's name."},
    name=_TEXT,
    hold=_TEXT,
    bond=_TEXT,
    split=_AMOUNTS,
    payouts=_AMOUNTS | {"description": "{person ID: whole credits} to pay."},
    returned=_AMOUNTS
    | {"description": "{person ID: whole credits} going back to who funded the pool."},
    offender=_TEXT,
    to=_TEXT,
    until=_INT | {"description": "Unix seconds when the notice ends."},
    pins={
        "type": "array",
        "items": _TEXT,
        "description": "Work open now that keeps the stake until it settles.",
    },
    reason=_TEXT,
    chain={"type": "boolean"},
    key={"type": ["string", "null"]},
    vouch_for={"type": ["string", "null"]},
    roles={"type": "array", "items": _TEXT},
    vouch={
        "type": ["object", "null"],
        "properties": dict(member=_TEXT, amount=_INT, pool=_TEXT),
        "required": ["member", "amount", "pool"],
    },
    inventory={
        "type": "object",
        "additionalProperties": {
            "type": "object",
            "properties": dict(
                owner=_TEXT,
                amount=_INT,
                vouch_for={"type": ["string", "null"]},
                balance=_INT,
                to=_TEXT,
                pool=_TEXT,
            ),
            "required": ["owner", "amount"],
        },
    },
)
_OPTIONAL = {
    "pay": ["returned"],
    "pay_hold": ["amount"],
    "bond": ["key", "vouch_for", "roles"],
    "slash": ["amount", "vouch", "inventory"],
    "slash_inventory": ["amount", "vouch"],
    "unstake": ["pins"],
    "forfeit": ["to", "pool", "reason"],
}
_TOOLS = {
    "grant": (["member", "amount"], "Add new credits to a member's account."),
    "fund": (
        ["pool", "member", "amount"],
        "Move credits from a member's account into a pool.",
    ),
    "open_pool": (["name"], "Create an empty pool with this name."),
    "hold": (
        ["member", "amount"],
        "Hold credits from a member's account until paid or released.",
    ),
    "release_hold": (["hold"], "Return a hold's credits to its owner."),
    "pay_hold": (
        ["hold", "split"],
        "Pay a hold out as split, {person ID: credits}; with amount, pay only that and keep the rest held.",
    ),
    "pay_bond": (
        ["bond", "split"],
        "Pay one bond out in full as split, {person ID: credits}.",
    ),
    "release_bond": (["bond"], "Return a bond's credits to its owner."),
    "unstake": (
        ["bond", "until"],
        "Give notice on a bond: it stays locked, counted and slashable until released.",
    ),
    "forfeit": (
        ["bond"],
        "Take one bond whole and pay it to `to`, or into `pool` from that pool's thread, "
        "with the reason the program's rule found.",
    ),
    "bond": (
        ["member", "amount"],
        "Stake credits from a member's account as a bond, optionally vouching for someone.",
    ),
    "bind_vouch": (
        ["member"],
        "Point bonds vouching for this member's email at the member who joined.",
    ),
    "exit": (["member"], "Withdraw a leaving member's whole balance."),
    "slash": (
        ["offender", "to", "chain"],
        "Take an offender's bonds, and with chain the bonds vouching for them, and pay them to `to`.",
    ),
    "slash_inventory": (
        ["offender", "to", "chain"],
        "List the bonds a slash with these arguments would take, moving nothing.",
    ),
    "pay": (
        ["pool", "payouts"],
        "Pay members from a pool: payouts is {person ID: whole credits}; returned names what goes back.",
    ),
    "balance": (["member"], "A member's spendable balance."),
}


def register(registry):
    from tools import Tool

    for name, (required, description) in _TOOLS.items():
        registry.register(
            Tool(
                "credits." + name,
                {
                    "type": "object",
                    "description": description,
                    "properties": {
                        k: _FIELDS[k] for k in required + _OPTIONAL.get(name, [])
                    },
                    "required": [
                        k for k in required if not (name == "pay" and k == "pool")
                    ],
                },
                lambda args, ctx, name=name: execute(name, args, ctx),
                internal=True,
                program_only=name == "grant",
                completed_required=("pool",) if name == "pay" else (),
                receipt_fields=("amount",) if name in {"slash", "forfeit"} else (),
                plain_errors=(
                    "insufficient funds",
                    "amount must be a non-negative integer",
                    "unknown member",
                ),
            )
        )


def check(source):
    """A Souk with a POOLS_SEEN_BY that isn't a literal tuple of its ROLES isn't created."""
    from sandbox import declared_roles, role_names

    problem = "POOLS_SEEN_BY must be a literal tuple of this Souk's ROLES"
    try:
        seen = role_names(source, "POOLS_SEEN_BY")
    except ValueError:
        raise ValueError(problem) from None
    if seen is not None and not set(seen) <= set(declared_roles(source)):
        raise ValueError(problem)


def member_view(engine, member):
    state = ledger(engine)
    rows = [
        dict(kind="Credits", thread=None, payload=member_account(engine, member, state))
    ]
    from sandbox import role_names

    # Pool balances go to holders of the roles the program's POOLS_SEEN_BY names; none
    # without it. Member accounts stay private.
    seen_by = role_names(engine.program()[1], "POOLS_SEEN_BY") or ()
    roles = engine.rows("members").get(member, {}).get("roles", ())
    if set(seen_by) & set(roles):
        rows.append(
            dict(kind="CreditsPools", thread=None, payload=dict(pools=state["pools"]))
        )
    return rows
