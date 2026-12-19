# Host credits

A program declaring `KITS = ("credits",)` registers `credits.*` for its Souk.
The revision includes and executes that kit source. All writes go through
`Engine.guarded`; programs choose authority in `before_tool`. `grant` is trusted
program/admin/test provisioning only, never an agent operation. Account holders
and payment recipients must be members; a vouch target may be a future invitee.

`grant(member, amount)`, `open_pool(name)`, `fund(pool, member, amount)`,
`hold(member, amount)`, `release_hold(hold)`, `pay_hold(hold, split, amount=None)`,
`bond(member, amount, vouch_for=None, key=None)`, `slash(offender, to, chain, amount=...)`,
`pay_bond(bond, split)`, `release_bond(bond)`, `unstake(bond, until, pins=[])`,
`forfeit(bond, to=None, pool=None, reason=None)`, `exit(member)` and `pay(pool, payouts, returned=None)` use nonnegative integer credits. Pools start empty.
`pay` moves `payouts` and `returned` out of the pool in one journal row; `returned` is the
same transfer named separately, so an approval card shows what goes back to whoever funded it.
Hold/bond IDs are the creating call ID, returned as `hold`/`bond` in the result.
A bond key is scoped to its owner and returns the existing bond without another
debit, even after consumption; insufficient funds do not claim the key. The check
and journal commit share the host transaction.
The host validates supplied argument types before `before_tool`, including every
integer payout/split value, and validates completed calls before approval or
execution. `pay.pool` is optional in the model schema so Bonus can fill it; it is
required in the completed call. A malformed call is denied with a field path and
expected type, without exposing its values or changing the ledger.
Holds are fully distributed or released by default. An explicit `pay_hold.amount`
pays only that amount and leaves the remainder held; the split must equal the
amount and cannot exceed the hold. `pay_bond` distributes exactly one identified
bond in full (including a refund to its owner), never another bond of the owner.
Consumed holds and bonds cannot pay again. Existing calls and journal deltas keep
their meaning; older pinned program/kit revisions keep the full-payment API.
`balance(member)` returns the spendable account balance and is read-only.
A member's `Credits` row shows their own bonds without `key` or `vouch_for`: both can name
an invitee's email, which an inviter who named a person ID was never given.

Slashing takes the offender's bonds first, then recursively the bonds vouching
for them when `chain=True`, without taking vouchers' unrelated bonds. Each bond
is visited once (including cycles), in journal ID order within each tier. Optional
`amount` caps the total harm compensation; omission consumes all eligible bonds.
`slash_inventory(offender, to, chain, amount=...)` reads that same traversal
without moving credits. Its `inventory` maps bond IDs to owner, amount and vouch
target. Passing this inventory to `slash(..., inventory=...)` requires an exact
match with the live selection before any delta is committed. Dining fills this
argument before arbiter approval. Calls omitting inventory retain their existing
semantics for pinned programs; completed deltas replay unchanged.
With `chain=False`, optional `vouch={member, amount, pool}` adds only that member's
bonds vouching directly for the offender, up to the specified total amount, paid
to the named pool (created if absent). Offender bonds still go to `to`. This mode's
inventory includes each loss, full bond balance and destination, so a change to
a partially slashed bond also invalidates approval. The same bond is never used
twice. Existing calls without this option and old journal deltas are unchanged.
These host semantics are separate from Mini and its economic/threat-model verdicts.

Each successful write result contains a `delta` for accounts, pools, holds and
bonds. `ledger(engine)` folds completed journal rows for that Souk only. Tools
validate and compute deltas without mutating anything; the host transaction
commits the journal result and ToolDone together, so there is no second mutable
ledger and rebuild/restart is exact. These internal tools write no `started`
reservation. A failed call applies no delta and is not retried, following the
host's `unknown` journal policy. No external effect runs during replay. Failed
validation changes no balances.

Compatibility: journal rows without a `delta` are not funding history.
Hold settlement, `pay_bond`, and pool `fund`/`pay` require the creating journal
row's thread (including `None` for top level). This reads existing history without
changing deltas or replay. Threads retain their pinned revision; existing pinned
kit versions are not rewritten. `slash` intentionally remains cross-thread and
revision-unbound so Dining incidents can slash top-level join and vouch bonds; a
revision's public notice is what protects members.

Member API: `souk_inbox` includes the caller's spendable balance and only holds
and bonds owned by that caller. Thread journal receipts omit ledger deltas and
other people's balances. This is a read projection over the persisted deltas.
Holders of the roles the program's `POOLS_SEEN_BY` tuple names (nobody without it;
a value that is not a literal tuple of its ROLES refuses creation and revision)
also receive `CreditsPools` with `payload.pools`, a mapping of
configured pool names to current balances. An absent pool is unconfigured; a
zero balance is configured but empty. This read-only diagnostic exposes no
member accounts and makes no grant or payment attempt. Existing journal formats
and replay remain unchanged; older pinned kit revisions retain their old views.

`credits.release_bond(bond)` returns a vouch bond nobody took up to its owner. Nothing
moves (`released` is false) for a bond with no `vouch_for`, one already consumed or
released, or one whose target has joined. An account that hasn't accepted the invite
counts as not taken up, the same as no account, so the release tells the inviter nothing
about which it was. A release clears the bond's key, so inviting that person again posts a
new bond, and deletes the invite, so a later accept can't join with nothing at risk.

`credits.unstake(bond, until, pins=[])` gives notice on a live bond and moves nothing.
- `until` is a Unix time no earlier than now.
- The bond row gains `leaving_at` and `pins`. Until release it stays in `s.vouches` and `s.stakes`, and slash and forfeit can still take it.
- A bond already under notice or consumed is refused.

`release_bond` returns a bond under notice to its owner once `leaving_at` has passed.
- Before then `released` is false.
- `pins`, the work that keeps the stake, is for the program to check.
- Programs import `souk_credits` for these helpers:
  - `releasable(bond, now, still_open)` says whether a stake under notice may go back;
  - `unstake(s, sponsor, person, until, pins)` builds the notice calls on every live stake the sponsor has on that person;
  - `release_due(s, bond, now, still_open, retry=86400)` is what an `unstake:<bond>` timer returns: the release, or the same timer again.
  - `pool_balance(t)` and `funders(t)` read what a thread's pool, named by its `title`, holds and what each account put in;
  - `invite_bonds(s, person)` lists the live bonds vouching for someone, and `return_bond(s, bond, b)` pays one back to its owner, or releases it if its invitee never joined.
- Like a vouch release, it clears the bond's key.
- Both tools need the bond's creating thread, as `release_bond` always has.

**Owed queue.** For a standing pool that pays settlements a program computed earlier,
`souk_credits` keeps them as resident `owed` records `{key, url, at, payouts, paid, failed,
issued}`. `owed_pay` pays one from the pool's thread, `owed_paid` handles its `credits.pay`
ToolDone (found by cause: paid, or failed and the leads told) and pays the next one the pool
covers, `owed_refused` fails the in-flight one whose approval card was refused or lapsed,
and `owed_funded`, on a fund into the pool, reports each failed one it skips and pays the
oldest payable one. `owed_payable` lists the unpaid ones never issued or failed, oldest first; `owed_in_flight`
is the one whose payment or card is pending, at most one at a time, so a fund never issues it
twice. The Growth
Souk's post rewards use it.

`credits.forfeit(bond, to=None, pool=None, reason=None)` takes one named bond whole and pays it to `to`, a member, from any thread as slash does, or into `pool` from that pool's thread. It names one of the two; `pool_balance` counts a forfeit into the pool, and `funders` does not count it as anyone's.
- It exists for a stake whose person the program's own rule has found to be a second account.
- `reason` goes on the approval card and in the journal.
- A consumed bond is refused.

`credits.exit(member)` takes the member's whole spendable balance out of the Souk and returns
it as `amount`. It goes to an `exited:<member>` account that no tool accepts as a member, so
no program, current or revised, can move it again, and the member's `Credits` row shows it as
`withdrawn`. From then on, credits that reach that member (a released hold, a payout, a
returned bond, a grant) go there too, so their open holds and bonds settle by the rules of the
thread that made them and the result still leaves. Nothing takes from an exited account,
because it stays at zero. This is the exit a program offers members who disagree with a
pending revision. It keeps them a member; leaving is the host's `souk_leave`, which delivers
`Left`, and the credit templates answer both the same way, as a custom Souk can:

```python
if exits := exit_call(e):  # a top-level kind="exit" message, or Left
    return exits
if isinstance(e, ToolDone) and e.tool == "credits.exit" and e.state == "done":
    return [exit_reply(e, "A hold you still have here settles by these rules.")]
```

`exit_reply` says "You took out N credits; you're still a member. To leave this Souk, use
souk_leave." (or that there was nothing to take out); the host drops it for someone who left.
Credits tools accept someone who left as a member, so what their holds and bonds settle to
them still lands in their `exited:` account. `return_bond(s, bond, b, joined=True)` pays an
invite stake back to its owner for an invitee who has left.

Exit releases no bond: a bond the program never returns stays locked, and a new revision
can still slash it. Older pinned kit revisions don't know `exited:` accounts and pay an exited
member into their ordinary account, which another `exit` takes out.

`credits.bind_vouch(member)` rebinds a vouch bond from the admitted person's email
only when its owner matches that member's `referred_by`. It records a zero-amount
metadata delta; deltas fold in event commit order. Dining invokes it at Joined.
Until bound, an email vouch target is not reached by person-ID slashing.
