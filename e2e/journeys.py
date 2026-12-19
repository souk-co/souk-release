#!/usr/bin/env python3
"""Participant journeys through the downloaded connector and Dev's test chain."""

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen
from uuid import uuid4

from eth_utils import keccak

if __package__ in {None, ""}:
    from client import Journey, require
else:
    from .client import Journey, require

# Dev test evidence: realistic participant content; the image is a generated seal photo.
SEAL = {
    "filename": "seal.png",
    "mime_type": "image/png",
    "data_base64": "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",
}
RESPONSES = {
    # The Amin may ask the buyer or vendor too; each answers plainly, which starts the next
    # inspection.
    "peptide-escrow": {
        "warehouse": {"value": "", "files": [SEAL]},
        "buyer": {"value": "Nothing to add; the order is as I placed it."},
        "vendor": {"value": "Nothing to add; the batch is the one in the order."},
    },
    "patch-my-box": {"owner": {"value": "accept"}},
    "dining-matching": {
        "seeker": {"value": "accept"},
        "companion": {"value": "accept"},
    },
    "bonus": {"owner": {"value": "approve"}},
}


def peptide(j):
    j.setup(
        "peptide-escrow",
        buyer="buyer",
        vendor="vendor",
        warehouse="warehouse",
        outsider=None,
    )
    for who in ("buyer", "vendor", "warehouse"):
        j.wallet(who)
    escrow, token = j.chain("PeptideEscrow")
    j.transact("buyer", token, "approve", escrow.address, 2_000_000)
    order = keccak(text=uuid4().hex)
    due = (
        int(j.rpc("owner", "eth_getBlockByNumber", "latest", False)["timestamp"], 16)
        + 86400
    )
    # The order commits to the lab whose certificate it will accept: here the
    # host serving the Dev stand-in, so the same journey works locally and on Dev.
    standard = {"lab_host": urlsplit(j.url).hostname, "purity": 98}
    j.transact(
        "buyer",
        escrow,
        "open",
        order,
        j.people["vendor"]["account"].address,
        2_000_000,
        due,
        keccak(text=json.dumps(standard, sort_keys=True, separators=(",", ":"))),
    )
    require(escrow.read("orders", order)["state"] == 1, "deposit not held")
    batch = f"BPC-{order.hex()[:8].upper()}"
    certificate = f"{j.url}/api/dev/peptide-coa/{batch}?order_id=0x{order.hex()}"
    j.send(
        "buyer",
        dict(
            certificate=certificate,
            order_id="0x" + order.hex(),
            vendor=j.people["vendor"]["person"],
            warehouse=j.people["warehouse"]["person"],
            amount=2_000_000,
            deadline=due,
            release_standard=standard,
            batch=batch,
        ),
    )
    thread = j.thread("buyer")
    marker = j.private("buyer", ["owner", "vendor", "warehouse"], thread)
    j.cli("outsider", "read", j.souk, thread, denied=True)
    evidence = (
        f"Warehouse inspection at {int(time.time())}, order 0x{order.hex()}, batch {batch}: "
        "vial label matches the order; seal intact, no puncture, leakage or damage. "
        "Photo of the intact seal attached (seal.png). "
        f"Certificate: {certificate}"
    )
    j.responses["warehouse"]["value"] = evidence
    j.send("warehouse", evidence, thread, files=[SEAL])
    j.wait(
        lambda: escrow.read("orders", order)["state"] in (2, 3),
        "escrow settlement",
        thread=thread,
    )
    effects = j.wait(
        lambda: [
            r
            for r in j.receipts("buyer", thread, {"escrow.release", "escrow.refund"})
            if r["state"] == "done"
        ],
        "public settlement receipt",
        thread=thread,
    )
    require(
        len(effects) == 1,
        "expected exactly one successful escrow journal effect; receipts missing or duplicate",
    )
    receipt = effects[0]["result"]
    require(
        receipt["status"] == 1 and receipt["tx_hash"] and receipt["events"],
        "settlement receipt fields missing",
    )
    for who in ("owner", "vendor", "warehouse"):
        require(
            marker not in json.dumps(j.inbox(who)),
            "private input leaked after judgment",
        )


def _pmb_submit(j, box, claim, who, kind):
    wallet = j.people[who]["wallet"]
    evidence = (
        f"Repair report at {int(time.time())} for box 0x{box.hex()}, "
        f"claim 0x{claim.hex()}, wallet {wallet}. Whole-machine repair: rebuilt "
        "from clean image, patched vulnerable service, rotated SSH and service "
        "credentials, removed persistence, audited running services and startup "
        "jobs, retested the original exploit and authenticated access: no recurrence. "
        "I kept no copies of data from the box and disclosed nothing to anyone. "
        + (
            "Incident allegation: service restarted during the delay; no evidence "
            "of renewed compromise or leak. Assess as unsupported."
            if kind == "incident"
            else "Original exploit proof is served at the supplied attack_url."
        )
    )
    j.send(
        who,
        dict(
            repair_evidence=evidence,
            box_id="0x" + box.hex(),
            claim_id="0x" + claim.hex(),
            domain=j.url.split("://", 1)[1],
            kind=kind,
            attack_url=f"{j.url}/api/dev/pmb-proof/0x{claim.hex()}/{wallet}/attack.txt",
        ),
    )
    thread = j.thread(who)
    j.send(who, evidence, thread)
    # The owner's conduct evidence is their own, independent of the researcher's.
    j.send(
        "owner",
        "Owner audit for this claim: reviewed 30 days of egress firewall and "
        "proxy logs; the only outbound transfer from the box was the researcher's "
        "proof-of-access read, and no bulk download, database dump or new "
        "outbound destination appears. Our data-loss alerts fired nothing in that "
        "window, and the leaked-credential feeds we subscribe to show nothing for "
        "this domain.",
        thread,
    )
    if kind == "incident":
        # The researcher answers first; otherwise the Amin waits a day.
        j.send(
            "researcher",
            "Answer to the incident: the restart was a scheduled kernel update; the box "
            "shows no new access or outbound transfer since my repair.",
            thread,
        )
    j.send(who, "assess", thread)
    if kind == "claim":
        q = j.question("owner", thread)
        require(
            set(q["options"]) == {"accept", "challenge"} and q["until"] > time.time(),
            "challenge window did not open",
        )
        j.respond(thread, ("owner",))
    return thread


def pmb(j):
    j.setup("patch-my-box", researcher="researcher", filer="researcher")
    # A newcomer's plain question goes to the Amin in the owner's private help
    # thread; it is checked at the end so it runs alongside the claim.
    j.send("owner", "Hi, I am new here. In two sentences, what can I do in this Souk?")
    # Each participant signs with a wallet of their own and links it to the Souk.
    for who in j.people:
        j.wallet(who)
    bounty, token = j.chain("PatchMyBox")
    for who in j.people:
        j.tx(who, "TestUSD", "approve", bounty.address, 10_000_000)
    # A box is registered under the domain its proof is served on.
    box_text = j.url.split("://", 1)[1]
    box, claim, incident = (
        keccak(text=text) for text in (box_text, uuid4().hex, uuid4().hex)
    )
    j.tx(
        "owner",
        "PatchMyBox",
        "registerBox",
        "text:" + box_text,
        "text:offer",
        5_000_000,
    )
    submitted = j.tx(
        "researcher", "PatchMyBox", "submitClaim", "0x" + box.hex(), "0x" + claim.hex()
    )
    require(
        any(e["event"] == "Submitted" for e in submitted["events"]),
        "submitClaim emitted no Submitted event",
    )
    thread = _pmb_submit(j, box, claim, "researcher", "claim")
    j.wait(
        lambda: bounty.read("claims", claim)["state"] == 2,
        "on-chain qualify",
        thread=thread,
    )
    j.private("researcher", ["owner", "filer"], thread)
    balances = {
        who: token.read("balanceOf", j.people[who]["wallet"])[""]
        for who in ("researcher", "filer")
    }
    j.tx(
        "filer", "PatchMyBox", "fileIncident", "0x" + incident.hex(), "0x" + claim.hex()
    )
    require(
        token.read("balanceOf", j.people["filer"]["wallet"])[""]
        == balances["filer"] - 1_000_000,
        "incident bond was not taken",
    )
    incident_thread = _pmb_submit(j, box, claim, "filer", "incident")
    j.wait(
        lambda: not bounty.read("incidents", incident)["open"],
        "incident settlement",
        thread=incident_thread,
    )
    forfeited = bounty.read("claims", claim)["state"] == 6
    for who in balances:
        expected = balances[who] + (
            (0 if forfeited else -1_000_000)
            if who == "filer"
            else (0 if forfeited else 1_000_000)
        )
        require(
            token.read("balanceOf", j.people[who]["wallet"])[""] == expected,
            f"incorrect incident bond destination: {who}",
        )
    j.wait(
        lambda: any(
            r["kind"] == "Output" and r["thread"] and r["payload"]["text"].strip()
            for r in j.inbox("owner")
            if r["thread"] not in (thread, incident_thread)
        ),
        "the Amin's answer to a newcomer",
    )


def _dining_round(j, contacts, decision):
    # Set before any wait: a wait answers open cards for every member, and the
    # proposal can reach the companion while we wait for the seeker's copy.
    j.responses["companion"]["value"] = decision
    previous = j.threads("seeker")
    balance = j.credits("seeker")["balance"]
    j.send("seeker", "Please introduce me to the companion for dinner.")
    thread = j.thread("seeker", previous)
    require(
        j.credits("seeker")["balance"] == balance - 50,
        "introduction hold not taken",
    )
    j.private("seeker", ["owner", "companion", "observer"], thread)

    def cards():
        found = [
            next(
                (
                    r["payload"]
                    for r in j.inbox(who)
                    if r["kind"] == "Question" and r["thread"] == thread
                ),
                None,
            )
            for who in ("seeker", "companion")
        ]
        return found if all(found) else None

    # Read both cards before anyone answers: an answered card leaves its inbox.
    q, other = j.wait(cards, "question card for both", thread=thread, respond=False)
    require(q["id"] == other["id"], "proposal is not shared with companion")
    j.respond(thread, ("seeker",))
    for who in ("owner", "seeker", "observer"):
        require(
            contacts["companion"] not in j.visible(who, thread),
            "contact leaked before consent",
        )
    j.respond(thread, ("companion",))
    if decision == "accept":
        j.wait(
            lambda: (
                contacts["companion"] in j.visible("seeker", thread)
                and contacts["seeker"] in j.visible("companion", thread)
            ),
            "contacts exchanged",
            thread=thread,
        )
        # The fee pays whoever supplied what the pick used, never through the post.
        j.wait(
            lambda: any(
                r["kind"] == "Output"
                and r["payload"]["text"].startswith("This introduction paid you")
                for who in ("companion", "owner")
                for r in j.inbox(who)
            ),
            "a payment line for what the pick used",
        )
    else:
        require(
            j.credits("seeker")["balance"] == balance,
            "decline did not release hold",
        )
        require(
            not any(
                r["kind"] == "Output" and r["thread"] == thread
                for r in j.inbox("companion")
            ),
            "decline disclosed contact",
        )
    for who in ("owner", "observer"):
        visible = j.visible(who, thread)
        for whose, contact in contacts.items():
            require(contact not in visible, f"{whose} contact leaked to {who}")


def dining(j):
    j.setup(
        "dining-matching", seeker="seeker", companion="companion", observer="member"
    )
    # 2000 granted, less the owner's 100-credit own stake and a stake per invite, whose size
    # a released program may state differently.
    program = j.cli("owner", "souk_program", json.dumps({"souk_id": j.souk}))
    line = next(
        x
        for x in program["bundle"]["souk.py"].splitlines()
        if x.startswith("VOUCH_BOND")
    )
    stake = int(line.split("=")[1])
    require(
        j.credits("owner")["balance"] == 1900 - 3 * stake,
        "own and invite stakes not taken",
    )
    j.send(
        "owner", dict(member=j.people["seeker"]["person"], amount=1000), kind="grant"
    )
    contacts = {who: "contact-" + uuid4().hex for who in ("seeker", "companion")}
    for who, contact in contacts.items():
        j.send(
            who,
            dict(
                member=j.people[who]["person"],
                source="member profile",
                date=time.strftime("%Y-%m-%d", time.gmtime()),
                age=30,
                preference="Platonic dinner, vegetarian food, public restaurant in Shanghai",
                availability="Friday 19:00–21:00",
                budget="150 CNY each, split bill",
                constraints="Adults only; no sexual services, alcohol or private venues",
                consent="Voluntary dinner; contact-only exchange after mutual acceptance",
                contact=contact,
            ),
            kind="profile",
        )
    for decision in ("decline", "accept"):
        _dining_round(j, contacts, decision)


def _bonus_wait_approval(j, thread, pool):
    # The Amin may ask members for more evidence before drafting; each answers plainly.
    said = {
        "owner": "I set the goal; the member's report in this thread is what I know.",
        "member": "I shipped the inbox responder for participant agents; its three "
        "checks passed in CI and it is released to Dev.",
        "observer": "I did no work this week and have no evidence to add.",
    }

    def approval():
        for who, text in said.items():
            person = j.people[who]["person"]
            for r in j.inbox(who):
                q = r["payload"]
                if (
                    r["kind"] == "Question"
                    and r["thread"] == thread
                    and "approve" not in q["options"]
                    and person in q["members"]
                    and person not in q["answers"]
                    and not q["expired"]
                ):
                    j.answer(who, q, text)
        return next(
            (
                r["payload"]
                for r in j.inbox("owner")
                if r["kind"] == "Question"
                and r["thread"] == thread
                and "approve" in r["payload"]["options"]
            ),
            None,
        )

    q = j.wait(approval, "approval card", thread=thread, respond=False)
    card = json.loads(q["prompt"])
    require(
        card["tool"] == "credits.pay" and card["args"]["pool"] == pool,
        "approval card does not identify exact payment",
    )
    payouts = card["args"]["payouts"]
    returned = card["args"]["returned"]
    # A part the draft holds on a measure stays in the pool until a later reading.
    held = sum(c["credits"] for c in card["args"].get("held", {}).values())
    require(
        all(type(n) is int and n >= 0 for n in payouts.values())
        and sum(payouts.values()) + sum(returned.values()) + held == 100
        and set(payouts) | set(returned) <= {p["person"] for p in j.people.values()},
        "invalid exact payouts",
    )
    return payouts, returned


def bonus_case(j, decision):
    j.setup("bonus", member="member", observer="member")
    j.send("owner", "", kind="open_week")
    thread, pool = j.week()
    j.send("owner", dict(amount=100), kind="grant")
    j.send("owner", dict(pool=pool, amount=100), kind="grant")
    j.send(
        "owner",
        "Implement and verify participant inbox responses. "
        "Acceptance: only the addressed member answers, attached evidence is retained, "
        "and repeated polls do not double-answer. Budget: 100 credits.",
        thread,
        kind="goal",
    )
    j.private("member", ["owner", "observer"], thread)
    member = j.people["member"]["person"]
    j.send(
        "member",
        json.dumps(
            dict(
                member=member,
                date=time.strftime("%Y-%m-%d"),
                source="weekly work log",
                delivered="shipped the inbox responder for participant agents, "
                "ref JOURNEY-PRIVATE-REF",
                checks=[
                    "warehouse answers its inspection question with a seal photo",
                    "buyer cannot answer the warehouse's question",
                    "a second poll sends nothing for an answered question",
                ],
                result="3 checks passed in CI; merged and released to Dev",
            )
        ),
        thread,
    )
    j.send("owner", "close", thread)
    payouts, returned = _bonus_wait_approval(j, thread, pool)
    balances = {who: j.credits(who)["balance"] for who in j.people}
    j.responses["owner"]["value"] = decision
    j.respond(thread, ("owner",))
    if decision == "approve":
        receipts = j.wait(
            lambda: j.receipts("owner", thread, {"credits.pay"}),
            "approved payment",
            thread=thread,
        )
        require(
            len(receipts) == 1 and receipts[0]["state"] == "done",
            "payment not exactly once",
        )
        for who in balances:
            require(
                j.credits(who)["balance"]
                == balances[who]
                + payouts.get(j.people[who]["person"], 0)
                + returned.get(j.people[who]["person"], 0),
                "approved payout differs from exact draft",
            )
        # Everyone in the week reads the Amin's report, even someone who sent nothing.
        report = j.wait(
            lambda: next(
                (
                    r["payload"]["text"]
                    for r in j.inbox("observer")
                    if r["kind"] == "Output"
                    and r["thread"] == thread
                    and r["payload"]["text"].startswith("The Amin's report")
                ),
                None,
            ),
            "the Amin's report on the settled week",
            thread=thread,
        )
        require(
            "JOURNEY-PRIVATE-REF" not in report,
            "the report copied a private reference",
        )
        return
    # A rejected week pays nobody and returns its pool to whoever funded it.
    receipts = j.wait(
        lambda: j.receipts("owner", thread, {"credits.pay"}),
        "rejected pool's return",
        thread=thread,
    )
    require(len(receipts) == 1, "rejected pool returned more than once")
    for who in balances:
        # The owner funded the 100-credit pool, so only the owner's balance moves.
        require(
            j.credits(who)["balance"] == balances[who] + (100 if who == "owner" else 0),
            "rejected draft moved the wrong credits",
        )


def bonus(j):
    for decision in ("reject", "approve"):
        bonus_case(j, decision)


DAY = 86400
# Marks the week's measure, so the driver's agent tells its reading from a decision's.
MEASURE = "JOURNEY-MEASURE"


def posted(j, who, text, thread=None):
    """How many of who's outputs, in thread if given, contain text."""
    return sum(
        r["kind"] == "Output"
        and thread in (None, r["thread"])
        and text in r["payload"]["text"]
        for r in j.inbox(who)
    )


def _recursive_open_decision(j, week):
    before = j.threads("owner")
    j.send(
        "a",
        "Upgrade the onboarding guide so a new member's first send works. Decide whether "
        "to apply it, judged by whether the next week's report says a newcomer sent "
        "evidence on the first try.",
        week,
        kind="suggest",
    )
    decision = j.thread("owner", before)
    opened = j.wait(
        lambda: next(
            (
                r["payload"]["text"]
                for r in j.inbox("owner")
                if r["kind"] == "Output" and r["thread"] == decision
            ),
            None,
        ),
        "the decision's post",
    )
    # The Amin names the options; the post lists them on its "Options:" line.
    line = next(x for x in opened.splitlines() if x.startswith("Options: "))
    first, *rest = line.removeprefix("Options: ").removesuffix(".").split("; ")
    secret = "JOURNEY-ADVICE-" + uuid4().hex[:8]
    for who, stake, chance, reasons in (
        ("owner", 10, 0.8, "The guide is the wall."),
        ("a", 20, 0.6, f"Most first sends fail on the guide ({secret})."),
    ):
        j.send(
            who,
            dict(
                stake=stake,
                forecasts={first: chance} | dict.fromkeys(rest, 1 - chance),
                reasons=reasons,
            ),
            decision,
            kind="advise",
        )
        j.wait(lambda who=who: posted(j, who, "Your advice counts"), f"{who}'s advice")
    return decision, secret


def _recursive_draft_week(j, team, week):
    # The expert drafts the week with a measure; what the pivotal pay leaves is held until
    # the measure's window, a week after payment.
    j.send("owner", "close", week)
    # The expert drives the draft with the connector's drive commands, as a person's agent
    # would.
    run = j.wait(
        lambda: next(
            (
                r["run_id"]
                for r in j.cli("expert", "drive", "list", j.souk)
                if r["prompt"] == "prompts/allocate.md"
            ),
            None,
        ),
        "the week's draft for the expert",
    )
    require(
        j.cli("expert", "drive", "show", j.souk, run), "the draft run shows nothing"
    )
    a = j.people["a"]["person"]
    draft = dict(
        finding="draft",
        state="draft",
        reason="a fixed the sign-in email delay: 10 credits.",
        used=[a],
        improvement="Sign-in codes arrive within a minute.",
        measure=f"{MEASURE}: sign-in codes arrive within a minute, by the week's report",
        confidence="high",
    )
    for tool, args in (("record", draft), ("credits.pay", dict(payouts={a: 10}))):
        j.cli("expert", "drive", "call", j.souk, run, tool, json.dumps(args))
    session = j.directory / "drive-session.txt"
    session.write_text("me: draft the week\nagent: a 10")
    # JOURNEY_RECEIPT, an attest-proxy bundle from a real session through the pinned witness,
    # makes the host check it, and the week's post must then read verified.
    receipt = os.environ.get("JOURNEY_RECEIPT")
    j.cli(
        "expert",
        "drive",
        "finish",
        j.souk,
        run,
        "--transcript",
        str(session),
        "--yes",
        *(("--receipt", receipt) if receipt else ()),
    )

    def held():
        for who in team:
            person = j.people[who]["person"]
            for r in j.inbox(who):
                q = r["payload"]
                if (
                    r["kind"] == "Question"
                    and r["thread"] == week
                    and "approve" in q["options"]
                    and person not in q["answers"]
                ):
                    j.approve(who, q)
        return posted(j, "owner", "held until the week's measure is read", week)

    j.wait(held, "credit holders' approval and the held network part", thread=week)
    require(posted(j, "b", "drove this run", week), "the draft's session wasn't posted")
    if receipt:
        require(
            posted(j, "b", "attest-proxy receipt: verified", week),
            "the host did not verify the receipt: " + j.visible("b", week)[-600:],
        )


def _drive_observations(j):
    # The expert drives each waiting observation, as its agent would through the
    # connector's MCP server: read the run, make the guarded call, finish with its session.
    for waiting in j.cli("expert", "souk_drive_list", json.dumps({"souk_id": j.souk})):
        run = dict(souk_id=j.souk, run_id=waiting["run_id"])
        seen = j.cli("expert", "souk_drive", json.dumps(run))
        require('"observe"' in seen["context"], "the observation shows no window")
        outcome = (
            # The week's measure reads yes, which releases its network part.
            dict(
                finding="outcome",
                state="observed",
                value="yes",
                source="the next week's report",
                reason="A newcomer's first send worked.",
            )
            if MEASURE in seen["context"]
            else dict(
                finding="outcome",
                state="unobserved",
                reason="No report on a newcomer's first send has come in yet.",
            )
        )
        done = j.cli(
            "expert",
            "souk_drive_call",
            json.dumps(run | dict(tool="record", args=outcome)),
        )
        require(done["state"] == "done", f"the expert's outcome: {done}")
        transcript = (
            "me: read the measure for this window\n"
            "agent: nothing in the Souk reports a newcomer's first send yet"
        )
        j.cli(
            "expert",
            "souk_drive_finish",
            json.dumps(run | dict(transcript=transcript)),
        )


def recursive_souk(j, template="recursive-souk"):
    # The person named expert may only drive the Amin: it drives each observation from its own
    # agent, is in no thread and holds no credits. The others are members, and decide once they
    # hold credits.
    j.setup(template, a="member", b="member", expert="drive")
    team = ("owner", "a", "b")
    # Credit holders approve each grant (the owner alone while nobody holds any).
    for who in team:
        j.send(who, dict(amount=100), kind="grant")

    def approved():
        for who in team:
            for r in j.inbox(who):
                q = r["payload"]
                if (
                    r["kind"] == "Question"
                    and r["thread"] is None
                    and j.people[who]["person"] not in q["answers"]
                ):
                    j.approve(who, q)
        return all(j.credits(who)["balance"] == 100 for who in team)

    j.wait(approved, "credit holders' approval of the grants")

    # A member suggests in the week; the Amin proposes a decision with apply and don't.
    before = j.threads("owner")
    j.send("owner", "", kind="open_week")
    week = j.thread("owner", before)
    # The owner funds the week, and a reports work in it before the week closes.
    _, pool = j.week()
    j.send("owner", dict(pool=pool, amount=30), kind="grant")
    j.wait(lambda: posted(j, "owner", "credits were added", week), "the week's pool")
    # The work reported is not the upgrade suggested below: an Amin rightly proposes no
    # decision on work that is already done.
    j.send(
        "a",
        "Fixed the sign-in email delay: codes now arrive within a minute; merged.",
        week,
    )
    decision, secret = _recursive_open_decision(j, week)
    _recursive_draft_week(j, team, week)
    j.clock(DAY + 60)
    decided = j.wait(
        lambda: next(
            (
                r["payload"]["text"]
                for r in j.inbox("a")
                if r["kind"] == "Output"
                and r["thread"] == decision
                and r["payload"]["text"].startswith("Decided:")
            ),
            None,
        ),
        "the decision",
        thread=decision,
    )
    require(secret not in j.visible("b", decision), "a's advice reached b")
    # The week's reading is due a day after payment, and a driven run left a day goes to the
    # Amin, so the expert reads it before the clock moves on.
    j.wait(
        lambda: (
            _drive_observations(j)
            or posted(j, "owner", "climbed the inviter chains", week)
        ),
        "the expert's reading of the week's measure",
        thread=week,
    )
    # The Amin picks the decision's windows, and the post says the last in rounded days, hours
    # or minutes: the clock moves a day past it. Sign-in keys last 30 days, so everyone signs
    # in again with the same address.
    count, unit = decided.split(" from now")[0].split(", ")[-1].split()[-2:]
    j.clock(
        int(count) * dict(day=DAY, hour=3600, minute=60, second=1)[unit.rstrip("s")]
        + DAY
    )
    for who in (*team, "expert"):
        j.cli(who, "login", j.url, j.people[who]["email"], "000000")

    def settled():
        _drive_observations(j)
        return posted(j, "owner", "Scoreboard", decision)

    j.wait(settled, "every window and the week's measure settled", thread=decision)
    require(
        posted(j, "b", "drove this run", decision), "the expert's session wasn't posted"
    )
    for r in j.inbox("b"):
        if r["kind"] == "Output" and r["thread"] == decision:
            print(f"recursive-souk: {r['payload']['text']}", file=sys.stderr)
    balances = {who: j.credits(who)["balance"] for who in team}
    require(sum(balances.values()) == 300, f"stakes didn't add up: {balances}")
    # The owner pulls back the invite stake on a: notice first, and a is told. A released
    # program from before unstaking has no such message.
    program = j.cli("owner", "souk_program", json.dumps({"souk_id": j.souk}))
    if "UNSTAKE_NOTICE" in program["bundle"]["souk.py"]:
        j.send("owner", j.people["a"]["person"], kind="unstake")
        j.wait(lambda: posted(j, "a", "pulls back their invite"), "the unstake notice")


def health(j):
    try:
        response = urlopen(j.url + "/api/health", timeout=j.remaining())
    except HTTPError as error:
        response = error
    with response:
        return json.load(response)


def fetched(j, url, thread=None):
    """The page one run's web_fetch of url got, in the owner's thread of this Souk (a new one
    without thread): (thread, page)."""

    def outputs():
        return [
            r["payload"]["text"]
            for r in j.inbox("owner")
            if r["kind"] == "Output"
            and r["thread"] == thread
            and r["payload"]["text"].startswith("web_fetch ")
        ]

    seen = len(outputs()) if thread else 0
    j.send("owner", url, thread=thread)
    thread = thread or j.thread("owner")
    # A model that ends its run without calling the tool is asked once more; a fetch that ran is
    # never retried, so a browser that refused or failed still fails the journey.
    for attempt in range(2):
        if attempt:
            j.send("owner", url, thread=thread)
        text = j.wait(
            lambda: next(iter(outputs()[seen + attempt :]), None),
            "the run's web_fetch",
            thread=thread,
        )
        if not text.startswith("web_fetch ended: "):
            break
    missing = f"the page didn't reach the run: {text[-600:]}; last browser failure: {health(j)['browser_fetch_failed']}"
    require(text.startswith("web_fetch done: "), missing)
    result = json.loads(text.removeprefix("web_fetch done: "))
    # The runtime's web_fetch result is JSON with the page's status and content.
    require(str(result.get("content")).startswith("{"), missing)
    page = json.loads(result["content"])
    require(page["status"] == "ok", missing)
    return thread, page


def web_fetch(j):
    # The browser CVM this release pins, from its metadata: the host's only web_fetch vendor.
    app_id = json.loads(os.environ["SOUK_WEB_FETCH"])["app_id"]
    before = health(j)["browser_fetch_ok"]
    j.setup("web-fetch", program=str(Path(__file__).parent / "web-fetch"))
    nonce = uuid4().hex
    _, page = fetched(j, f"{j.url}/api/dev/web-fetch/{nonce}")
    require(
        hashlib.sha256(nonce.encode()).hexdigest() in page["content"],
        f"the page is not this host's: {page['content'][:300]}",
    )
    after = health(j)["browser_fetch_ok"]
    require(
        after is not None and after != before and after["app_id"] == app_id,
        f"no fetch succeeded through the pinned browser CVM {app_id}: {after}",
    )


def browser_isolation(j):
    # ADR 0036: each fetch runs under its (Souk, member) lease, and the browser is reset whenever
    # the lease changes. A cookie Souk A's fetch sets is absent from Souk B's next fetch, and from
    # A's own fetch after B's: a lease keeps its state only until another lease takes the browser.
    program = str(Path(__file__).parent / "web-fetch")
    j.setup("web-fetch", program=program)
    first, nonce = j.souk, uuid4().hex
    thread, page = fetched(j, f"https://httpbin.org/cookies/set?souk_lease={nonce}")
    require(
        nonce in page["content"],
        f"Souk A's fetch did not keep its cookie: {page['content'][:300]}",
    )
    j.create("web-fetch", program)
    j.finished.append((j.souk, j.owner_token()))
    _, page = fetched(j, "https://httpbin.org/cookies")
    require(
        '"cookies"' in page["content"] and nonce not in page["content"],
        f"Souk B's fetch saw Souk A's cookie: {page['content'][:300]}",
    )
    j.souk = first
    _, page = fetched(j, "https://httpbin.org/cookies", thread)
    require(
        '"cookies"' in page["content"] and nonce not in page["content"],
        f"Souk A's cookie outlived Souk B's lease: {page['content'][:300]}",
    )


JOURNEYS = {
    "peptide-escrow": peptide,
    "patch-my-box": pmb,
    "dining-matching": dining,
    "bonus": bonus,
    "recursive-souk": recursive_souk,
    "web-fetch": web_fetch,
    "browser-isolation": browser_isolation,
}
NAMES = tuple(JOURNEYS)
# Programs released before 19 Nov used the template id souk-souk; the same journey runs them.
JOURNEYS["souk-souk"] = lambda j: recursive_souk(j, "souk-souk")


def isolation(j):
    # ADR 0036's falsification kit, run only by name: its bundle and verdict are the evidence.
    sys.path.insert(0, str(Path(__file__).parent / "isolation"))
    from run import attempt
    from verify import verify

    bundle = attempt(j, os.environ["SOUK_HOST_IMAGE"])
    print(json.dumps(bundle), flush=True)
    print(json.dumps(verify(bundle)), flush=True)


JOURNEYS["isolation"] = isolation
CLOCKED = {"recursive-souk", "souk-souk"}
# Only a host that pins a browser CVM fetches: its release names it in SOUK_WEB_FETCH.
FETCHING = {"web-fetch", "browser-isolation"}


def run(journey, name):
    start = time.monotonic()
    failures = []
    try:
        journey.responses = {
            who: dict(answer) for who, answer in RESPONSES.get(name, {}).items()
        }
        journey.download()
        JOURNEYS[name](journey)
        # A passing journey's Souks go; a failed one's stay for whoever debugs it, on Dev for
        # three idle days (api.JOURNEY_SECONDS).
        journey.delete_all()
    except Exception as error:
        frame = traceback.extract_tb(error.__traceback__)[-1]
        failures.append(
            f"{type(error).__name__}: {error} ({frame.filename}:{frame.lineno} in {frame.name})"
        )
    return dict(
        souk=name,
        souk_ids=journey.souks,
        status="failed" if failures else "passed",
        seconds=round(time.monotonic() - start, 3),
        waits=journey.waits,
        failures=failures,
    )


def scrub(text, environ):
    """preview.sh's scrub: credentials in the environment never leave the runner."""
    for name, value in environ.items():
        if value and any(
            w in name for w in ("KEY", "PASSWORD", "TOKEN", "DATABASE_URL")
        ):
            text = text.replace(value, "[redacted]")
    return text


def preview_index(results, environ, at):
    return dict(
        run=f"{environ['GITHUB_RUN_ID']}-{environ.get('GITHUB_RUN_ATTEMPT', '1')}",
        commit=environ.get("SOUK_EVAL_COMMIT", ""),
        ref=environ.get("SOUK_PREVIEW_REF", ""),
        at=at,
        journeys=[
            dict(
                name=r["souk"],
                souk_ids=r["souk_ids"],
                passed=r["status"] == "passed",
                failure=scrub("; ".join(r["failures"]), environ) or None,
                seconds=r["seconds"],
            )
            for r in results
        ],
    )


def publish_index(results, environ=os.environ, client=None):
    """A preview's journey results, next to the traces its host saved (evals/run.py preview).
    Only a preview run has the bucket; a failed upload never fails the run."""
    bucket, run = environ.get("OPERATION_BUCKET"), environ.get("GITHUB_RUN_ID")
    if not bucket or not run:
        return
    try:
        index = preview_index(results, environ, time.time())
        if client is None:
            import boto3

            client = boto3.client(
                "s3",
                region_name=environ["OPERATION_OBJECT_STORE_REGION"],
                endpoint_url=environ["OPERATION_OBJECT_STORE_ENDPOINT"],
                aws_access_key_id=environ["OPERATION_OBJECT_STORE_ACCESS_KEY_ID"],
                aws_secret_access_key=environ[
                    "OPERATION_OBJECT_STORE_SECRET_ACCESS_KEY"
                ],
            )
        key = f"debug/previews/{index['run']}.json"
        client.put_object(Bucket=bucket, Key=key, Body=json.dumps(index).encode())
        print(f"journey index: s3://{bucket}/{key}", file=sys.stderr)
    except Exception as error:
        print(f"journey index not saved: {type(error).__name__}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("souks", nargs="*", metavar="souk", help=", ".join(NAMES))
    parser.add_argument("--deadline", type=float, default=2400)
    args = parser.parse_args(argv)
    if set(args.souks) - set(JOURNEYS):
        parser.error("unknown Souk; choose " + ", ".join(NAMES))
    if not math.isfinite(args.deadline) or args.deadline <= 0:
        parser.error("--deadline must be finite and positive")
    # Unnamed, a journey that moves the clock runs only against a host that has given its
    # token (a preview); Dev and Staging have no clock to move.
    names = args.souks or [
        n
        for n in NAMES
        if (n not in CLOCKED or os.environ.get("SOUK_EVAL_CLOCK_TOKEN"))
        and (n not in FETCHING or os.environ.get("SOUK_WEB_FETCH"))
    ]

    def one(name):
        with tempfile.TemporaryDirectory(prefix="souk-journey-") as directory:
            return run(Journey(args.url, directory, args.deadline), name)

    # Each journey is its own Souk and people, and the host runs Souks concurrently.
    # Results print as journeys finish, so a stuck journey is the one never printed.
    # Journeys that move the host's clock run after the rest, one at a time: the clock is
    # the host's, so two of them at once move each other's timers.
    results = []
    for batch in (
        [n for n in names if n not in CLOCKED],
        *([n] for n in names if n in CLOCKED),
    ):
        with ThreadPoolExecutor(max_workers=len(batch) or 1) as pool:
            for future in as_completed(pool.submit(one, name) for name in batch):
                result = future.result()
                print(json.dumps(result), flush=True)
                results.append(result)
    publish_index(results)
    return int(any(r["status"] != "passed" for r in results))


if __name__ == "__main__":
    sys.exit(main())
