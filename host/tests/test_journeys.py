"""Participant journeys through the HTTP connector."""

import json
import re
import subprocess
import sys
import time
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
from urllib.request import urlopen

import pytest
from api import Host
from helpers import ScriptedAgent
from mail import FileSender
from runtime_session import LEASE
from sandbox import Sandbox
from store import Store
from tools import native_dispatch, native_schema

ROOT = Path(__file__).resolve().parents[2]


sys.path.insert(0, str(ROOT))
journeys = __import__("e2e.journeys", fromlist=["journeys"])


APP = "ab" * 20


# The lease holding the fake browser and the cookies httpbin.org set under it.
HELD = {}


def browser(args):
    """The browser CVM's part: the page it reads under the run's lease, from a browser reset when
    another lease held it last, and the success the host's port records."""
    url = urlsplit(args["url"])
    if HELD.get("lease") != LEASE.get():
        HELD.update(lease=LEASE.get(), cookies={})
    if url.hostname == "httpbin.org":
        HELD["cookies"].update(parse_qsl(url.query))
        content = json.dumps({"cookies": HELD["cookies"]})
    else:
        with urlopen(args["url"]) as page:
            content = page.read().decode()
    sys.modules["browser_fetch"].LAST_OK = dict(app_id=APP, at=time.time())
    return {"content": json.dumps({"status": "ok", "content": content})}


# Fetch runs that end without calling the tool, as a model sometimes does.
SKIPPED_FETCHES = [0]


# Runs that record one fixed finding, keyed by their prompt.
RECORDS = {
    "prompts/explain.md": dict(
        finding="explanation", state="written", reason="A note."
    ),
    "prompts/announce.md": dict(
        finding="announcement",
        state="final",
        reason="Most advice favours the first upgrade.",
    ),
    "prompts/propose.md": dict(
        finding="proposal",
        state="proposed",
        reason="A member's suggestion with a measure the runs show.",
        question="Apply the onboarding guide upgrade?",
        options=["apply", "don't"],
        measure="A newcomer's first send works within the week",
        windows=[16 * 86400, 30 * 86400],
    ),
    "prompts/observe.md": dict(
        finding="outcome",
        state="observed",
        value="yes",
        source="the week's runs",
        reason="A run shows a newcomer's first send stored.",
    ),
    "prompts/report.md": dict(
        finding="report",
        state="final",
        reason="Each member's work in summary, and what was paid and why.",
    ),
}


class Amin:
    def __init__(self, engine):
        self.engine = engine
        self.contexts = []

    def run(self, request, execute):
        e = self.engine
        self.contexts.append(request["context"])
        thread = e.rows("threads")[request["thread"]]
        data = thread["data"]
        if request["prompt"] == "prompts/fetch.md":
            if SKIPPED_FETCHES[0]:
                SKIPPED_FETCHES[0] -= 1
                return
            url = re.findall(
                r"http[^\s\"]+/(?:web-fetch/\w+|cookies[^\s\"]*)",
                json.dumps(request["context"]),
            )[-1]
            schema = native_schema.set(("runtime.web_fetch", {"type": "object"}))
            dispatch = native_dispatch.set(browser)
            lease = LEASE.set(f"{e.souk}/{request['member'] or ''}")
            try:
                execute("fetch", "runtime.web_fetch", {"url": url})
            finally:
                LEASE.reset(lease)
                native_dispatch.reset(dispatch)
                native_schema.reset(schema)
            return
        if request["prompt"] == "help":
            assert len(request["context"]) == 1, "a help run sees only its member"
            calls = [
                (
                    "help",
                    "post",
                    dict(thread=request["thread"], text="Read souk_guide."),
                )
            ]
        elif request["prompt"] == "prompts/validate.md":
            invoices = [x for x in request["context"] if "piece" in x]
            assert all(
                not any(k in x for k in ("provider", "account", "invoice_id", "member"))
                for x in invoices
            )
            calls = [
                (
                    str(x["piece"]),
                    "record",
                    dict(
                        finding="invoice:" + str(x["piece"]),
                        state="valid",
                        reason="plausible paid hourly rate",
                    ),
                )
                for x in invoices
            ]
        elif request["prompt"] == "prompts/answer.md":
            fact = next(x for x in request["context"] if "candidates" in x)
            selected = sorted(c["input_id"] for c in fact["candidates"])
            assert len(selected) == 3
            calls = [
                (
                    "release",
                    "market.release",
                    dict(
                        selected=selected,
                        values=[0, 600, 400, 400, 400],
                        outputs=["0.5", "0.8", "0.7", "0.7", "0.7"],
                    ),
                )
            ]
        elif request["prompt"] == "prompts/resolve.md":
            result = execute("source", "resolution.read", {})
            assert result["state"] == "done", result
            # Like a real model: settle without copying values; the program fills them.
            calls = [("settle", "market.settle", {})]
        elif request["prompt"] == "prompts/inspect.md":
            warehouse = next(
                p for p, m in e.rows("members").items() if m["roles"] == ["warehouse"]
            )
            questions = [
                q
                for q in e.rows("questions").values()
                if q["thread"] == request["thread"]
            ]
            if not questions:
                ScriptedAgent(
                    [
                        (
                            "inspection",
                            "ask",
                            dict(
                                members=[warehouse],
                                question="Confirm the seal and batch with inspection evidence.",
                                free_text=True,
                                until=thread["created_at"] + 86400,
                            ),
                        )
                    ]
                ).run(request, execute)
                return
            if warehouse not in questions[0]["answers"]:
                return
            assert set(questions[0]["answers"]) == {warehouse}
            assert "seal intact" in questions[0]["answers"][warehouse]
            assert sum(bool(x.get("files")) for x in request["context"]) >= 2
            assert data["certificate"].startswith("http")
            text = next(
                x["text"]
                for x in reversed(request["context"])
                if "Certificate:" in x.get("text", "")
            )
            calls = [
                ("coa", "lab.coa", {"certificate": text.split("Certificate: ", 1)[1]}),
                (
                    "finding",
                    "record",
                    dict(finding="release", state="qualified", reason="COA passes"),
                ),
                ("release", "escrow.release", {"order_id": data["order_id"]}),
            ]
        elif request["prompt"] == "prompts/assess.md":
            assert any(
                "Whole-machine repair" in x.get("text", "") for x in request["context"]
            )
            calls = [("attack", "attack_proof", {}), ("leak", "leak_watch", {})]
            calls += [
                (
                    name,
                    "record",
                    dict(
                        finding=name, state="qualified", reason="checked", confidence=90
                    ),
                )
                for name in ("proof", "repair", "conduct")
            ]
        elif request["prompt"] == "prompts/match.md":
            companion = next(
                p for p, m in e.rows("members").items() if m["roles"] == ["companion"]
            )
            vouches = [
                dict(
                    piece="vouch",
                    owner=x["sender"]["person"],
                    about=companion,
                    share=10,
                    without="less sure of the companion",
                )
                for x in request["context"]
                if x.get("kind") == "vouch" and x.get("about") == companion
            ]
            used = [
                dict(piece="profile", owner=companion, share=30, without="no match"),
                *vouches[-1:],
            ]
            calls = [
                (
                    "used",
                    "record",
                    dict(finding="used", state="final", reason="fits", used=used),
                ),
                (
                    "proposal",
                    "propose",
                    dict(
                        members=[thread["opener"], companion],
                        question="Exchange contacts for dinner?",
                        proposal_id=request["id"],
                        options=["accept", "decline"],
                        until=thread["created_at"] + 86400,
                    ),
                ),
            ]
        elif request["prompt"] == "prompts/note.md":
            recorded = json.dumps(
                [x for x in request["context"] if x.get("kind") == "fact"]
            )
            calls = [
                (
                    f"note-{x['id']}",
                    "record",
                    dict(
                        finding=f"evidence:{x['id']}",
                        state="false",
                        reason="The bridge's bearings are sound.",
                    ),
                )
                for x in request["context"]
                if x.get("kind") == "note" and f"evidence:{x['id']}" not in recorded
            ]
        elif request["prompt"] in RECORDS:
            record = dict(RECORDS[request["prompt"]])
            calls = [(record["finding"], "record", record)]
        else:
            member = next(
                p for p, m in e.rows("members").items() if m["roles"] == ["member"]
            )
            calls = [
                (
                    "reason",
                    "record",
                    dict(
                        finding="draft",
                        state="draft",
                        reason=f"{member} receives 100 for the submitted work.",
                    ),
                ),
                ("pay", "credits.pay", dict(pool=data["title"], payouts={member: 100})),
            ]
        ScriptedAgent(calls).run(request, execute)


@pytest.fixture
def host(tmp_path, monkeypatch, request):
    monkeypatch.setenv("SOUK_ENV", "dev")
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    monkeypatch.setenv("SOUK_SESSION_KEY", "journey-test-session-key")
    monkeypatch.setenv("SOUK_EVAL_CLOCK_TOKEN", "journey-test-clock")
    store = Store(tmp_path / "host.sqlite")

    # A released program is offered as the template it was, so its Souk holds the template's
    # name and gets its host tools from the current kits, as one created back then does today.
    souks = request.param if hasattr(request, "param") else ROOT / "templates"
    instance = Host(
        store,
        souks,
        Amin,
        sandbox=Sandbox(local_unconfined=True),
        sender=FileSender(tmp_path / "mail"),
        interval=0.05,
        concurrency=2,  # as deployed
    )
    yield instance
    instance.close()
    store.db.close()


@pytest.mark.parametrize("name", ["web-fetch", "browser-isolation"])
@pytest.mark.parametrize("skipped", [0, 1])
def test_web_fetch_journey(host, monkeypatch, request, skipped, name):
    # A run that ends without calling the tool is asked again.
    monkeypatch.setitem(sys.modules, "browser_fetch", SimpleNamespace(LAST_OK=None))
    monkeypatch.setenv("SOUK_WEB_FETCH", json.dumps({"app_id": APP}))
    monkeypatch.setattr(sys.modules[__name__], "SKIPPED_FETCHES", [skipped])
    run_journeys_http(host, monkeypatch, request, (name,))
    assert sys.modules[__name__].SKIPPED_FETCHES == [0]


def run_journeys_http(host, monkeypatch, request, names):
    from helpers import private_templates

    lab_root = private_templates()
    # Run only the programs present in templates/ or a sibling souk-templates checkout.
    names = tuple(
        n
        for n in names
        if n in host.templates or n in journeys.FETCHING or (lab_root / n).is_dir()
    )
    if not names:
        pytest.skip("souk-templates is not checked out")
    if set(names) - {
        "dining-matching",
        "bonus",
        "recursive-souk",
        "souk-souk",
        *journeys.FETCHING,
    }:
        request.getfixturevalue("anvil")
    try:
        server = host.server(("127.0.0.1", 0))
    except PermissionError:
        pytest.skip("socket binding forbidden; HTTP journeys require a listening host")
    worker = Thread(target=server.serve_forever)
    worker.start()
    url = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("SOUK_PMB_LEAK_URL", url + "/api/dev/pmb-proof/claims")
    try:
        # Under -n auto each connector call runs ~6x slower; below timeout, a stuck one still says where.
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "e2e/journeys.py"),
                url,
                *names,
                "--deadline",
                "240",
            ],
            capture_output=True,
            text=True,
            timeout=250,
        )
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert sorted(r["souk"] for r in rows) == sorted(names), result.stderr
        assert result.returncode == 0, rows
        assert host.store.instances() == {}
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def test_responder_only_answers_addressed_open_questions(monkeypatch, tmp_path):
    j = journeys.Journey("http://unused", tmp_path)
    j.people = {"warehouse": {"person": "warehouse-id"}}
    j.responses = {"warehouse": {"value": "seal intact", "files": [journeys.SEAL]}}
    q = dict(
        id="open",
        members=["warehouse-id"],
        answers={},
        expired=False,
        until=None,
        free_text=True,
        options=[],
    )
    questions = [
        q,
        q | dict(id="other", members=["buyer-id"]),
        q | dict(id="answered", answers={"warehouse-id": "done"}),
        q | dict(id="expired", expired=True),
    ]
    monkeypatch.setattr(
        j,
        "inbox",
        lambda who: [
            dict(kind="Question", thread="inspection", payload=question)
            for question in questions
        ],
    )
    sent, answered = [], []
    monkeypatch.setattr(j, "send", lambda *args, **kwargs: sent.append((args, kwargs)))

    def answer(who, question, value):
        answered.append((who, question["id"], value))
        question["answers"][j.people[who]["person"]] = value

    monkeypatch.setattr(j, "answer", answer)
    j.respond("inspection")
    j.respond("inspection")
    assert answered == [("warehouse", "open", "seal intact")]
    assert len(sent) == 1 and sent[0][1]["files"] == [journeys.SEAL]


def test_wait_fetches_each_inbox_once_per_poll(tmp_path, monkeypatch):
    journey = journeys.Journey("http://example.test", tmp_path)
    journey.members = ["owner"]
    journey.people = {"owner": {"person": "owner"}}
    journey.responses = {"owner": {"value": "approve"}}
    calls = []
    monkeypatch.setattr(journey, "cli", lambda *args: calls.append(args) or [])
    monkeypatch.setattr(journeys.Journey, "remaining", lambda self: 1)
    monkeypatch.setattr("e2e.client.time.sleep", lambda seconds: None)
    polls = []

    def read():
        journey.inbox("owner")
        journey.inbox("owner")
        polls.append(True)
        return len(polls) == 2

    assert journey.wait(read, "result", thread="t")
    assert calls == [("owner", "inbox", None)] * 2
    journey.inbox("owner")
    assert len(calls) == 3
