"""Tests for Machine/AskBudget/Egress SDK primitives, bundle lib/*.py + contracts/*.sol,
opt-in kit/diagnostics, and strictly non-reading SOUK_OPS_TOKEN_SHA256."""

import hashlib
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from helpers import managed_host, serve_host
from souk_sdk import WORKSPACE_TOOLS, Joined, Member

SOUKS = Path(__file__).resolve().parents[2] / "templates"


def test_machine_defaults_airgapped_sandbox_ask_budget_and_finite_egress(tmp_path):
    program = """from souk import (
    AskBudget,
    Decision,
    Egress,
    Invite,
    Machine,
    Message,
    ToolDone,
    admit,
    deny,
    open_thread,
    reply,
    store,
)

ROLES = ("buyer", "seller")

app = Machine(
    states=("open", "settled"),
    initial="open",
    terminal=("settled",),
    governance=lambda c, s: (
        Decision("allow", {"rule": "governance"})
        if c.origin == "member" and c.args.get("by") == c.args.get("creator")
        else deny("creator only")
    ),
    agent_tools=(*("ask", "record", "runtime.read_attachment"), *()),
    ask_budget=AskBudget(per_member=1, allow_free_text=False),
    egress=Egress(
        allow_freeform_reply=False,
        allowed_findings={"verdict": ("pass", "fail")},
        finite_fields={
            "revenue_band": ("lt_1m", "1m_5m", "gt_5m"),
            "profitable": (True, False),
        },
    ),
)

@app.on_invite
def on_invite(e, s):
    return [admit(e.invitee, e.roles)]

@app.on_message(kind="open", thread=None)
def on_open(e, s):
    return [
        open_thread(members=(e.sender,), key=f"case:{e.sender.person}", data={"kind": "dd"}),
        store(e),
        app.run("prompts/eval.md", thread="new", tools=("ask", "record")),
    ]

@app.on_tool_done("record", origin="agent")
def on_verdict(e, s):
    t = s.thread(e.thread)
    if t is None or not app.in_state(s, e.thread, "open"):
        return []
    return [
        *app.set_state(t, "settled"),
        reply(
            t.opener,
            f"Verdict={e.args['state']} band={e.args['revenue_band']} profitable={e.args['profitable']}",
        ),
    ]

on_event, before_tool = app.bind()
"""
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {
                "bundle": {
                    "souk.py": program,
                    "guide.md": "Bounded dataroom machine.",
                    "prompts/eval.md": "Evaluate metrics.",
                    "contracts/Escrow.sol": "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n",
                }
            },
        )
        # No CREATOR_ROLES declared: creator holds zero special roles by default.
        e = host.engines[created["souk_id"]]
        assert "creator" not in e.rows("members")
        e.receive(Joined(Member("buyer1", ("buyer",)), souk=e.souk))
        host.call(
            "buyer1",
            "souk_send",
            {"souk_id": e.souk, "text": "check metrics", "kind": "open"},
        )

        (queued,) = e.rows("runs").values()
        # Machine.run defaults to air-gapped WORKSPACE_TOOLS + read_attachment + deny_out 0.0.0.0/0.
        for wt in (*WORKSPACE_TOOLS, "runtime.read_attachment", "ask", "record"):
            assert wt in queued["tools"]
        assert queued["network"] == {"deny_out": ["0.0.0.0/0"]}

        tid = queued["thread"]
        # 1. Free-form agent reply is blocked by Egress.
        d_reply, _ = e.sandbox.evaluate_result(
            e.bundle(e.program()[0]),
            "before_tool",
            {
                "tool": "reply",
                "args": {"member": "buyer1", "text": "leaked customer list"},
                "origin": "agent",
                "thread": tid,
                "call_id": "c1",
            },
            e.store.view(e.souk),
        )
        assert d_reply["kind"] == "deny"

        # 2. Free-text ask without fixed options is blocked by AskBudget.
        d_ask_free, _ = e.sandbox.evaluate_result(
            e.bundle(e.program()[0]),
            "before_tool",
            {
                "tool": "ask",
                "args": {"members": ["buyer1"], "question": "What else?"},
                "origin": "agent",
                "thread": tid,
                "call_id": "c2",
            },
            e.store.view(e.souk),
        )
        assert d_ask_free["kind"] == "deny"

        # 3. Undeclared record field or out-of-domain value (or int 1 masquerading as bool True) is denied.
        for bad_args in (
            {
                "finding": "verdict",
                "state": "pass",
                "reason": "secret",
                "revenue_band": "exact_$2,341,992",
                "profitable": True,
            },
            {
                "finding": "verdict",
                "state": "pass",
                "reason": "secret",
                "revenue_band": "1m_5m",
                "profitable": 1,
            },
            {
                "finding": "verdict",
                "state": "pass",
                "reason": "secret",
                "revenue_band": "1m_5m",
                "profitable": True,
                "stego_note": "hidden",
            },
        ):
            d_bad, _ = e.sandbox.evaluate_result(
                e.bundle(e.program()[0]),
                "before_tool",
                {
                    "tool": "record",
                    "args": bad_args,
                    "origin": "agent",
                    "thread": tid,
                    "call_id": "c3",
                },
                e.store.view(e.souk),
            )
            assert d_bad["kind"] == "deny"

        # 4. Valid finite record strips steganographic reason text via deterministic modify() and transitions state.
        d_ok, _ = e.sandbox.evaluate_result(
            e.bundle(e.program()[0]),
            "before_tool",
            {
                "tool": "record",
                "args": {
                    "finding": "verdict",
                    "state": "pass",
                    "reason": "attempted free-text exfiltration",
                    "revenue_band": "1m_5m",
                    "profitable": True,
                },
                "origin": "agent",
                "thread": tid,
                "call_id": "c4",
            },
            e.store.view(e.souk),
        )
        assert d_ok["kind"] == "modify"
        assert d_ok["args"]["reason"] == "pass"


def test_bundle_lib_imports_tools_and_diagnostics_kit(tmp_path):
    helper_lib = """from souk import tool

def band_for(n):
    return "high" if n >= 100 else "low"

@tool(
    "Classify a numeric score using bundle-local lib code.",
    {
        "type": "object",
        "properties": {"score": {"type": "integer"}},
        "required": ["score"],
    },
)
def classify_score(c, s):
    return {"band": band_for(c.args["score"])}
"""
    program = """import lib.scoring as scoring
from lib import scoring as scoring_pkg
from lib.scoring import band_for
import souk_diagnostics as diagnostics
from souk import Decision, Invite, Message, Program, ToolDone, admit, call, deny, reply

ROLES = ("member",)
CREATOR_ROLES = ("member",)
KITS = ("diagnostics",)

app = Program(
    revise=lambda c, s: (
        Decision("allow", {"rule": "governance"})
        if c.origin == "member" and c.args.get("by") == c.args.get("creator")
        else deny("creator only")
    ),
    program_tools=("admit", "classify_score", "diagnostics.export", "reply"),
)

@app.on_invite
def on_invite(e, s):
    return [admit(e.invitee, e.roles)]

@app.on_message(kind="score", thread=None)
def on_score(e, s):
    assert scoring.band_for(120) == scoring_pkg.band_for(120) == band_for(120) == "high"
    return [call("classify_score", score=int(e.text))]

@app.on_tool_done("classify_score")
def on_classified(e, s):
    return [diagnostics.export(limit=5), reply("owner", f"band:{e.result['band']}")]

@app.on_tool_done("diagnostics.export")
def on_diag(e, s):
    return [reply("owner", f"diag_runs:{len(e.result['runs'])}")]

on_event, before_tool = app.bind()
"""
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "owner",
            {
                "bundle": {
                    "souk.py": program,
                    "guide.md": "Bundle lib and diagnostics test.",
                    "lib/scoring.py": helper_lib,
                }
            },
        )
        e = host.engines[created["souk_id"]]
        host.call(
            "owner", "souk_send", {"souk_id": e.souk, "text": "150", "kind": "score"}
        )
        inbox = host.call("owner", "souk_inbox", {"souk_id": e.souk})
        inbox_blob = json.dumps(inbox)
        assert "band:high" in inbox_blob
        assert "diag_runs:0" in inbox_blob
        guide = json.dumps(host.call("owner", "souk_guide", {"souk_id": e.souk}))
        assert "diagnostics.export" in guide

        # Disallowed builtin inside lib/*.py is rejected at bundle validation naming the lib file.
        with pytest.raises(ValueError, match=r"lib/bad\.py line 1 uses `open`"):
            host.create(
                "owner",
                {
                    "bundle": {
                        "souk.py": "import lib.bad\n" + program,
                        "guide.md": "Bad lib test.",
                        "lib/scoring.py": helper_lib,
                        "lib/bad.py": "x = open\n",
                    }
                },
            )


def test_ops_token_allows_invites_without_enabling_operator_reads(tmp_path):
    ops_token = "strictly-non-reading-ops-token"
    with managed_host(tmp_path, SOUKS, environment="prod") as host:
        host.operator_token_sha256 = ""
        host.ops_token_sha256 = hashlib.sha256(ops_token.encode()).hexdigest()
        created = host.create(
            "owner",
            {
                "bundle": {
                    "souk.py": (
                        "from souk import allow, deny\n"
                        'ROLES = ("member",)\n'
                        'CREATOR_ROLES = ("member",)\n'
                        "def on_event(e, s): return []\n"
                        'def before_tool(c, s): return deny("no") if c.tool == "revise" else allow()\n'
                    ),
                    "guide.md": "Private room.",
                }
            },
        )
        sid = created["souk_id"]
        with serve_host(host) as server:

            def http(path, body=None, token=ops_token):
                data = None if body is None else json.dumps(body).encode()
                req = Request(f"http://127.0.0.1:{server.server_port}{path}", data)
                req.add_header("Authorization", "Bearer " + token)
                try:
                    with urlopen(req, timeout=10) as resp:
                        return resp.status, json.loads(resp.read())
                except HTTPError as err:
                    return err.code, json.loads(err.read())

            status_inv, inv = http(
                "/api/operator/network-invites", {"count": 1, "days": 1}
            )
            assert status_inv == 200 and isinstance(inv, list) and len(inv) == 1

            # Zero read capability: operator read and debug_read request routes remain 404.
            status_read, _ = http("/api/operator/souks")
            assert status_read == 404
            status_req, _ = http(
                f"/api/operator/souks/{sid}/request", {"question": "debug", "days": 1}
            )
            assert status_req == 404
