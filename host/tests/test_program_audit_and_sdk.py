"""Tests for SDK ergonomics (s.get, schema=, creator_only/unanimous, Machine auto-flags)
and static AST information-flow / taint / bit-capacity verification."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from helpers import managed_host
from program_audit import audit_information_flow
from souk_sdk import Joined, Member

SOUKS = Path(__file__).resolve().parents[2] / "templates"


def test_sdk_ergonomics_get_schema_governance_and_auto_state_flags(
    tmp_path: Path,
) -> None:
    source = textwrap.dedent(
        """
        from souk import (
            Egress,
            Machine,
            admit,
            creator_only,
            open_thread,
            reply,
            store,
        )

        ROLES = ("owner", "member")
        CREATOR_ROLES = ("owner",)

        app = Machine(
            states=("open", "done"),
            initial="open",
            terminal=("done",),
            governance=lambda c, s: creator_only(c),
            # Deliberately omit thread.set_flag / thread.clear_flag: Machine auto-adds them.
            program_tools=("admit", "open_thread", "reply", "store"),
            egress=Egress(
                allow_freeform_reply=False,
                allowed_findings={"check": ("pass", "fail")},
                finite_fields={"ok": (True, False)},
            ),
        )

        @app.on_message(
            kind="config",
            role="owner",
            thread=None,
            schema={"limit": int, "label": (str, "default"), "enabled": (bool, True)},
        )
        def on_config(e, s, data):
            return [
                store(data, resident=True, key="cfg"),
                reply(e.sender, f"saved:{data['limit']}:{data['label']}:{data['enabled']}"),
            ]

        @app.on_message(kind="read_cfg", role="owner", thread=None)
        def on_read(e, s):
            cfg = s.get("cfg", {"limit": -1})
            return [reply(e.sender, f"limit={cfg['limit']}")]

        @app.on_message(kind="close", role="owner", thread=None)
        def on_close(e, s):
            t = s.thread_for("main")
            if t is None:
                return [open_thread(members=(e.sender,), key="main")]
            return [*app.set_state(t, "done"), reply(e.sender, "closed")]

        on_event, before_tool = app.bind()
        """
    )
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        sid = host.create(
            "owner", {"bundle": {"souk.py": source, "guide.md": "Guide."}}
        )["souk_id"]
        # 1. Valid schema payload with defaults
        host.call(
            "owner",
            "souk_send",
            {"souk_id": sid, "kind": "config", "text": json.dumps({"limit": 7})},
        )
        # 2. Rejects bool for int & missing required field cleanly (no ProgramError)
        host.call(
            "owner",
            "souk_send",
            {"souk_id": sid, "kind": "config", "text": json.dumps({"limit": True})},
        )
        host.call(
            "owner",
            "souk_send",
            {"souk_id": sid, "kind": "config", "text": "not-json"},
        )
        # 3. s.get("cfg") reads stored config in O(1)
        host.call(
            "owner", "souk_send", {"souk_id": sid, "kind": "read_cfg", "text": ""}
        )
        # 4. Machine state transition works even when thread.set_flag was omitted from program_tools
        host.call("owner", "souk_send", {"souk_id": sid, "kind": "close", "text": ""})
        host.call("owner", "souk_send", {"souk_id": sid, "kind": "close", "text": ""})

        inbox = json.dumps(host.call("owner", "souk_inbox", {"souk_id": sid}))
        assert "saved:7:default:True" in inbox
        assert "must be int, not bool" in inbox
        assert "invalid JSON" in inbox
        assert "limit=7" in inbox
        assert "closed" in inbox

        # 5. souk_program includes static information_flow audit
        prog: dict[str, Any] = host.call("owner", "souk_program", {"souk_id": sid})
        flow = prog["information_flow"]
        assert flow["verdict"] == "verified_airgapped_bounded"
        assert (
            flow["egress"]["bits_per_output"] == 2
        )  # 2 states * 2 bools = 4 -> 2 bits


def test_static_taint_verifier_distinguishes_airgapped_vs_direct_leak_vs_cli() -> None:
    clean_dataroom = textwrap.dedent(
        """
        from souk import Egress, Machine, open_thread, reply, store, unanimous

        ROLES = ("seller", "buyer")
        MAX_QUERIES_PER_BUYER = 10
        METRIC_BANDS = ("low", "mid", "high")
        CONC_BANDS = ("lt_15", "15_30", "gt_30", "na")

        app = Machine(
            states=("running", "closed"),
            initial="running",
            terminal=("closed",),
            governance=lambda c, s: unanimous(s),
            egress=Egress(
                allow_freeform_reply=False,
                allowed_findings={"diligence": ("answered", "insufficient_data")},
                finite_fields={
                    "metric_band": METRIC_BANDS,
                    "concentration_band": CONC_BANDS,
                    "meets_covenant": (True, False),
                },
            ),
        )

        def _docs(s):
            return {r["doc_id"]: r["content"] for r in s.resident_fields("doc_id", "content")}

        @app.on_message(kind="upload", role="seller", thread=None)
        def on_upload(e, s):
            return [store({"doc_id": "a", "content": e.text}, resident=True, sealed=("content",))]

        @app.on_message(kind="query", role="buyer", thread=None)
        def on_query(e, s):
            docs = _docs(s)
            return [open_thread(members=(e.sender,)), app.run("prompts/d.md", thread="new", files=docs)]

        on_event, before_tool = app.bind()
        """
    )
    clean = audit_information_flow(clean_dataroom)
    assert clean["verdict"] == "verified_airgapped_bounded"
    assert clean["sealed_fields"] == ["content"]
    assert clean["airgapped_enclave_mounts"] == 1
    assert clean["taint_findings"] == []
    # 2 states * 3 * 4 * 2 = 48 combinations -> ceil(log2(48)) = 6 bits/output; 6 * 10 = 60 bits/buyer
    egress: Any = clean["egress"]
    assert egress["bits_per_output"] == 6
    assert egress["max_bits_per_member"] == 60

    leaky_program = clean_dataroom.replace(
        'return [open_thread(members=(e.sender,)), app.run("prompts/d.md", thread="new", files=docs)]',
        "return [reply(e.sender, str(docs))]",
    )
    leaked = audit_information_flow(leaky_program)
    assert leaked["verdict"] == "review_required"
    findings: Any = leaked["taint_findings"]
    assert any(
        f["severity"] == "high" and f["kind"] == "direct_reply_leak" for f in findings
    )

    external_cli_program = clean_dataroom.replace(
        'app.run("prompts/d.md", thread="new", files=docs)',
        'app.run("prompts/d.md", thread="new", files=docs, harness="codex")',
    )
    ext = audit_information_flow(external_cli_program)
    assert ext["verdict"] == "verified_no_direct_leak"
    assert "api.openai.com" in ext["external_providers"]
    ext_findings: Any = ext["taint_findings"]
    assert any(f["kind"] == "external_egress_taint" for f in ext_findings)

    # Field-sensitive taint: projecting a non-sealed key ("author") is clean,
    # while wrapping a sealed field inside a dict still catches the leak.
    safe_author_projection = textwrap.dedent(
        """
        from souk import allow, reply, store

        ROLES = ("member",)

        def on_event(e, s):
            if getattr(e, "kind", None) == "upload":
                return [store({"author": e.sender.id, "code": e.text}, resident=True, sealed=("code",))]
            rows = s.resident_fields("author", "code")
            authors = [row["author"] for row in rows]
            return [reply(e.sender, f"Authors: {len(authors)}")]

        def before_tool(c, s):
            return allow()
        """
    )
    assert audit_information_flow(safe_author_projection)["taint_findings"] == []

    wrapped_secret_leak = safe_author_projection.replace(
        'authors = [row["author"] for row in rows]\n    return [reply(e.sender, f"Authors: {len(authors)}")]',
        'box = {"safe_name": rows[0]["code"]}\n    return [reply(e.sender, box["safe_name"])]',
    )
    assert wrapped_secret_leak != safe_author_projection
    wrapped_res = audit_information_flow(wrapped_secret_leak)
    assert wrapped_res["verdict"] == "review_required"
    wrapped_findings: Any = wrapped_res["taint_findings"]
    assert any(f["kind"] == "direct_reply_leak" for f in wrapped_findings)


def test_program_attestation_includes_information_flow(tmp_path: Path) -> None:
    from sealing import SealingKey

    source = textwrap.dedent(
        """
        from souk import Egress, Machine, creator_only

        ROLES = ("member",)
        CREATOR_ROLES = ("member",)
        app = Machine(
            states=("open",),
            initial="open",
            governance=lambda c, s: creator_only(c),
            egress=Egress(
                allow_freeform_reply=False,
                allowed_findings={"verdict": ("yes", "no")},
                finite_fields={"ok": (True, False)},
            ),
        )
        on_event, before_tool = app.bind()
        """
    )
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        host.sealing = SealingKey(
            bytes(range(32)),
            quote_fn=lambda rd: {"quote": "00" * 32, "event_log": "[]"},
        )
        sid = host.create(
            "owner",
            {"bundle": {"souk.py": source, "guide.md": "Guide."}, "listed": True},
        )["souk_id"]
        host.engines[sid].receive(Joined(Member("owner", ("member",)), souk=sid))
        att = host.program_attestation(sid)
        flow: Any = att["information_flow"]
        assert flow["verdict"] == "verified_airgapped_bounded"
        assert flow["egress"]["bits_per_output"] == 2
