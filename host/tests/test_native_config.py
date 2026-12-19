"""Tests for native CONFIG creation/revision, CONFIG-resolved harnesses, and relay_peers."""

from __future__ import annotations

from pathlib import Path

import pytest
from helpers import managed_host
from program_audit import audit_information_flow
from sandbox import apply_bundle_config, declared_harnesses, with_config
from souk_relay import peers_of

PROGRAM = """
from souk import Message, allow, creator_only, reply, run

ROLES = ("owner", "member")
CREATOR_ROLES = ("owner",)
CONFIG = {
    "invite_only": False,
    "harness": None,
}

def on_event(e, s):
    if isinstance(e, Message):
        return [run("prompts/work.md", harness=CONFIG["harness"])]
    return []

def before_tool(c, s):
    if c.tool == "revise":
        return creator_only(c)
    return allow()
"""

PARENT_WITH_CHILD = {
    "souk.py": """
import souk_relay as relay
from souk import Message, allow, creator_only, reply

KITS = ("relay",)
ROLES = ("sponsor", "contributor")
CREATOR_ROLES = ("sponsor",)
REVISION_NOTICE = 86400
RELAY_PEERS = ("@children",)
CONFIG = {
    "invite_only": True,
    "relay_peers": [],
}

def on_event(e, s):
    if isinstance(e, Message):
        return [reply(e.sender, f"invite_only={CONFIG['invite_only']}")]
    return []

def before_tool(c, s):
    if c.tool == "revise":
        return creator_only(c)
    return allow()
""",
    "guide.md": "Parent guide.",
    "children/vault/souk.py": """
from souk import Message, allow, deny, run

EPHEMERAL = True
KITS = ("relay",)
ROLES = ("sponsor",)
CREATOR_ROLES = ()
RELAY_PEERS = ("@parent",)
CONFIG = {
    "harness": None,
}

def on_event(e, s):
    if isinstance(e, Message):
        return [run("prompts/eval.md", harness=CONFIG["harness"], network={"deny_out": ["0.0.0.0/0"]})]
    return []

def before_tool(c, s):
    if c.tool == "revise":
        return deny("immutable")
    return allow()
""",
    "children/vault/guide.md": "Child vault guide.",
    "children/vault/prompts/eval.md": "Evaluate privately.",
}


def test_with_config_and_declared_harnesses() -> None:
    assert declared_harnesses(PROGRAM) == {}
    updated = with_config(PROGRAM, {"invite_only": True, "harness": "claude-code"})
    assert declared_harnesses(updated) == {"claude-code": ("prompts/work.md",)}

    audit_default = audit_information_flow(PROGRAM)
    assert audit_default["external_providers"] == []
    audit_claude = audit_information_flow(updated)
    assert audit_claude["external_providers"] == ["api.anthropic.com"]

    with pytest.raises(ValueError, match="unknown config key"):
        with_config(PROGRAM, {"typo_key": True})

    bad_harness = with_config(PROGRAM, {"harness": "not-a-harness"})
    with pytest.raises(ValueError, match="run's harness must be"):
        declared_harnesses(bad_harness)


def test_apply_bundle_config_updates_root_and_child_and_relay_peers() -> None:
    patched = apply_bundle_config(
        PARENT_WITH_CHILD,
        {
            "invite_only": False,
            "harness": "claude-code",
            "relay_peers": ["peer-souk-1"],
        },
    )
    assert "'invite_only': False" in patched["souk.py"]
    assert peers_of(patched["souk.py"]) == ("@children", "peer-souk-1")
    assert declared_harnesses(patched["children/vault/souk.py"]) == {
        "claude-code": ("prompts/eval.md",)
    }


def test_create_and_revise_with_native_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROVIDER_CREDENTIAL_ENCRYPTION_KEY", "a" * 64)
    with managed_host(tmp_path, tmp_path / "templates", db="cfg.sqlite") as api:
        created = api.create(
            "owner",
            {
                "name": "Configured Pool",
                "bundle": PARENT_WITH_CHILD,
                "config": {
                    "invite_only": False,
                    "harness": "claude-code",
                    "relay_peers": ["22240db1-f290-42d9-91c2-8e65d48bc53b"],
                },
                "tool_keys": {"claude-code": "sk-ant-api03-test-key"},
            },
        )
        souk_id = created["souk_id"]
        engine = api.engines.get(souk_id)
        assert engine is not None
        active_bundle = engine.bundle(engine.program()[0])
        assert peers_of(active_bundle["souk.py"]) == (
            "@children",
            "22240db1-f290-42d9-91c2-8e65d48bc53b",
        )
        assert declared_harnesses(active_bundle["children/vault/souk.py"]) == {
            "claude-code": ("prompts/eval.md",)
        }
        # Child key forwarding picks up CONFIG["harness"] == "claude-code" automatically.
        forwarded = api._forwarded_child_keys(
            souk_id, active_bundle["children/vault/souk.py"]
        )
        assert forwarded == {"claude-code": "sk-ant-api03-test-key"}

        # Revise with --config switches child harness back to None (pure builtin TEE).
        rev = api.request_revision(
            engine,
            "owner",
            {
                "souk_id": souk_id,
                "bundle": PARENT_WITH_CHILD,
                "config": {"invite_only": True, "harness": None},
            },
        )
        assert rev.get("revision")
        revised_bundle = engine.bundle(engine.program()[0])
        assert declared_harnesses(revised_bundle["children/vault/souk.py"]) == {}
        assert peers_of(revised_bundle["souk.py"]) == ("@children",)
