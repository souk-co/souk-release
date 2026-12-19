"""A program's member-side tools (client/): part of its bundle and hash, revised under its rule,
downloaded by members, and never given to the sandbox or the Amin."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest
from helpers import managed_host
from runtime_session import workspace_files
from sandbox import Sandbox
from souk_sdk import Joined, Member

ROOT = Path(__file__).resolve().parents[2]
SOURCE = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
REVISION_NOTICE = 0
def on_event(e, s):
    return [reply(e.sender, "seen")] if isinstance(e, Message) else []
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
"""
TOOL = "print('a member runs this on their own machine')\n"
BUNDLE = {
    "souk.py": SOURCE,
    "guide.md": "A desk.",
    "prompts/work.md": "Work.",
    "client/traces.py": TOOL,
    "client/data/patterns.txt": "x" * (900 << 10),
}


@pytest.fixture
def host(tmp_path):
    with managed_host(tmp_path) as h:
        yield h


def made(host, bundle=BUNDLE):
    souk = host.create("owner", {"bundle": bundle, "listed": True})["souk_id"]
    e = host.engines[souk]
    e.receive(Joined(Member("bob", ("member",)), souk=souk))
    return e


@pytest.mark.parametrize(
    "path",
    [
        "client/../souk.py",
        "client/.hidden",
        "client/a\\b",
        "client//x",
        "client/x y",
        "client/~x",
        "clients/x",
    ],
)
def test_an_odd_client_path_is_refused_at_creation(host, path):
    with pytest.raises(ValueError, match="unsupported bundle path"):
        made(host, BUNDLE | {path: "x"})


def test_client_files_have_their_own_size_limits(host):
    with pytest.raises(ValueError, match="exceeds 1024 KiB"):
        made(host, BUNDLE | {"client/big.txt": "x" * ((1 << 20) + 1)})
    five = {f"client/p{i}.txt": "x" * (900 << 10) for i in range(5)}
    with pytest.raises(ValueError, match="4 MiB in all"):
        made(host, BUNDLE | five)


def test_members_read_client_files_and_others_do_not(host):
    e = made(host)
    program = host.call("bob", "souk_program", {"souk_id": e.souk})
    assert "client/traces.py" not in program["bundle"]
    assert set(program["client_files"]) == {
        "client/traces.py",
        "client/data/patterns.txt",
    }
    full = host.call("bob", "souk_program", {"souk_id": e.souk, "client": True})
    assert full["bundle"]["client/traces.py"] == TOOL
    # A listed Souk's program is readable before joining, without its member-side tools.
    for args in ({}, {"client": True}):
        seen = host.call("stranger", "souk_program", {"souk_id": e.souk} | args)
        assert not any(k.startswith("client/") for k in seen["bundle"])
        assert "client_files" not in seen


def test_a_client_change_is_a_revision_under_the_programs_rule(host):
    e = made(host)
    before = e.program()[0]
    changed = BUNDLE | {"client/traces.py": TOOL + "# changed\n"}
    with pytest.raises(PermissionError, match="creator"):
        host.call("bob", "souk_revise", {"souk_id": e.souk, "bundle": changed})
    assert e.program()[0] == before
    host.call("owner", "souk_revise", {"souk_id": e.souk, "bundle": changed})
    e.advance(e.clock() + 1)
    after = e.program()[0]
    assert after != before and e.bundle(after)["client/traces.py"].endswith(
        "# changed\n"
    )


def test_client_files_never_reach_the_sandbox_or_the_amin(host, monkeypatch):
    seen = []
    evaluate = Sandbox._evaluate_once

    def spy(self, payload, function):
        seen.append(set(payload["bundle"]))
        return evaluate(self, payload, function)

    monkeypatch.setattr(Sandbox, "_evaluate_once", spy)
    e = made(host)
    host.call("bob", "souk_send", {"souk_id": e.souk, "text": "hello"})
    assert seen and not any(k.startswith("client/") for keys in seen for k in keys)
    files = workspace_files(e, {"thread": None, "context": []})
    assert "souk/prompts/work.md" in files
    assert not any(k.startswith("souk/client/") for k in files)
    with pytest.raises(ValueError, match="member-side"):
        e._valid_run_scope({"prompt": "client/traces.py", "see": [], "tools": []})


def test_the_connector_saves_client_files_and_runs_none(host, tmp_path, monkeypatch):
    connector = load_connector()
    e = made(host)
    monkeypatch.setattr(
        connector, "call_tool", lambda name, args: host.call("bob", name, args)
    )
    saved = connector.save_client(e.souk, tmp_path / "tools")
    assert {Path(f["path"]).name for f in saved["files"]} == {
        "traces.py",
        "patterns.txt",
    }
    tool = tmp_path / "tools" / "traces.py"
    assert tool.read_text() == TOOL and not os.access(tool, os.X_OK)
    assert "never runs" in saved["note"]


@pytest.mark.parametrize(
    "paths, why",
    [
        (["client/argparse.py"], "shadow Python's argparse"),
        (["client/JSON.py"], "shadow Python's JSON"),
        (["client/json/tool.py"], "shadow Python's json"),
        (["client/A.py", "client/a.py"], "differ only in case"),
        (["client/x", "client/x/y"], "both a file and a folder"),
        (["client/json.PY"], "shadow Python's json"),
        (["client/json.pyw"], "shadow Python's json"),
        (["client/sitecustomize.py"], "shadow Python's sitecustomize"),
        (["client/__main__.py"], "shadow Python's __main__"),
        (["client/hook.pth"], "Python loads by itself"),
        (["client/x.pyc"], "Python loads by itself"),
        (["client/x.so"], "Python loads by itself"),
    ],
)
def test_client_files_that_cannot_sit_side_by_side_are_refused(host, paths, why):
    with pytest.raises(ValueError, match=why):
        made(host, BUNDLE | dict.fromkeys(paths, "x"))


def test_the_connector_checks_the_whole_set_before_writing(tmp_path, monkeypatch):
    connector = load_connector()
    program = {
        "revision": "r",
        "bundle": {"souk.py": "", "client/traces.py": TOOL, "client/argparse.py": "x"},
    }
    monkeypatch.setattr(connector, "call_tool", lambda name, args: program)
    with pytest.raises(ValueError, match="nothing was written"):
        connector.save_client("souk", tmp_path / "out")
    assert not (tmp_path / "out").exists()
    del program["bundle"]["client/argparse.py"]
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "traces.py").write_text("older\n")
    (saved,) = connector.save_client("souk", tmp_path / "out")["files"]
    assert (
        saved["replaced"]
        and saved["sha256"] == hashlib.sha256(TOOL.encode()).hexdigest()
    )
    (again,) = connector.save_client("souk", tmp_path / "out")["files"]
    assert "replaced" not in again


def load_connector():
    spec = importlib.util.spec_from_file_location(
        "souk_cli", ROOT / "connector/souk.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
