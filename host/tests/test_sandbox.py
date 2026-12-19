import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from threading import Thread

import pytest
from sandbox import SAFE_BUILTINS, Sandbox, program_bundle
from souk_sdk import Timer
from test_host import BASE, engine


@pytest.mark.parametrize("function", ["run", "asdict"])
def test_sdk_functions_do_not_leak_real_builtins(function):
    source = 'from souk import *\ndef before_tool(c,s):\n    run.__globals__["__builtins__"]["__import__"]("sys")\n    return allow()'
    source = source.replace("run.__globals__", function + ".__globals__")
    assert (
        Sandbox(local_unconfined=True).evaluate(
            source,
            "before_tool",
            dict(tool="x", args={}, origin="program", thread=None, call_id="x"),
            {},
        )["kind"]
        == "deny"
    )


def test_linux_requires_isolation_probe(monkeypatch):
    import io
    import sys

    import sandbox

    source = 'raise RuntimeError("author code ran")'
    payload = dict(
        bundle={"souk.py": source}, function="on_event", argument={}, snapshot={}
    )
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))

    def unavailable():
        raise RuntimeError("seccomp unavailable")

    monkeypatch.setattr(sandbox, "limit_cpu", lambda: None)
    monkeypatch.setattr(sandbox.resource, "setrlimit", lambda *args: None)
    monkeypatch.setattr(sandbox, "confine", unavailable)
    with pytest.raises(RuntimeError, match="seccomp unavailable"):
        sandbox.child()
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    monkeypatch.setattr(sandbox, "confine", lambda: None)
    with pytest.raises(RuntimeError, match="isolation probe failed"):
        sandbox.child()


def test_kits_opt_in_and_sdk_accessors(tmp_path):
    e = engine(tmp_path)
    assert not any(x.startswith("credits.") for x in e.tools)
    source = "from souk import *\nfrom souk_credits import exit_call\ndef before_tool(c,s): return allow()"
    assert (
        e.sandbox.evaluate(
            source,
            "before_tool",
            dict(tool="x", args={}, origin="program", thread=None, call_id="x"),
            {},
        )["kind"]
        == "deny"
    )


def test_sandbox_fails_closed():
    sandbox = Sandbox(local_unconfined=True)
    argument = dict(kind="Timer", payload=asdict(Timer("test", souk="test")))
    assert sandbox.evaluate("import socket", "on_event", argument, {}) == []
    assert sandbox.evaluate('raise ValueError("bad")', "on_event", argument, {}) == []
    # A runaway program is a completed, fail-closed decision, not a retry.
    assert sandbox.evaluate("while True: pass", "on_event", argument, {}) == []
    call = dict(tool="pay", args={}, origin="program", thread=None, call_id="pay")
    assert (
        sandbox.evaluate('raise ValueError("bad")', "before_tool", call, {})["kind"]
        == "deny"
    )
    assert (
        sandbox.evaluate("while True: pass", "before_tool", call, {})["kind"] == "deny"
    )


def test_loop_does_not_hold_global_store_lock(tmp_path):
    e = engine(tmp_path, BASE.replace("return allow()", "while True: pass"))
    evaluate = e.sandbox.evaluate_result
    other_souk_read = []

    def other_souk():
        with e.store.lock:
            return e.store.view("other")

    with ThreadPoolExecutor(1) as pool:

        def evaluating(*args, **kwargs):
            # Evaluation waits for this read, so only a held store lock can time it out.
            other_souk_read.append(pool.submit(other_souk).result(timeout=10))
            return evaluate(*args, **kwargs)

        e.sandbox.evaluate_result = evaluating
        call = {"member": "alice", "text": "secret"}
        result = e.guarded(None, "reply", call, call_id="loop")
    assert other_souk_read and other_souk_read[0] is not None
    assert result["state"] == "denied"


def test_blocked_program_is_a_completed_fail_closed_decision(monkeypatch):
    import sandbox

    monkeypatch.setattr(sandbox, "TIMEOUT", 1)
    blocks = (
        "import json\ndef on_event(e, s):\n"
        '    json.loads.__globals__["__builtins__"]["__import__"]("threading").Event().wait()\n'
        "    return []"
    )
    argument = dict(kind="Timer", payload=asdict(Timer("test", souk="test")))
    # Waiting uses no CPU; the wall clock ends it with no retry.
    assert (
        Sandbox(local_unconfined=True).evaluate(blocks, "on_event", argument, {}) == []
    )


def test_oversized_result_fails_closed():
    sandbox = Sandbox(local_unconfined=True)
    huge = "from souk import *\ndef before_tool(c,s): return modify(x='a' * (17 << 20))"
    call = dict(tool="x", args={}, origin="program", thread=None, call_id="x")
    assert sandbox.evaluate(huge, "before_tool", call, {}) == {
        "kind": "deny",
        "args": {"reason": "sandbox failure"},
    }
    small = huge.replace("17 << 20", "1")
    assert sandbox.evaluate(small, "before_tool", call, {})["kind"] == "modify"


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_AS is enforced on Linux")
def test_memory_bomb_fails_closed():
    bomb = "def on_event(e,s):\n    x = 'a' * (2 << 30)\n    return []"
    argument = dict(kind="Timer", payload=asdict(Timer("test", souk="test")))
    assert Sandbox().evaluate(bomb, "on_event", argument, {}) == []


def test_action_list_over_limit_is_rejected_not_truncated():
    sandbox = Sandbox(local_unconfined=True)
    argument = dict(kind="Timer", payload=asdict(Timer("test", souk="test")))
    source = "from souk import *\ndef on_event(e,s): return [store({})] * {n}"
    assert (
        len(sandbox.evaluate(source.replace("{n}", "64"), "on_event", argument, {}))
        == 64
    )
    assert sandbox.evaluate(source.replace("{n}", "65"), "on_event", argument, {}) == []


def test_kits_must_not_repeat():
    from sandbox import declared_kits

    with pytest.raises(ValueError, match="KITS"):
        declared_kits('KITS = ("credits", "credits")')


CALL = dict(tool="x", args={}, origin="program", thread=None, call_id="x")
EVENT = dict(kind="Timer", payload=asdict(Timer("test", souk="test")))


def test_a_dead_launcher_doesnt_turn_a_guard_into_a_denial():
    sandbox = Sandbox(local_unconfined=True)
    program = "from souk import *\ndef before_tool(c,s): return allow()"
    assert sandbox.evaluate(program, "before_tool", CALL, {})["kind"] == "allow"
    sandbox.idle[0].process.kill()
    sandbox.idle[0].process.wait()
    assert sandbox.evaluate(program, "before_tool", CALL, {})["kind"] == "allow"


def test_each_evaluation_starts_clean():
    sandbox = Sandbox(local_unconfined=True)
    taint = "from souk import *\nimport souk\nsouk.MARK = 1\ndef before_tool(c,s): return allow()"
    check = 'from souk import *\nimport souk\ndef before_tool(c,s): return deny("leak") if getattr(souk, "MARK", None) else allow()'
    assert sandbox.evaluate(taint, "before_tool", CALL, {})["kind"] == "allow"
    launcher = sandbox.idle[0].process.pid
    # A runaway program dies in its child; the launcher keeps serving clean children.
    assert (
        sandbox.evaluate("while True: pass", "before_tool", CALL, {})["kind"] == "deny"
    )
    assert sandbox.evaluate(check, "before_tool", CALL, {})["kind"] == "allow"
    assert sandbox.idle[0].process.pid == launcher


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
def test_confined_child_holds_only_its_own_pipes():
    sandbox = Sandbox()
    assert sandbox.evaluate("def on_event(e,s): return []", "on_event", EVENT, {}) == []
    launcher = sandbox.idle[0].process.pid
    busy = Thread(
        target=sandbox.evaluate,
        args=("def on_event(e,s):\n    while True: pass", "on_event", EVENT, {}),
    )
    busy.start()
    children = Path(f"/proc/{launcher}/task/{launcher}/children")
    deadline, fds = time.monotonic() + 1.5, None
    while fds != [0, 1, 2] and time.monotonic() < deadline:
        for child in children.read_text().split():
            try:
                fds = sorted(int(f.name) for f in Path(f"/proc/{child}/fd").iterdir())
            except FileNotFoundError:
                pass
        time.sleep(0.01)
    # Before the program runs, the child has closed the host socket and every other fd.
    assert fds == [0, 1, 2]
    busy.join()


def test_validation_rejects_undefined_names_even_with_star_import():
    source = "from souk import *\ndef on_event(e, s): return hasattr(e, 'text')"
    with pytest.raises(ValueError, match=r"souk.py line 2 uses `hasattr`"):
        Sandbox(local_unconfined=True).evaluate(source, "validate", {}, {})


def test_validation_lists_every_problem_with_its_fix():
    source = (
        "ROLES = ('member',)\n"
        "def on_event(e, s):\n"
        "    data = json.loads(e.text)\n"
        "    return [reply(e.sender, format(data))]\n"
    )
    with pytest.raises(ValueError, match="uses `json`") as refused:
        Sandbox(local_unconfined=True).evaluate(source, "validate", {}, {})
    assert str(refused.value).removeprefix("program failed to load: ").split("\n") == [
        "souk.py line 3 uses `json`, which isn't imported: add `import json`",
        "souk.py line 4 uses `reply`, which isn't imported: add `from souk import reply`",
        "souk.py line 4 uses `format`, which programs can't use (allowed builtins: "
        + ", ".join(n for n in SAFE_BUILTINS if not n.startswith("__"))
        + ")",
    ]


@pytest.mark.parametrize(
    "body",
    [
        "    return [missing(item) for item in []]",
        "    def nested():\n        return missing\n    return nested()",
        # Deleting a name doesn't define it.
        "    del missing\n    return missing",
    ],
)
def test_validation_rejects_undefined_nested_names(body):
    with pytest.raises(ValueError, match="uses `missing`"):
        Sandbox(local_unconfined=True).evaluate(
            "def on_event(e, s):\n" + body, "validate", {}, {}
        )


def test_validation_accepts_a_conditional_star_import():
    source = (
        "if True:\n    from souk import *\ndef on_event(e, s):\n    return [store(e)]\n"
        "def before_tool(c, s):\n    return allow()"
    )
    Sandbox(local_unconfined=True).evaluate(source, "validate", {}, {})


def test_validation_accepts_bindings():
    source = """
from souk import *
import math as maths
from json import loads
value = 1
class Thing:
    pass
def helper(parameter, *args, **kwargs):
    global value
    local = [item for item in args]
    try:
        value = loads("1")
    except ValueError as error:
        local = str(error)
    match parameter:
        case {"x": captured, **rest}:
            return captured, rest
    return local, kwargs, maths.pi, Thing

def on_event(e, s):
    return [store(e)]
def before_tool(c, s):
    return allow()
"""
    assert Sandbox(local_unconfined=True).evaluate(source, "validate", {}, {}) is None


@pytest.mark.parametrize(
    "path",
    sorted((Path(__file__).resolve().parents[2] / "templates").glob("*/souk.py")),
    ids=str,
)
def test_templates_have_no_undefined_names(path):
    assert (
        Sandbox(local_unconfined=True).evaluate(path.read_text(), "validate", {}, {})
        is None
    )


def test_exception_type_cannot_carry_member_text(tmp_path):
    from test_host import message

    e = engine(
        tmp_path,
        BASE.replace(
            "    return []",
            "    if isinstance(e, Message): raise type(e.text, (Exception,), {})()\n    return []",
        ),
    )
    message(e, None, "private-marker")
    errors = [
        x["payload"]["error"]
        for x in e.store.events(e.souk)
        if x["kind"] == "ProgramError"
    ]
    assert errors and all(x.startswith("Exception at souk.py line ") for x in errors)
    assert "private-marker" not in str(errors)


@pytest.mark.parametrize("function", ["on_event", "before_tool", "schedules"])
@pytest.mark.parametrize(
    "error",
    [
        "private-marker",
        "ValueError at souk.py line 1234567890",
        "ValueError at souk.py line 123456789",
        {"secret": "private-marker"},
    ],
)
def test_child_diagnostics_are_untrusted(monkeypatch, function, error):
    sandbox = Sandbox(local_unconfined=True)
    monkeypatch.setattr(
        sandbox,
        "run",
        lambda payload: (0, json.dumps({"program_error": error}).encode(), b""),
    )
    assert sandbox.evaluate_result(BASE, function, {}, {})[1] == "program error"


def test_child_writing_forged_error_to_stdout():
    source = """import json
def on_event(e, s):
    load = json.dumps.__globals__["__builtins__"]["__import__"]
    out = load("sys").stdout
    out.write('{"program_error": "private-marker"}')
    out.flush()
    load("os")._exit(0)
"""
    result, error = Sandbox(local_unconfined=True).evaluate_result(
        source,
        "on_event",
        dict(kind="Timer", payload=dict(name="test", souk="test")),
        {},
    )
    assert result == [] and error == "program error"


def test_the_deploy_probe_program_passes_validation():
    import ast
    import re
    from pathlib import Path

    script = Path(__file__).parents[2] / "deploy/host/seccomp-probe.sh"
    source = re.search(r"evaluate\(\s*(\".*?\"),\s*\"validate\"", script.read_text())
    Sandbox(local_unconfined=True).evaluate(
        ast.literal_eval(source[1]), "validate", {}, {}
    )


def test_a_missing_sdk_import_says_what_to_import():
    source = (
        "def on_event(e, s):\n    return []\ndef before_tool(c, s):\n    return allow()"
    )
    with pytest.raises(ValueError, match="from souk import allow"):
        Sandbox(local_unconfined=True).evaluate(source, "validate", {}, {})


def test_module_base_exception_is_a_program_error():
    sandbox = Sandbox(local_unconfined=True)
    source = "raise Exception.__base__()"
    result, diagnostic = sandbox.evaluate_result(source, "on_event", {}, {})
    assert result == [] and diagnostic == "Exception at souk.py line 1"
    with pytest.raises(ValueError, match="Exception at souk.py line 1"):
        sandbox.evaluate(source, "validate", {}, {})


def test_validation_child_failure_hides_host_paths(monkeypatch):
    sandbox = Sandbox(local_unconfined=True)
    monkeypatch.setattr(sandbox, "run", lambda payload: (1, b"", b"/private/host/path"))
    with pytest.raises(
        ValueError, match="program child exited unsuccessfully"
    ) as error:
        sandbox.evaluate("", "validate", {}, {})
    assert "/private/host/path" not in str(error.value)


def test_a_program_that_ends_its_own_process_gets_an_error_not_a_retry():
    # The compiler's warnings reach stderr before the program starts.
    source = (
        "1 is 1\n" * 400
        + """from souk import reply
def on_event(e, s):
    reply.__globals__["dataclass"].__globals__["sys"].modules["os"]._exit(1)
def before_tool(c, s):
    return None
"""
    )
    event = {"kind": "Tick", "payload": {"name": "n", "souk": "s"}}
    result = Sandbox(local_unconfined=True).evaluate_result(
        source, "on_event", event, {}
    )
    assert result == ([], "program ended without a result")


def test_a_bundle_is_compiled_once_and_a_broken_one_still_reports_its_error():
    sandbox = Sandbox(local_unconfined=True)
    source = 'SCHEDULES = [{"name": "a"}]\n\n\ndef on_event(e, s):\n    return []\n\n\ndef before_tool(c, s):\n    return allow()\n'
    bundle = program_bundle("from souk import allow\n\n" + source)
    assert sandbox.evaluate(bundle, "schedules", None, {}) == [{"name": "a"}]
    (made,) = sandbox.compiled_code.values()
    assert set(made) == {"souk.py", "kits", "imports"}
    calls = []
    once = sandbox._evaluate_once
    sandbox._evaluate_once = lambda payload, function: (
        calls.append(function),
        once(payload, function),
    )[1]
    assert sandbox.evaluate(bundle, "schedules", None, {}) == [{"name": "a"}]
    assert calls == ["schedules"]
    broken = {"souk.py": "1 / 0\n"}
    result, why = sandbox.evaluate_result(
        broken, "on_event", {"kind": "Tick", "payload": {}}, {}
    )
    assert result == [] and why


def test_the_host_image_holds_every_kit_a_program_may_declare():
    """Dev's host imports each kit at start: one missing from the image stops it."""
    from sandbox import KITS_AVAILABLE

    image = (Path(__file__).parents[2] / "deploy/host/Dockerfile").read_text()
    path = next(line for line in image.splitlines() if "PYTHONPATH=" in line)
    for kit in KITS_AVAILABLE:
        assert f"COPY --from=souk /kit/{kit}" in image, kit
        assert f"/souk/kit/{kit}:" in path, kit
