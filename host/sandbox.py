"""Fresh JSON child per evaluation, forked from a pre-loaded launcher. Local unconfined mode is explicitly opt-in.

Seccomp is the security boundary for program execution: it blocks file access and
network I/O. SAFE_BUILTINS and restricted_import are a lint, not an isolation
boundary; they do not prevent clock access or enforce deterministic programs.
"""

import ast
import base64
import dataclasses
import functools
import hashlib
import importlib.util
import json
import logging
import marshal
import os
import re
import resource
import selectors
import signal
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Literal, cast, overload

# Names for annotations only: the launcher runs this file, and must import nothing more.
if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence
    from ctypes import CDLL
    from types import CodeType, ModuleType

    from shapes import (
        JSON,
        ActionRow,
        EvaluationRequest,
        GuardDecision,
        JSONValue,
        PrepareRequest,
        RevisionRow,
        ToolSpec,
    )
    from souk_sdk import Call

    # souk_sdk._TOOLS: each @tool's spec and function.
    SdkTools = dict[str, tuple[JSON, Callable[..., object]]]

# Trust-boundary limits for author code (anyone may create a Souk); each fails closed.
TIMEOUT = 10
CPU_SECONDS = 2
MEMORY_LIMIT = 1 << 30
MEMORY_EXIT = 3
# No member can send more than 16 MiB into a Souk (the HTTP request bound).
RESULT_LIMIT = 16 << 20
ACTION_LIMIT = 64
# The child writes this to stderr when program code is about to run: after it, a death is the program's.
STARTED = b"\x01"
ERROR_TYPES = (
    Exception,
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    RuntimeError,
    NameError,
    UnboundLocalError,
    ZeroDivisionError,
    OverflowError,
    AssertionError,
    ImportError,
    StopIteration,
    OSError,
    SyntaxError,
)
ERROR_NAMES: dict[type[BaseException], str] = {cls: cls.__name__ for cls in ERROR_TYPES}
ERROR_PATTERN = re.compile(
    r"(?:"
    + "|".join(ERROR_NAMES.values())
    + r")(?: at souk\.py line (?P<line>[1-9][0-9]{0,8}))?"
)
DECISIONS = {"allow", "deny", "modify", "approve_by"}
FILE_LIMIT = 64 << 10
# souk.py alone may be larger: it is compiled once per bundle (Sandbox.compiled), and the host
# parses it for its declarations at 0.15 ms per KiB.
PROGRAM_LIMIT = 256 << 10
# Bundles whose compiled code a Sandbox keeps (Sandbox.compiled), least recently used out first.
COMPILED_KEPT = 256
# Above tool_fetch's URL, header and body limits together: the child sends this instead.
FETCH_REQUEST_LIMIT = 96 << 10
OVERSIZED_FETCH = "oversized"
SAFE_BUILTINS = (
    "__build_class__",
    "object",
    "type",
    "property",
    "next",
    "getattr",
    "KeyError",
    "frozenset",
    "isinstance",
    "len",
    "range",
    "enumerate",
    "zip",
    "min",
    "max",
    "sum",
    "all",
    "any",
    "sorted",
    "reversed",
    "str",
    "int",
    "float",
    "bool",
    "dict",
    "list",
    "tuple",
    "set",
    "abs",
    "round",
    "ValueError",
    "Exception",
)


MISSING_ON_EVENT = "program must define on_event(e, s)"
MISSING_BEFORE_TOOL = (
    "program must define before_tool(c, s), which guards every action: "
    "return allow() to let one through"
)


class EvaluationUnavailable(RuntimeError):
    """The child did not complete; delivery may retry without a decision."""


def check_names(
    source: "str | ast.Module",
    modules: "Mapping[str | None, ModuleType]",
    filename: str = "souk.py",
) -> None:
    tree = ast.parse(source) if isinstance(source, str) else source
    defined = set(SAFE_BUILTINS) | {
        "__import__",
        "__name__",
        "__builtins__",
        "__doc__",
        "__annotations__",
        "__class__",
        "__module__",
        "__qualname__",
    }
    # Bindings anywhere count: this catches typos without pretending to resolve scopes.
    for node in ast.walk(tree):
        defined.update(param.name for param in getattr(node, "type_params", ()))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            defined.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.arg):
            defined.add(node.arg)
        elif (
            isinstance(node, ast.ExceptHandler)
            and node.name
            or isinstance(node, (ast.MatchAs, ast.MatchStar))
            and node.name
        ):
            defined.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            defined.add(node.rest)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if isinstance(node, ast.ImportFrom) and alias.name == "*":
                    # A relative import's module is None, which no entry has.
                    module = modules.get(node.module)
                    if module is not None:
                        defined.update(
                            getattr(
                                module,
                                "__all__",
                                [
                                    name
                                    for name in vars(module)
                                    if not name.startswith("_")
                                ],
                            )
                        )
                else:
                    defined.add(alias.asname or alias.name.split(".")[0])
    # Every problem at once, first use of each name: an author fixes a draft in one revision.
    found: dict[str, tuple[tuple[int, int], str]] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id not in defined
            and (
                node.id not in found
                or (node.lineno, node.col_offset) < found[node.id][0]
            )
        ):
            if hasattr(modules.get("souk"), node.id):
                fix = f"which isn't imported: add `from souk import {node.id}`"
            elif node.id in modules:
                fix = f"which isn't imported: add `import {node.id}`"
            else:
                fix = (
                    "which programs can't use (allowed builtins: "
                    + ", ".join(n for n in SAFE_BUILTINS if not n.startswith("__"))
                    + ")"
                )
            found[node.id] = (
                (node.lineno, node.col_offset),
                f"{filename} line {node.lineno} uses `{node.id}`, {fix}",
            )
    problems = [text for _, text in sorted(found.values())]
    if problems:
        raise ValueError("\n".join(problems))


KITS_AVAILABLE = (
    "credits",
    "diagnostics",
    "relay",
)
# A kit that imports another: a new program declares both, and the one built on loads first.
KIT_NEEDS: dict[str, tuple[str, ...]] = {}


def declared(source: str, name: str) -> object:
    """Read a literal module constant without executing the program."""
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            value = node.value
            if (
                isinstance(value, ast.Call)
                and getattr(value.func, "id", None) == "dict"
                and not value.args
            ):
                return {k.arg: ast.literal_eval(k.value) for k in value.keywords}
            return ast.literal_eval(value)
    return None


def imports_tool(source: str) -> bool:
    """Whether souk.py can reach souk.tool: only such a program is asked for its tools."""
    return any(
        isinstance(node, ast.Import)
        and any(alias.name == "souk" for alias in node.names)
        or isinstance(node, ast.ImportFrom)
        and node.module == "souk"
        and any(alias.name in ("tool", "*") for alias in node.names)
        for node in ast.walk(ast.parse(source))
    )


def declared_kits(source: "str | ast.Module") -> tuple[str, ...]:
    tree = ast.parse(source) if isinstance(source, str) else source
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "KITS" for t in node.targets
        ):
            kits = ast.literal_eval(node.value)
            if not isinstance(kits, tuple) or not all(
                isinstance(k, str) and k in KITS_AVAILABLE
                for k in cast("tuple[object, ...]", kits)
            ):
                raise ValueError(
                    "KITS must be a tuple of kit names from: "
                    + ", ".join(KITS_AVAILABLE)
                )
            names = cast("tuple[str, ...]", kits)
            if len(set(names)) != len(names):
                raise ValueError("KITS must not repeat a kit")
            return names
    return ()


# A member read asks for the roles, and parsing a program each time was most of its cost.
@functools.lru_cache(maxsize=256)
def role_names(source: str, name: str) -> tuple[str, ...] | None:
    """A declared tuple of role names, or None if the program doesn't declare `name`."""
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            roles = ast.literal_eval(node.value)
            if not isinstance(roles, (list, tuple)) or not all(
                isinstance(r, str) for r in cast("Sequence[object]", roles)
            ):
                raise ValueError(f"{name} must contain role names")
            return tuple(cast("Sequence[str]", roles))
    return None


def declared_roles(source: str) -> tuple[str, ...]:
    return role_names(source, "ROLES") or ()


def declared_webhooks(source: str) -> tuple[str, ...]:
    """Literal WEBHOOKS = ("stripe", ...) names declared at top level of souk.py."""
    from webhooks import valid_hook_name

    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "WEBHOOKS" for t in node.targets
        ):
            try:
                raw = ast.literal_eval(node.value)
            except (TypeError, ValueError):
                raise ValueError(
                    "WEBHOOKS must be a literal tuple or list of names"
                ) from None
            if not isinstance(raw, (list, tuple)) or any(
                not isinstance(item, str) for item in cast("Sequence[object]", raw)
            ):
                raise ValueError("WEBHOOKS must be a literal tuple or list of names")
            return tuple(valid_hook_name(name) for name in cast("Sequence[str]", raw))
    return ()


def check_roles(source: str, roles: object) -> None:
    declared = declared_roles(source)
    if not isinstance(roles, (list, tuple)) or any(
        not isinstance(r, str) or r not in declared
        for r in cast("Sequence[object]", roles)
    ):
        raise ValueError("roles must be declared by this Souk")


def creator_roles(source: str, named: bool = True) -> tuple[str, ...] | None:
    """The roles the creator joins with: those CREATOR_ROLES names, which must be among
    ROLES. None when it names none: the creator isn't admitted, and joins as anyone does. A
    program stored before creators needed naming (`named` false) gives every role it declares
    unless it sets CREATOR_ROLES."""
    roles, chosen = declared_roles(source), role_names(source, "CREATOR_ROLES")
    if chosen is None:
        return None if named else roles
    if not set(chosen) <= set(roles):
        raise ValueError("CREATOR_ROLES must be among ROLES")
    return chosen or None


def _config_assign(source: str) -> tuple[ast.Assign, dict[str, object]] | None:
    """Return the single top-level CONFIG = {...} literal assignment and its dict, or None."""
    nodes = [
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "CONFIG" for t in node.targets)
    ]
    if not nodes:
        return None
    if len(nodes) != 1:
        raise ValueError("declare CONFIG once at top level")
    try:
        value = ast.literal_eval(nodes[0].value)
    except ValueError:
        raise ValueError("CONFIG must be a literal dict") from None
    if not isinstance(value, dict):
        raise ValueError("CONFIG must be a literal dict with string keys")
    typed_val = cast("dict[object, object]", value)
    if not all(isinstance(k, str) for k in typed_val):
        raise ValueError("CONFIG must be a literal dict with string keys")
    return nodes[0], {str(k): v for k, v in typed_val.items()}


def _replace_assign_value(source: str, node: ast.Assign, literal_text: str) -> str:
    raw = source.encode()
    lines = raw.splitlines(keepends=True)
    literal = node.value
    end_line, end_col = literal.end_lineno, literal.end_col_offset
    if end_line is None or end_col is None:
        raise ValueError("assigned literal can't be located")
    start = sum(len(x) for x in lines[: literal.lineno - 1]) + literal.col_offset
    end = sum(len(x) for x in lines[: end_line - 1]) + end_col
    return (raw[:start] + literal_text.encode() + raw[end:]).decode()


def _plain_json_object(obj: object, label: str, limit: int) -> dict[str, object]:
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be a JSON object")
    try:
        cleaned = json.loads(json.dumps(obj))
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be plain JSON") from None
    if not isinstance(cleaned, dict):
        raise ValueError(f"{label} must be a JSON object")
    typed = {str(k): v for k, v in cast("dict[object, object]", cleaned).items()}
    if len(repr(typed)) > limit:
        raise ValueError(f"{label} is too long")
    return typed


def with_config(source: str, config: object) -> str:
    """Return souk.py with its top-level CONFIG literal merged with config."""
    updates = _plain_json_object(config, "config", 16384)
    found = _config_assign(source)
    if found is None:
        raise ValueError("this program takes no config: its souk.py declares no CONFIG")
    node, defaults = found
    unknown = sorted(set(updates) - set(defaults))
    if unknown:
        raise ValueError(
            f"unknown config key(s) {', '.join(unknown)}; declared keys are "
            f"{', '.join(sorted(defaults))}"
        )
    merged = {**defaults, **updates}
    rendered = repr(merged)
    if len(rendered) > 16384:
        raise ValueError("config is too long")
    return _replace_assign_value(source, node, rendered)


def apply_bundle_config(bundle: "Mapping[str, str]", config: object) -> dict[str, str]:
    """Apply config keys across souk.py and embedded children/*/souk.py CONFIG literals."""
    updates = _plain_json_object(config, "config", 16384)
    targets: list[tuple[str, ast.Assign, dict[str, object]]] = []
    for path, text in bundle.items():
        if path == "souk.py" or (
            path.startswith("children/") and path.endswith("/souk.py")
        ):
            found = _config_assign(text)
            if found is not None:
                targets.append((path, found[0], found[1]))
    if not targets:
        raise ValueError("this program takes no config: its souk.py declares no CONFIG")
    declared_keys = {key for _, _, defaults in targets for key in defaults}
    unknown = sorted(set(updates) - declared_keys)
    if unknown:
        raise ValueError(
            f"unknown config key(s) {', '.join(unknown)}; declared keys are "
            f"{', '.join(sorted(declared_keys))}"
        )
    out = dict(bundle)
    for path, node, defaults in targets:
        scoped = {k: v for k, v in updates.items() if k in defaults}
        if not scoped:
            continue
        merged = {**defaults, **scoped}
        rendered = repr(merged)
        if len(rendered) > 16384:
            raise ValueError("config is too long")
        out[path] = _replace_assign_value(out[path], node, rendered)
    return out


def with_manifest(source: str, manifest: object) -> str:
    """The program with its MANIFEST literal replaced, for a Souk created with one."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    try:
        value = repr(json.loads(json.dumps(manifest)))
    except (TypeError, ValueError):
        raise ValueError("manifest must be plain JSON") from None
    if len(value) > 4096:
        raise ValueError("manifest is too long")
    nodes = [
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "MANIFEST" for t in node.targets)
    ]
    if len(nodes) != 1:
        raise ValueError(
            "this program takes no manifest: its souk.py declares no MANIFEST"
        )
    # ast's columns are UTF-8 byte offsets.
    raw = source.encode()
    lines = raw.splitlines(keepends=True)
    literal = nodes[0].value
    end_line, end_col = literal.end_lineno, literal.end_col_offset
    if end_line is None or end_col is None:
        raise ValueError("this template's MANIFEST can't be located")
    start = sum(len(x) for x in lines[: literal.lineno - 1]) + literal.col_offset
    end = sum(len(x) for x in lines[: end_line - 1]) + end_col
    return (raw[:start] + value.encode() + raw[end:]).decode()


def declared_revision_notice(source: str) -> int | None:
    declarations = [
        node.value
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(t, ast.Name) and t.id == "REVISION_NOTICE" for t in node.targets
        )
    ]
    if not declarations:
        return None
    if len(declarations) != 1:
        raise ValueError("declare REVISION_NOTICE once")
    try:
        notice = ast.literal_eval(declarations[0])
    except ValueError:
        notice = None
    if type(notice) is not int or notice < 0:
        raise ValueError(
            "REVISION_NOTICE must be a literal number of whole seconds, such as 604800; 0 is allowed"
        )
    return notice


def declared_run_budget(source: str, default: int | None) -> int | None:
    tree = ast.parse(source)
    # Every binding of the name anywhere, so no other form is silently ignored.
    bindings = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Name)
        and n.id == "RUN_BUDGET"
        and isinstance(n.ctx, ast.Store)
        or isinstance(n, ast.alias)
        and (n.asname or n.name) == "RUN_BUDGET"
    ]
    if not bindings:
        return default
    message = "declare RUN_BUDGET once, at top level, as RUN_BUDGET = <positive number of Amin runs> or None"
    nodes = [
        n
        for n in tree.body
        if isinstance(n, ast.Assign)
        and n.targets[0] in bindings
        and len(n.targets) == 1
    ]
    if len(bindings) != 1 or len(nodes) != 1:
        raise ValueError(message)
    try:
        budget = ast.literal_eval(nodes[0].value)
    except ValueError:
        raise ValueError(message) from None
    if budget is not None and (type(budget) is not int or budget < 1):
        raise ValueError(message)
    return budget


MODEL = re.compile(
    r"(?P<provider>[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*):(?P<name>\S{1,256})"
)


NO_MODEL_WHEN_DRIVEN = (
    "a run takes driver or model, not both: a driven run is driven by a member's own"
    " agent, so no model runs it"
)


def declared_models(source: str) -> dict[str, tuple[str | None, ...]]:
    """The models souk.py's run(..., model="<provider>:<model>") calls name, each with the
    prompt paths that use it (None where a prompt isn't a literal). The host runs no other
    model, so what members read is what runs. CLI harness runs disclose their provider via
    declared_harnesses() and may pick any model alias inside that harness."""
    cfg_found = _config_assign(source)
    cfg = cfg_found[1] if cfg_found is not None else None
    models: dict[str, list[str | None]] = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not (
            getattr(node.func, "id", None) == "run"
            or getattr(node.func, "attr", None) == "run"
        ):
            continue
        given = {k.arg: k.value for k in node.keywords}
        if "model" not in given:
            continue
        if "harness" in given:
            ok, resolved = _resolve_config_expr(given["harness"], cfg)
            if not ok or resolved is not None:
                continue
        if "driver" in given:
            raise ValueError(NO_MODEL_WHEN_DRIVEN)
        value = given["model"]
        if isinstance(value, ast.Constant) and value.value is None:
            continue
        if not (
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and MODEL.fullmatch(value.value)
        ):
            raise ValueError(
                'run\'s model must be a literal "<provider>:<model>", such as '
                '"anthropic:claude-opus-5-5", so members read which model runs'
            )
        prompt = node.args[0] if node.args else given.get("prompt")
        models.setdefault(value.value, []).append(
            prompt.value
            if isinstance(prompt, ast.Constant) and isinstance(prompt.value, str)
            else None
        )
    return {model: tuple(prompts) for model, prompts in models.items()}


def _resolve_config_expr(
    node: ast.AST, cfg: "Mapping[str, object] | None"
) -> tuple[bool, object]:
    """Resolve a literal value or CONFIG["key"] / CONFIG.get("key", default) lookup."""
    if isinstance(node, ast.Constant):
        return True, node.value
    if cfg is None:
        return False, None
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id == "CONFIG"
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and node.slice.value in cfg
    ):
        return True, cfg[node.slice.value]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "CONFIG"
        and node.func.attr == "get"
        and 1 <= len(node.args) <= 2
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        key = node.args[0].value
        if key in cfg:
            return True, cfg[key]
        if len(node.args) == 2 and isinstance(node.args[1], ast.Constant):
            return True, node.args[1].value
        return True, None
    return False, None


def declared_harnesses(source: str) -> dict[str, tuple[str | None, ...]]:
    """The CLI harnesses souk.py's run(..., harness="<name>") calls name, each with the
    prompt paths that use it. Only literal supported harnesses (or literal CONFIG entries)
    may run, so members read before joining which external CLI provider will receive run context."""
    from cli_harness import CLI_HARNESSES

    cfg_found = _config_assign(source)
    cfg = cfg_found[1] if cfg_found is not None else None
    harnesses: dict[str, list[str | None]] = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not (
            getattr(node.func, "id", None) == "run"
            or getattr(node.func, "attr", None) == "run"
        ):
            continue
        given = {k.arg: k.value for k in node.keywords}
        if "harness" not in given:
            continue
        if "driver" in given:
            raise ValueError("a driven run cannot use a CLI harness")
        ok, resolved = _resolve_config_expr(given["harness"], cfg)
        if ok and resolved is None:
            continue
        if not (ok and isinstance(resolved, str) and resolved in CLI_HARNESSES):
            allowed = ", ".join(CLI_HARNESSES)
            raise ValueError(
                f"run's harness must be a literal (or CONFIG entry) among {allowed}, "
                "so members read which CLI runs"
            )
        prompt = node.args[0] if node.args else given.get("prompt")
        harnesses.setdefault(resolved, []).append(
            prompt.value
            if isinstance(prompt, ast.Constant) and isinstance(prompt.value, str)
            else None
        )
    return {h: tuple(prompts) for h, prompts in harnesses.items()}


def declared_colab(source: str) -> bool:
    """Return True when souk.py declares Google Colab control-plane egress hosts."""
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value.strip().lower()
            in ("colab.research.google.com", "colab.pa.googleapis.com")
        ):
            return True
    return False


def declared_drivers(source: str) -> tuple[str, ...]:
    """The roles souk.py names as a run's driver, each written literally as driver="<role>"
    in a call: run's own, or a kit helper's that passes it on. The host drives no other
    run, so the notice members read names every driver."""
    return tuple(
        sorted(
            {
                k.value.value
                for node in ast.walk(ast.parse(source))
                if isinstance(node, ast.Call)
                for k in node.keywords
                if k.arg == "driver"
                and isinstance(k.value, ast.Constant)
                and isinstance(k.value.value, str)
            }
        )
    )


def revision_tools(row: "RevisionRow", template: str | None = None) -> "list[ToolSpec]":
    """The tools a revision's validation found."""
    return list(row.get("tools", ()))


def widened(
    old: "RevisionRow", new: "RevisionRow", template: str | None = None
) -> list[str]:
    """What a revision lets leave the enclave that the program in effect doesn't, in plain
    words: a role driving runs, a model provider, a host its tools reach. old and new are
    revision rows, each with its bundle and the tools validation found."""

    def reach(row: "RevisionRow") -> tuple[set[str], set[str], set[str]]:
        from cli_harness import HARNESS_SPECS

        source = row["bundle"]["souk.py"]
        return (
            set(declared_drivers(source)),
            {m.split(":", 1)[0] for m in declared_models(source)},
            {h for t in revision_tools(row, template) for h in t.get("network", ())}
            | {
                host
                for h in declared_harnesses(source)
                for host in HARNESS_SPECS[h].api_hosts
            },
        )

    (drivers, providers, hosts), (was_d, was_p, was_h) = reach(new), reach(old)
    return (
        [
            f"This revision lets members holding {r} drive runs from outside the enclave."
            for r in sorted(drivers - was_d)
        ]
        + [
            f"This revision sends what the program shows its Amin to {p}."
            for p in sorted(providers - was_p)
        ]
        + [
            f"This revision lets the program send data to {h}."
            for h in sorted(hosts - was_h)
        ]
    )


def model_disclosure(source: str) -> list[str]:
    """What the host tells members about each model or CLI harness a program chooses; the
    program can't remove it."""
    from cli_harness import HARNESS_SPECS

    lines: list[str] = []
    for model, prompts in declared_models(source).items():
        provider, name = model.split(":", 1)
        literal = (p for p in prompts if p is not None)
        runs = "some runs" if None in prompts else ", ".join(dict.fromkeys(literal))
        lines.append(
            f"This Souk's Amin runs {runs} on {provider}/{name}, outside this environment's"
            f" default model; what the program shows its Amin is sent to {provider}."
            f" Whoever may replace this Souk's {provider} key can point the Amin at their own"
            f" {provider} account."
        )
    for harness, prompts in declared_harnesses(source).items():
        hosts = ", ".join(HARNESS_SPECS[harness].api_hosts)
        literal = (p for p in prompts if p is not None)
        runs = "some runs" if None in prompts else ", ".join(dict.fromkeys(literal))
        target = hosts or "this host's configured model provider"
        via = f"{harness} ({hosts})" if hosts else harness
        lines.append(
            f"This Souk's Amin runs {runs} via headless CLI harness {via};"
            f" what the program shows its Amin is sent to {target}."
        )
    return lines


def validate_revision_notice(bundle: "Mapping[str, str]") -> None:
    from repin import holds_value

    if declared_revision_notice(bundle["souk.py"]) is None and holds_value(bundle):
        raise ValueError(
            "this program can hold value: declare REVISION_NOTICE in souk.py so members"
            " know how long changes stay public before taking effect; 0 is allowed"
        )


def kit_source(name: str) -> str:
    spec = importlib.util.find_spec("souk_" + name)
    origin = spec.origin if spec else None
    if spec:
        assert origin is not None
    path = (
        Path(origin)
        if origin is not None
        else Path(__file__).resolve().parents[1]
        / "kit"
        / name
        / ("souk_" + name)
        / "__init__.py"
    )
    return path.read_text()


# Member-side files a program carries (a template's tools a member's agent runs on its own
# machine): part of the bundle and its hash, served to members, never to the sandbox or the Amin.
CLIENT = "client/"
CLIENT_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
# Members download these, the sandbox never compiles them: a redaction pattern file alone is
# about 150 KiB.
CLIENT_FILE_LIMIT, CLIENT_LIMIT = 1 << 20, 4 << 20


@functools.lru_cache(maxsize=256)
def names_tool(source: str, tool: str) -> bool:
    """Whether souk.py compares a call's tool with this name (`c.tool == "delete"`,
    `c.tool in ("revise", "delete")`): a program rules on such a tool only by naming it."""
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Compare)
            and any(
                isinstance(n, ast.Attribute) and n.attr == "tool"
                for n in (node.left, *node.comparators)
            )
            and any(
                isinstance(n, ast.Constant) and n.value == tool for n in ast.walk(node)
            )
        ):
            return True
    return False


def client_problem(paths: "Iterable[str]") -> str | None:
    """Why a bundle's client/ files can't sit side by side on a member's machine, or None: a
    name (whatever its extension) that would shadow a standard-library module, or Python's
    startup hooks, for the tools beside it; a compiled or path-hook file; two names that differ
    only in case; or one name that is both a file and a folder."""
    names = [p.removeprefix("client/") for p in paths if p.startswith("client/")]
    stdlib = {m.casefold() for m in sys.stdlib_module_names}
    stdlib |= {"sitecustomize", "usercustomize", "__main__"}
    seen: dict[str, str] = {}
    for name in names:
        *folders, file = name.split("/")
        if file.casefold().endswith((".pth", ".pyc", ".pyo", ".pyd", ".so", ".dylib")):
            return f"client/{name} is a file Python loads by itself; send source only"
        for part in [*folders, file.split(".", 1)[0]]:
            if part.casefold() in stdlib:
                return f"client/{name} would shadow Python's {part} module for the tools beside it"
        if name.casefold() in seen:
            return (
                f"client/{name} and client/{seen[name.casefold()]} differ only in case"
            )
        seen[name.casefold()] = name
    for name in names:
        if any(other.casefold().startswith(name.casefold() + "/") for other in names):
            return f"client/{name} is both a file and a folder"
    return None


def program_files(bundle: "Mapping[str, str]") -> dict[str, str]:
    """The bundle without its member-side files: what the sandbox and the Amin get."""
    return {k: v for k, v in bundle.items() if not k.startswith(CLIENT)}


def check_sizes(bundle: "Mapping[str, str]") -> None:
    client = 0
    for path, text in bundle.items():
        size = len(text.encode())
        if path.startswith(CLIENT):
            limit, client = CLIENT_FILE_LIMIT, client + size
        else:
            limit = PROGRAM_LIMIT if path == "souk.py" else FILE_LIMIT
        if size > limit:
            raise ValueError(f"{path} exceeds {limit >> 10} KiB")
    if client > CLIENT_LIMIT:
        raise ValueError(f"client/ exceeds {CLIENT_LIMIT >> 20} MiB in all")


def program_bundle(
    source: str, bundle: "Mapping[str, str] | None" = None
) -> dict[str, str]:
    result = dict(bundle or {}, **{"souk.py": source})
    kits = declared_kits(source)
    for kit, needs in KIT_NEEDS.items():
        missing = [n for n in needs if kit in kits and n not in kits]
        if missing:
            raise ValueError(
                f"the {kit} kit builds on {', '.join(missing)}: declare it in KITS too"
            )
    for name in kits:
        result["kits/" + name + ".py"] = kit_source(name)
    return result


class Launcher:
    """One pre-loaded helper that forks a fresh child per evaluation.

    It never sees a payload or a result: it hands the child's pipe ends to the host,
    so its own memory never holds another Souk's data for a later child to inherit.
    """

    def __init__(self, mode: str):
        host_end, launcher_end = socket.socketpair()
        self.process = subprocess.Popen(
            [
                sys.executable,
                "-s",
                "-P",
                str(Path(__file__).resolve()),
                "launcher",
                mode,
                str(launcher_end.fileno()),
            ],
            pass_fds=(launcher_end.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            env={"PYTHONHASHSEED": "0"},
            cwd="/",
        )
        launcher_end.close()
        self.socket = host_end

    def status(self) -> int:
        data = b""
        while not data.endswith(b"\n"):
            chunk = self.socket.recv(64)
            if not chunk:
                raise EOFError("launcher exited")
            data += chunk
        if not data.startswith(b"S"):
            raise EOFError("launcher protocol")
        return int(data[1:])

    def run(self, payload: bytes) -> tuple[int, bytes, bytes]:
        self.socket.settimeout(None)
        self.socket.sendall(b"F")
        message, fds, _, _ = socket.recv_fds(self.socket, 64, 4)
        if len(fds) not in (3, 4) or not message.startswith(b"P"):
            for fd in fds:
                os.close(fd)
            raise EOFError("launcher protocol")
        stdin, stdout, stderr, *pidfd = fds
        try:
            pid = int(message[1:])
        except ValueError:
            for fd in fds:
                os.close(fd)
            raise EOFError("launcher protocol") from None
        # One wall clock for the whole evaluation, output and exit alike.
        deadline = time.monotonic() + TIMEOUT
        try:
            try:
                stdout, stderr = communicate(stdin, stdout, stderr, payload, deadline)
            finally:
                # communicate closed stdin, which ends the child's input.
                os.close(fds[1])
                os.close(fds[2])
            try:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                self.socket.settimeout(left)
                return self.status(), stdout, stderr
            except TimeoutError:
                # It closed its output but kept running: the wall clock still applies.
                raise subprocess.TimeoutExpired("souk program", TIMEOUT) from None
        except BaseException:
            # A pidfd names exactly this child even if its pid is reused; macOS has none.
            if pidfd:
                signal.pidfd_send_signal(pidfd[0], signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
            self.socket.settimeout(TIMEOUT)
            self.status()
            raise
        finally:
            if pidfd:
                os.close(pidfd[0])

    def close(self) -> None:
        self.socket.close()
        self.process.kill()
        self.process.wait()


class Sandbox:
    # local_unconfined matters only on macOS, which has no seccomp: on Linux child() confines
    # every evaluation whatever the mode, so Linux tests run the production path.
    def __init__(self, *, local_unconfined: bool = False):
        self.local_unconfined = local_unconfined
        # A launcher that failed to start goes back as None, and is made again on the next run.
        self.idle: list[Launcher | None] = []
        self.compiled_code: dict[str, object] = {}
        self.compiled_lock = Lock()
        self.idle_lock = Lock()

    def run(self, payload: bytes) -> tuple[int, bytes, bytes]:
        with self.idle_lock:
            launcher = self.idle.pop() if self.idle else None
        try:
            launcher = launcher or Launcher(
                "local-unconfined" if self.local_unconfined else "confined"
            )
            result = launcher.run(payload)
        except (subprocess.TimeoutExpired, ValueError):
            # The program's own limit; the launcher stays usable.
            with self.idle_lock:
                self.idle.append(launcher)
            raise
        except (OSError, EOFError) as error:
            # A dead launcher is replaced on the next call; this call may retry.
            if launcher is not None:
                launcher.close()
            raise EvaluationUnavailable(f"launcher failed: {error}") from error
        with self.idle_lock:
            self.idle.append(launcher)
        return result

    def compiled(self, bundle: "Mapping[str, str]") -> object:
        """The bundle's program and kits as compiled code, made once by a child that only
        compiles, so later evaluations skip parsing whatever the program's size. None when
        that child fails: the evaluation then compiles for itself and reports the error."""
        code = sorted((k, v) for k, v in bundle.items() if k.endswith(".py"))
        key = hashlib.sha256(json.dumps(code).encode()).hexdigest()
        with self.compiled_lock:
            if key in self.compiled_code:
                self.compiled_code[key] = self.compiled_code.pop(key)
                return self.compiled_code[key]
        try:
            made = self._evaluate_once(
                {"bundle": dict(code), "function": "prepare"}, "prepare"
            )
        except ValueError:
            made = None
        except (EvaluationUnavailable, OSError):
            return None
        with self.compiled_lock:
            self.compiled_code[key] = made
            while len(self.compiled_code) > COMPILED_KEPT:
                del self.compiled_code[next(iter(self.compiled_code))]
        return made

    def evaluate(
        self,
        source: "dict[str, str] | str",
        function: str,
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        read: "Callable[[object], object] | None" = None,
    ) -> object:
        return self.evaluate_result(source, function, argument, snapshot, read=read)[0]

    # What each function's result is checked to be below.
    @overload
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: Literal["on_event"],
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[list[ActionRow], str | None]": ...
    @overload
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: Literal["schedules", "tools"],
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[list[object], str | None]": ...
    @overload
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: Literal["before_tool"],
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[GuardDecision, str | None]": ...
    @overload
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: Literal["on_call"],
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[JSON, str | None]": ...
    @overload
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: str,
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[object, str | None]": ...
    def evaluate_result(
        self,
        source: "dict[str, str] | str",
        function: str,
        argument: "Mapping[str, object]",
        snapshot: "Mapping[str, object]",
        fetched: "Iterable[object]" = (),
        read: "Callable[[object], object] | None" = None,
    ) -> "tuple[object, str | None]":
        """Return the fail-closed result and an optional diagnostic for this call. read
        answers the program's reads of attachments and posts (["file", message_id,
        file_index] or ["posts", thread]); the program is evaluated again with each."""
        payload: EvaluationRequest = {
            "bundle": (
                program_files(source)
                if isinstance(source, dict)
                else program_bundle(source)
            ),
            "function": function,
            "argument": argument,
            "snapshot": snapshot,
            "fetched": list(fetched),
            "read": [],
        }
        if function != "validate" and (made := self.compiled(payload["bundle"])):
            payload["compiled"] = made
        try:
            while True:
                result = self._evaluate_once(payload, function)
                if not (isinstance(result, dict) and set(result) == {"program_read"}):
                    break
                request = result["program_read"]
                if read is None or any(r == request for r, _ in payload["read"]):
                    raise ValueError(
                        "attachments and posts are read in on_event, before_tool and tools"
                    )
                payload["read"].append([request, read(request)])
            if function == "validate":
                return result, None
            if function == "on_event":
                if not isinstance(result, list) or any(
                    not isinstance(a, dict)
                    or set(cast("JSON", a)) != {"kind", "args"}
                    or not isinstance(a["kind"], str)
                    or not isinstance(a["args"], dict)
                    for a in result
                ):
                    raise ValueError(
                        "on_event must return a list of actions such as reply(...),"
                        " post(...), run(...) or store(...)"
                    )
                if len(result) > ACTION_LIMIT:
                    raise ValueError(
                        f"program returned more than {ACTION_LIMIT} actions"
                    )
            elif function in ("schedules", "tools"):
                if not isinstance(result, list):
                    raise ValueError(f"invalid {function}")
            elif function == "on_call":
                if not isinstance(result, dict):
                    raise ValueError(f"tool {argument['tool']} must return a dict")
            elif (
                not isinstance(result, dict)
                or result.get("kind") not in DECISIONS
                or not isinstance(result.get("args"), dict)
            ):
                raise ValueError(
                    "before_tool must return allow(), deny(reason), modify(**args)"
                    " or approve_by(members)"
                )
            return result, None
        except EvaluationUnavailable as error:
            if function in ("on_event", "schedules", "tools"):
                raise
            if function == "validate":
                raise ValueError(f"program failed to load: {error}") from error
            return {"kind": "deny", "args": {"reason": "sandbox unavailable"}}, (
                "sandbox unavailable"
            )
        except Exception as error:
            if function == "validate":
                raise ValueError(f"program failed to load: {error}") from error
            logging.exception("Souk %s failed closed", function)
            # Replay needs the historical result; the diagnostic is host text or the child's type and line, never program data.
            return (
                []
                if function in ("on_event", "schedules", "tools")
                else {"kind": "deny", "args": {"reason": "sandbox failure"}}
            ), str(error)[:500]

    def _evaluate_once(self, payload: "PrepareRequest", function: str) -> "JSONValue":
        try:
            encoded = json.dumps(payload, allow_nan=False).encode()
            try:
                returncode, stdout, stderr = self.run(encoded)
            except (EvaluationUnavailable, subprocess.TimeoutExpired) as error:
                # A dead launcher is replaced on the next call, and evaluating twice is
                # safe. Without this a guard's one failure denies a settlement for good,
                # and one stalled on_event leaves no actions, which ends a chain of timers.
                if (
                    isinstance(error, subprocess.TimeoutExpired)
                    and function != "on_event"
                ):
                    raise
                returncode, stdout, stderr = self.run(encoded)
        except subprocess.TimeoutExpired as error:
            # Blocking uses no CPU, so the CPU limit can't end it.
            raise ValueError(f"program exceeded its {TIMEOUT} s time limit") from error
        # Deterministic: the same program exceeds again, so retrying would stall the Souk.
        if returncode == -signal.SIGXCPU:
            raise ValueError(f"program exceeded its {CPU_SECONDS} s CPU limit")
        if returncode == MEMORY_EXIT:
            raise ValueError(
                f"program exceeded its {MEMORY_LIMIT >> 30} GiB memory limit"
            )
        if returncode == -signal.SIGSYS:
            raise ValueError("program made a system call the sandbox refuses")
        if returncode and stderr.startswith(STARTED):
            # The program can choose its exit or its signal: waiting would rerun it for good.
            raise ValueError("program ended without a result")
        if returncode:
            raise EvaluationUnavailable(
                "program child exited unsuccessfully"
                if function == "validate"
                else stderr.decode(errors="replace")
            )
        result: JSONValue = json.loads(stdout)
        if isinstance(result, dict) and "program_error" in result:
            diagnostic = result["program_error"]
            match = (
                ERROR_PATTERN.fullmatch(diagnostic)
                if isinstance(diagnostic, str)
                else None
            )
            if function != "validate" and (
                not match
                or (
                    match["line"] is not None
                    and int(match["line"])
                    > len(payload["bundle"]["souk.py"].splitlines())
                )
            ):
                diagnostic = "program error"
            raise ValueError(diagnostic)
        return result


def communicate(
    stdin: int, stdout: int, stderr: int, payload: bytes, deadline: float
) -> tuple[bytes, bytes]:
    try:
        with open(stdin, "wb", closefd=False) as pipe:
            pipe.write(payload)
    except BrokenPipeError:
        pass
    finally:
        os.close(stdin)
    out, err, started = bytearray(), bytearray(), False
    with selectors.DefaultSelector() as selector:
        selector.register(stdout, selectors.EVENT_READ)
        selector.register(stderr, selectors.EVENT_READ)
        while selector.get_map():
            ready = selector.select(max(0, deadline - time.monotonic()))
            if not ready:
                raise subprocess.TimeoutExpired("program", TIMEOUT)
            for key, _ in ready:
                chunk = os.read(key.fd, 1 << 16)
                if not chunk:
                    selector.unregister(key.fd)
                elif key.fd == stderr:
                    # Compiler warnings can come before the mark and a flood after it.
                    started = started or STARTED in chunk
                    err = (err + chunk)[-65536:]
                else:
                    out += chunk
                    if len(out) > RESULT_LIMIT:
                        raise ValueError(
                            f"program result exceeded {RESULT_LIMIT >> 20} MiB"
                        )
    return bytes(out), (STARTED if started else b"") + bytes(err)


def limit_cpu() -> None:
    # Count only the program's own CPU time, never interpreter start or host load.
    used = int(sum(resource.getrusage(resource.RUSAGE_SELF)[:2]))
    resource.setrlimit(
        resource.RLIMIT_CPU, (used + CPU_SECONDS, used + CPU_SECONDS + 1)
    )


# The launcher loads libseccomp once, before any fork.
seccomp: "CDLL | None" = None


def seccomp_library() -> "CDLL":
    import ctypes
    import ctypes.util

    return ctypes.CDLL(
        ctypes.util.find_library("seccomp") or "libseccomp.so.2", use_errno=True
    )


def confine() -> None:
    import ctypes
    import errno

    lib = seccomp or seccomp_library()
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise RuntimeError("seccomp unavailable")
    try:
        for name in (
            "read",
            "write",
            "close",
            "fstat",
            "lseek",
            "brk",
            "mmap",
            "mprotect",
            "munmap",
            "mremap",
            "futex",
            "rt_sigaction",
            "rt_sigprocmask",
            "rt_sigreturn",
            "sigaltstack",
            "exit",
            "exit_group",
        ):
            number = lib.seccomp_syscall_resolve_name(name.encode())
            if number >= 0 and lib.seccomp_rule_add(ctx, 0x7FFF0000, number, 0):
                raise RuntimeError("seccomp rule failed")
        if lib.seccomp_load(ctx):
            raise RuntimeError("seccomp load failed")
    finally:
        lib.seccomp_release(ctx)


def probe_isolation() -> None:
    import errno

    for attempt in (
        lambda: os.open("/etc/passwd", os.O_RDONLY),
        # File names, sizes and times are the host's too.
        lambda: os.stat("/etc/passwd"),
        lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM),
    ):
        try:
            value = attempt()
        except OSError as exc:
            if exc.errno != errno.EPERM:
                raise RuntimeError("isolation probe inconclusive") from exc
        else:
            if isinstance(value, int):
                os.close(value)
            elif isinstance(value, socket.socket):
                value.close()
            raise RuntimeError("isolation probe failed")


def imported(tree: "ast.AST", kits: "Iterable[str]") -> set[str]:
    """The modules a program imports, with the kits its kits need."""
    imports = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    imports.update(
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    )
    imports.update(
        "souk_" + n
        for k in kits
        if "souk_" + k in imports
        for n in KIT_NEEDS.get(k, ())
    )
    return imports


def _build_child_sdk(
    sdk_code: "CodeType | None",
    fetched: "Iterable[object]",
    read: "Iterable[tuple[Sequence[object], object]]",
) -> tuple[
    "ModuleType",
    "dict[str | None, ModuleType]",
    dict[str, object],
    dict[str, object],
]:
    import builtins
    import decimal
    import fractions
    import hmac
    import math
    import re
    import statistics
    import types
    import typing

    sdk = types.ModuleType("souk")
    sys.modules["souk"] = sdk
    modules: dict[str | None, ModuleType] = {
        "souk": sdk,
        "math": math,
        "re": re,
        "json": json,
        "fractions": fractions,
        "hashlib": hashlib,
        "hmac": hmac,
        "base64": base64,
        "statistics": statistics,
        "decimal": decimal,
    }

    def restricted_import(
        name: str,
        globals: "Mapping[str, object] | None" = None,
        locals: "Mapping[str, object] | None" = None,
        fromlist: "Sequence[str]" = (),
        level: int = 0,
    ) -> "ModuleType":
        if level or name not in modules:
            raise ImportError(name)
        return modules[name]

    safe: dict[str, object] = {name: getattr(builtins, name) for name in SAFE_BUILTINS}
    safe["__import__"] = restricted_import
    # SDK functions are created with restricted builtins, not copied from a privileged module.
    sdk_namespace: dict[str, object] = dict(
        __name__="souk",
        __builtins__=safe,
        asdict=dataclasses.asdict,
        dataclass=dataclasses.dataclass,
        field=dataclasses.field,
        Any=typing.Any,
        BaseException=BaseException,
    )
    exec(sdk_code or compile_sdk(), sdk_namespace)
    sdk.__dict__.update(
        {
            name: value
            for name, value in sdk_namespace.items()
            if not name.startswith("_")
            and name not in {"asdict", "dataclass", "field", "Any", "BaseException"}
        }
    )
    cast("list[object]", sdk_namespace["_FETCHED"]).extend(fetched)
    # An attachment comes as base64 and reaches the program as bytes.
    cast("list[object]", sdk_namespace["_READ"]).extend(
        [
            request,
            base64.b64decode(cast(str, value)) if request[0] == "file" else value,
        ]
        for request, value in read
    )
    return sdk, modules, safe, sdk_namespace


def lib_modules(bundle: "Mapping[str, str]") -> list[tuple[str, str]]:
    return sorted(
        (path.removeprefix("lib/").removesuffix(".py"), path)
        for path in bundle
        if path.startswith("lib/") and path.endswith(".py")
    )


def _bundle_imports(
    bundle: "Mapping[str, str]", tree: "ast.Module", kits: "Iterable[str]"
) -> set[str]:
    found = imported(tree, kits)
    for _, path in lib_modules(bundle):
        found.update(imported(ast.parse(bundle[path]), kits))
    return found


def _prepare_bundle(
    code: "Callable[[str, str], CodeType]",
    kits: "Sequence[str]",
    imports: set[str],
    bundle: "Mapping[str, str]",
) -> str:
    loaded = [k for k in kits if "souk_" + k in imports]
    entries = (
        [("souk.py", "<souk>")]
        + [("kits/" + k + ".py", "<kit-" + k + ">") for k in loaded]
        + [(path, "<lib-" + name + ">") for name, path in lib_modules(bundle)]
    )
    compiled = {
        path: base64.b64encode(marshal.dumps(code(path, label))).decode()
        for path, label in entries
    }
    return json.dumps(compiled | dict(kits=sorted(kits), imports=sorted(imports)))


def _attach_bundle_libs(
    bundle: "Mapping[str, str]",
    code: "Callable[[str, str], CodeType]",
    safe: dict[str, object],
    modules: "dict[str | None, ModuleType]",
) -> "Callable[[bool], None]":
    import types

    libs = dict(lib_modules(bundle))
    if not libs:
        return lambda _validate_all: None
    lib_pkg = types.ModuleType("lib")
    modules["lib"] = lib_pkg
    for name in libs:
        placeholder = types.ModuleType("lib." + name)
        placeholder.__dict__["__builtins__"] = safe
        modules["lib." + name] = placeholder
    loaded: set[str] = set()
    loading: set[str] = set()
    armed = [False]
    base_import = cast("Callable[..., ModuleType]", safe["__import__"])

    def load_one(name: str) -> "ModuleType":
        mod = modules["lib." + name]
        if name in loaded or not armed[0]:
            return mod
        if name in loading:
            raise ImportError(f"circular import in lib.{name}")
        loading.add(name)
        try:
            exec(code(libs[name], "<lib-" + name + ">"), mod.__dict__)
        finally:
            loading.discard(name)
        loaded.add(name)
        setattr(lib_pkg, name, mod)
        return mod

    def lib_import(
        name: str,
        globals: "Mapping[str, object] | None" = None,
        locals: "Mapping[str, object] | None" = None,
        fromlist: "Sequence[str]" = (),
        level: int = 0,
    ) -> "ModuleType":
        if level:
            raise ImportError(name)
        if name == "lib":
            for sub in fromlist:
                if sub in libs:
                    load_one(sub)
            return lib_pkg
        if name.startswith("lib."):
            sub = name.removeprefix("lib.")
            if sub not in libs:
                raise ImportError(name)
            mod = load_one(sub)
            return mod if fromlist else lib_pkg
        return base_import(name, globals, locals, fromlist, level)

    safe["__import__"] = lib_import

    def arm(validate_all: bool) -> None:
        armed[0] = True
        if validate_all:
            for name in libs:
                load_one(name)

    return arm


def _validate_bundle_names(
    tree: "ast.Module",
    bundle: "Mapping[str, str]",
    modules: "Mapping[str | None, ModuleType]",
) -> None:
    check_names(tree, modules, "souk.py")
    for _, path in lib_modules(bundle):
        check_names(ast.parse(bundle[path]), modules, path)


def _load_child_kits(
    kits: "Iterable[str]",
    imports: set[str],
    code: "Callable[[str, str], CodeType]",
    safe: dict[str, object],
    modules: "dict[str | None, ModuleType]",
) -> None:
    import collections.abc
    import itertools
    import types
    import typing

    for name in sorted(kits, key=lambda k: k in KIT_NEEDS):
        if "souk_" + name not in imports:
            continue
        module = types.ModuleType("souk_" + name)
        module.__dict__["__builtins__"] = safe
        # These trusted kit imports are available only while loading pinned kit code.
        modules.update(
            {
                "collections.abc": collections.abc,
                "itertools": itertools,
                "typing": typing,
            }
        )
        exec(code("kits/" + name + ".py", "<kit-" + name + ">"), module.__dict__)
        modules["souk_" + name] = module
    for name in ("collections.abc", "itertools", "typing"):
        modules.pop(name, None)


def child(mode: str | None = None, sdk_code: "CodeType | None" = None) -> None:
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    payload = json.load(sys.stdin)
    bundle = payload["bundle"]
    # Code a "prepare" child compiled from this same bundle, kept by the host: nothing else
    # makes it, and a prepare child never runs the program. validate reads the tree itself.
    made = payload.get("compiled") if payload["function"] != "validate" else None

    def code(path: str, name: str) -> "CodeType":
        if made:
            return marshal.loads(base64.b64decode(made[path]))
        if tree is not None and path == "souk.py":
            return compile(tree, name, "exec")
        return compile(bundle[path], name, "exec")

    tree = None if made else ast.parse(bundle["souk.py"])
    kits = made["kits"] if made else declared_kits(cast("ast.Module", tree))
    source = code("souk.py", "<souk>")
    sdk, modules, safe, sdk_namespace = _build_child_sdk(
        sdk_code, payload.get("fetched", ()), payload.get("read", ())
    )
    imports = (
        set(made["imports"])
        if made
        else _bundle_imports(bundle, cast("ast.Module", tree), kits)
    )
    if payload["function"] == "prepare":
        sys.stdout.write(_prepare_bundle(code, kits, imports, bundle))
        return
    _load_child_kits(kits, imports, code, safe, modules)
    arm_libs = _attach_bundle_libs(bundle, code, safe, modules)
    namespace: dict[str, object] = {"__builtins__": safe, "__name__": "program"}
    limit_cpu()
    if sys.platform == "linux":
        confine()
        probe_isolation()
    elif sys.platform != "darwin" or mode != "local-unconfined":
        raise RuntimeError(
            "confinement unavailable; macOS tests require explicit local-unconfined"
        )
    if payload["function"] == "validate":
        try:
            _validate_bundle_names(cast("ast.Module", tree), bundle, modules)
        except ValueError as error:
            sys.stdout.write(json.dumps({"program_error": str(error)}))
            return
    os.write(2, STARTED)
    try:
        arm_libs(payload["function"] == "validate")
        exec(source, namespace)
    except MemoryError:
        raise
    except BaseException as error:
        sys.stdout.write(json.dumps({"program_error": program_error(error)}))
        return
    if payload["function"] == "validate":
        missing = (
            MISSING_ON_EVENT
            if not callable(namespace.get("on_event"))
            else MISSING_BEFORE_TOOL
            if not callable(namespace.get("before_tool"))
            else None
        )
        sys.stdout.write(json.dumps({"program_error": missing} if missing else None))
        return
    arg = payload["argument"]
    if payload["function"] == "schedules":
        sys.stdout.write(
            json.dumps(namespace.get("SCHEDULES", []), default=dataclasses.asdict)
        )
        return
    tools = cast("SdkTools", sdk_namespace["_TOOLS"])
    if payload["function"] == "on_event":
        arg = sdk.event_from(arg["kind"], arg["payload"])
    elif payload["function"] != "tools":
        arg = sdk.Call(**arg)
    try:
        try:
            result = call_program(payload, namespace, tools, sdk, sdk_namespace, arg)
        except cast("type[BaseException]", sdk_namespace["_Read"]) as pending:
            # The host reads it and evaluates again with what it read.
            result = {"program_read": pending.args[0]}
        # Serializing is part of the program's output: NaN or a cycle is this event's own
        # error, not an unavailable evaluation the Souk would wait on.
        encoded = json.dumps(result, default=dataclasses.asdict, allow_nan=False)
    except MemoryError:
        raise
    except BaseException as error:
        # SystemExit and the like are the program's own doing too: retrying can't help.
        sys.stdout.write(json.dumps({"program_error": program_error(error)}))
        return
    sys.stdout.write(encoded)


# namespace and sdk_namespace are what the program and the SDK defined, read by name; arg is the
# Event, Call or tools() argument the child built from the payload.
def call_program(
    payload: "EvaluationRequest",
    namespace: "Mapping[str, object]",
    tools: "SdkTools",
    sdk: "ModuleType",
    sdk_namespace: "Mapping[str, object]",
    arg: object,
) -> object:
    if payload["function"] == "tools":
        return [spec for spec, _ in tools.values()]
    if payload["function"] == "on_call":
        try:
            return tools[cast("Call", arg).tool][1](arg, sdk.Souk(payload["snapshot"]))
        except cast("type[BaseException]", sdk_namespace["_Fetch"]) as pending:
            # The host makes the request and evaluates the tool again with its response.
            request = pending.args[0]
            if len(json.dumps(request)) > FETCH_REQUEST_LIMIT:
                request = OVERSIZED_FETCH
            return {"program_fetch": request}
    function = cast(
        "Callable[[object, object], object]", namespace[payload["function"]]
    )
    return function(arg, sdk.Souk(payload["snapshot"]))


def program_error(error: BaseException) -> str:
    """The exception's type and line in souk.py, never its message: a message can carry
    the private input the program was handling."""
    lines = [
        frame.lineno
        for frame in traceback.extract_tb(error.__traceback__)
        if frame.filename == "<souk>"
    ]
    where = f" at souk.py line {lines[-1]}" if lines else ""
    return ERROR_NAMES.get(type(error), "Exception") + where


def compile_sdk() -> "CodeType":
    source = Path(__file__).with_name("souk_sdk.py").read_text()
    source = "\n".join(
        line
        for line in source.splitlines()
        if not line.startswith(("from dataclasses import", "from typing import"))
    )
    return compile(source, "<souk-sdk>", "exec")


def close_inherited_fds() -> None:
    # Unlike subprocess.run, fork keeps every launcher fd open: the child keeps only its
    # own pipes, never the host socket. Listing open fds avoids looping to the fd limit.
    directory = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    for name in os.listdir(directory):
        if int(name) > 2:
            try:
                os.close(int(name))
            except OSError:
                pass  # the listing's own directory fd


def launcher(mode: str, fd: int) -> None:
    # Pre-load only trusted host code: modules child() imports, the compiled (never run)
    # SDK, and libseccomp. Program and kit code runs only in forked children.
    global seccomp
    import builtins as builtins
    import ctypes as ctypes
    import decimal as decimal
    import errno as errno
    import fractions as fractions
    import hmac as hmac
    import itertools as itertools
    import math as math
    import re as re
    import resource as resource
    import statistics as statistics
    import traceback
    import types as types
    import typing as typing
    from collections import abc as abc

    sdk_code = compile_sdk()
    if sys.platform == "linux":
        seccomp = seccomp_library()
    host = socket.socket(fileno=fd)
    while host.recv(1) == b"F":
        stdin_r, stdin_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                os.dup2(stdin_r, 0)
                os.dup2(out_w, 1)
                os.dup2(err_w, 2)
                close_inherited_fds()
                sys.stdin = open(0, closefd=False)
                sys.stdout = open(1, "w", closefd=False)
                sys.stderr = open(2, "w", closefd=False)
                child(mode, sdk_code)
                sys.stdout.flush()
                code = 0
            except MemoryError:
                code = MEMORY_EXIT
            except BaseException:
                traceback.print_exc()
            finally:
                try:
                    sys.stderr.flush()
                finally:
                    os._exit(code)
        # Opened before the child can be reaped, so it can never name another process.
        pidfd = [os.pidfd_open(pid)] if hasattr(os, "pidfd_open") else []
        for end in (stdin_r, out_w, err_w):
            os.close(end)
        sent = [stdin_w, out_r, err_r, *pidfd]
        socket.send_fds(host, [f"P{pid}\n".encode()], sent)
        for end in sent:
            os.close(end)
        _, status = os.waitpid(pid, 0)
        code = (
            -os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)
        )
        host.sendall(f"S{code}\n".encode())


if __name__ == "__main__":
    launcher(sys.argv[2], int(sys.argv[3]))
