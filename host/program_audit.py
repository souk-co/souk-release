"""Static AST information-flow, taint, and egress bit-capacity verifier for souk.py.

Runs deterministically on the actual executed Python source without executing untrusted
code, producing a machine-checkable audit summary for /api/program-attestation and
souk_program so external agents can inspect non-interference & channel capacity before
uploading private data.
"""

from __future__ import annotations

import ast
import math
from typing import TYPE_CHECKING, cast

from cli_harness import HARNESS_SPECS
from sandbox import declared_harnesses, declared_models

if TYPE_CHECKING:
    from collections.abc import Mapping


def _eval_const(node: ast.AST, env: Mapping[str, object]) -> tuple[bool, object]:
    """Safely evaluate literal expressions and references to top-level literal constants."""
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.Name) and node.id in env:
        return True, env[node.id]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        items: list[object] = []
        for elt in node.elts:
            ok, val = _eval_const(elt, env)
            if not ok:
                return False, None
            items.append(val)
        return True, tuple(items)
    if isinstance(node, ast.Dict):
        out: dict[object, object] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if k is None:
                return False, None
            ok_k, vk = _eval_const(k, env)
            ok_v, vv = _eval_const(v, env)
            if not (ok_k and ok_v):
                return False, None
            out[vk] = vv
        return True, out
    if isinstance(node, ast.Subscript):
        ok_v, container = _eval_const(node.value, env)
        ok_k, key = _eval_const(node.slice, env)
        if ok_v and ok_k and isinstance(container, dict):
            cdict = cast("dict[object, object]", container)
            if key in cdict:
                return True, cdict[key]
        return False, None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and 1 <= len(node.args) <= 2
        and not node.keywords
    ):
        ok_v, container = _eval_const(node.func.value, env)
        ok_k, key = _eval_const(node.args[0], env)
        if ok_v and ok_k and isinstance(container, dict):
            cdict = cast("dict[object, object]", container)
            if key in cdict:
                return True, cdict[key]
            if len(node.args) == 2:
                return _eval_const(node.args[1], env)
            return True, None
        return False, None
    return False, None


def _module_constants(tree: ast.Module) -> dict[str, object]:
    consts: dict[str, object] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                ok, val = _eval_const(stmt.value, consts)
                if ok:
                    consts[target.id] = val
    return consts


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _sealed_fields(tree: ast.Module, consts: Mapping[str, object]) -> list[str]:
    fields: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node) == "store":
            for kw in node.keywords:
                if kw.arg == "sealed":
                    ok, val = _eval_const(kw.value, consts)
                    if ok and isinstance(val, tuple):
                        for item in cast("tuple[object, ...]", val):
                            if isinstance(item, str):
                                fields.add(item)
    return sorted(fields)


def _egress_info(tree: ast.Module, consts: Mapping[str, object]) -> dict[str, object]:
    info: dict[str, object] = {
        "declared": False,
        "allow_freeform_reply": None,
        "allowed_findings": {},
        "finite_fields": {},
        "bits_per_output": None,
        "max_queries_constant": None,
        "max_bits_per_member": None,
    }
    for name in ("MAX_QUERIES_PER_BUYER", "MAX_QUERIES_PER_MEMBER", "MAX_QUERIES"):
        val = consts.get(name)
        if type(val) is int and val > 0:
            info["max_queries_constant"] = {name: val}
            break
    if info["max_queries_constant"] is None and isinstance(consts.get("CONFIG"), dict):
        cfg = cast("dict[object, object]", consts["CONFIG"])
        for key in ("max_queries_per_buyer", "max_queries_per_member", "max_queries"):
            val = cfg.get(key)
            if type(val) is int and val > 0:
                info["max_queries_constant"] = {f"CONFIG.{key}": val}
                break
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and _call_name(node) == "Egress"):
            continue
        info["declared"] = True
        kws = {kw.arg: kw.value for kw in node.keywords}
        allow_ff = False
        if "allow_freeform_reply" in kws:
            ok, v = _eval_const(kws["allow_freeform_reply"], consts)
            allow_ff = bool(v) if ok else True
        info["allow_freeform_reply"] = allow_ff
        findings: dict[str, list[str]] = {}
        if "allowed_findings" in kws:
            ok, v = _eval_const(kws["allowed_findings"], consts)
            if ok and isinstance(v, dict):
                for fk, fv in cast("dict[object, object]", v).items():
                    if isinstance(fk, str) and isinstance(fv, tuple):
                        findings[fk] = [str(x) for x in cast("tuple[object, ...]", fv)]
        finite: dict[str, list[object]] = {}
        if "finite_fields" in kws:
            ok, v = _eval_const(kws["finite_fields"], consts)
            if ok and isinstance(v, dict):
                for fk, fv in cast("dict[object, object]", v).items():
                    if isinstance(fk, str) and isinstance(fv, tuple):
                        finite[fk] = list(cast("tuple[object, ...]", fv))
        info["allowed_findings"] = findings
        info["finite_fields"] = finite
        if not allow_ff and findings and finite:
            state_total = sum(max(1, len(states)) for states in findings.values())
            combos = state_total
            for vals in finite.values():
                combos *= max(1, len(vals))
            bits = math.ceil(math.log2(combos)) if combos > 1 else 1
            info["bits_per_output"] = bits
            cap_map = info["max_queries_constant"]
            if isinstance(cap_map, dict):
                cap = next(iter(cast("dict[str, int]", cap_map).values()))
                info["max_bits_per_member"] = bits * cap
        break
    return info


def _merge_taint(a: str, b: str) -> str:
    if a == "scalar" or b == "scalar":
        return "scalar"
    if a == "record" or b == "record":
        return "record"
    return "none"


def _bind_names(target: ast.AST, taint: str, rec: set[str], sca: set[str]) -> bool:
    changed = False
    for sub in ast.walk(target):
        if isinstance(sub, ast.Name):
            if taint == "scalar" and sub.id not in sca:
                sca.add(sub.id)
                rec.discard(sub.id)
                changed = True
            elif taint == "record" and sub.id not in sca and sub.id not in rec:
                rec.add(sub.id)
                changed = True
    return changed


def _expr_taint(
    node: ast.AST,
    sealed: set[str],
    rec: set[str],
    sca: set[str],
    rec_helpers: set[str],
    sca_helpers: set[str],
    consts: Mapping[str, object],
) -> str:
    if isinstance(node, ast.Name):
        if node.id in sca:
            return "scalar"
        return "record" if node.id in rec else "none"
    if isinstance(node, ast.Constant):
        return "none"
    if isinstance(node, ast.Attribute):
        if node.attr == "files" and "files" in sealed:
            return "scalar"
        return _expr_taint(
            node.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
        )
    if isinstance(node, ast.Subscript):
        base = _expr_taint(
            node.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
        )
        ok, key = _eval_const(node.slice, consts)
        if ok and isinstance(key, str):
            if key in sealed:
                return "scalar"
            if base == "record":
                return "none"
            return base
        if ok and isinstance(key, int):
            return base
        return "scalar" if base != "none" else "none"
    if isinstance(node, ast.Call):
        return _call_taint(node, sealed, rec, sca, rec_helpers, sca_helpers, consts)
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        lrec, lsca = set(rec), set(sca)
        for gen in node.generators:
            it = _expr_taint(
                gen.iter, sealed, lrec, lsca, rec_helpers, sca_helpers, consts
            )
            if it != "none":
                _bind_names(gen.target, it, lrec, lsca)
        if isinstance(node, ast.DictComp):
            kt = _expr_taint(
                node.key, sealed, lrec, lsca, rec_helpers, sca_helpers, consts
            )
            vt = _expr_taint(
                node.value, sealed, lrec, lsca, rec_helpers, sca_helpers, consts
            )
            return _merge_taint(kt, vt)
        return _expr_taint(
            node.elt, sealed, lrec, lsca, rec_helpers, sca_helpers, consts
        )
    taint = "none"
    for child in ast.iter_child_nodes(node):
        ct = _expr_taint(child, sealed, rec, sca, rec_helpers, sca_helpers, consts)
        if ct != "none":
            taint = "scalar"
    return taint


def _call_taint(
    node: ast.Call,
    sealed: set[str],
    rec: set[str],
    sca: set[str],
    rec_helpers: set[str],
    sca_helpers: set[str],
    consts: Mapping[str, object],
) -> str:
    cname = _call_name(node)
    if cname == "get" and isinstance(node.func, ast.Attribute) and node.args:
        base = _expr_taint(
            node.func.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
        )
        ok, key = _eval_const(node.args[0], consts)
        if ok and isinstance(key, str):
            if key in sealed:
                return "scalar"
            if base == "record":
                if len(node.args) >= 2:
                    return _expr_taint(
                        node.args[1],
                        sealed,
                        rec,
                        sca,
                        rec_helpers,
                        sca_helpers,
                        consts,
                    )
                return "none"
            return base
    if cname == "resident_fields":
        for arg in node.args:
            ok, val = _eval_const(arg, consts)
            if ok and isinstance(val, str) and val in sealed:
                return "record"
        return "none"
    if cname in sca_helpers:
        return "scalar"
    if cname in rec_helpers:
        return "record"
    taint = "none"
    if isinstance(node.func, ast.Attribute):
        taint = _merge_taint(
            taint,
            _expr_taint(
                node.func.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
            ),
        )
    for arg in (*node.args, *(kw.value for kw in node.keywords)):
        ct = _expr_taint(arg, sealed, rec, sca, rec_helpers, sca_helpers, consts)
        if ct != "none":
            taint = "scalar"
    return taint


def _run_has_external_egress(call: ast.Call, consts: Mapping[str, object]) -> bool:
    kws = {kw.arg: kw.value for kw in call.keywords}
    for key in ("harness", "model"):
        if key in kws:
            ok, val = _eval_const(kws[key], consts)
            if not ok or val is not None:
                return True
    if "network" in kws:
        ok, net = _eval_const(kws["network"], consts)
        if not ok:
            # Dynamic network variable (e.g., conditional Colab allowlist) may open egress.
            return True
        if isinstance(net, dict):
            allow_out = cast("dict[object, object]", net).get("allow_out")
            if (
                isinstance(allow_out, tuple)
                and len(cast("tuple[object, ...]", allow_out)) > 0
            ):
                return True
    return False


def _collect_tainted_vars(
    fn: ast.FunctionDef,
    sealed: set[str],
    rec_helpers: set[str],
    sca_helpers: set[str],
    consts: Mapping[str, object],
) -> tuple[set[str], set[str]]:
    rec: set[str] = set()
    sca: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                vt = _expr_taint(
                    node.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
                )
                if vt != "none":
                    for target in node.targets:
                        changed = _bind_names(target, vt, rec, sca) or changed
            elif isinstance(node, ast.For):
                it = _expr_taint(
                    node.iter, sealed, rec, sca, rec_helpers, sca_helpers, consts
                )
                if it != "none":
                    changed = _bind_names(node.target, it, rec, sca) or changed
    return rec, sca


def _helper_external_run_names(
    funcs: list[ast.FunctionDef], consts: Mapping[str, object]
) -> set[str]:
    names: set[str] = set()
    for fn in funcs:
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Call)
                and _call_name(node) == "run"
                and _run_has_external_egress(node, consts)
            ):
                names.add(fn.name)
                break
    return names


def _analyze_taint(
    tree: ast.Module, sealed: set[str], consts: Mapping[str, object]
) -> tuple[list[dict[str, object]], int]:
    if not sealed:
        return [], 0
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    rec_helpers: set[str] = set()
    sca_helpers: set[str] = set()
    external_run_helpers = _helper_external_run_names(funcs, consts)
    for _ in range(2):
        for fn in funcs:
            rec, sca = _collect_tainted_vars(
                fn, sealed, rec_helpers, sca_helpers, consts
            )
            for node in ast.walk(fn):
                if isinstance(node, ast.Return) and node.value is not None:
                    rt = _expr_taint(
                        node.value, sealed, rec, sca, rec_helpers, sca_helpers, consts
                    )
                    if rt == "scalar":
                        sca_helpers.add(fn.name)
                        rec_helpers.discard(fn.name)
                    elif rt == "record" and fn.name not in sca_helpers:
                        rec_helpers.add(fn.name)
    findings: list[dict[str, object]] = []
    airgapped_mounts = 0
    for fn in funcs:
        rec, sca = _collect_tainted_vars(fn, sealed, rec_helpers, sca_helpers, consts)
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            cname = _call_name(node)
            args_tainted = any(
                _expr_taint(a, sealed, rec, sca, rec_helpers, sca_helpers, consts)
                != "none"
                for a in (*node.args, *(kw.value for kw in node.keywords))
            )
            if not args_tainted:
                continue
            if cname in ("reply", "post"):
                findings.append(
                    {
                        "severity": "high",
                        "kind": "direct_reply_leak",
                        "function": fn.name,
                        "line": node.lineno,
                        "detail": f"sealed field(s) may flow directly into {cname}()",
                    }
                )
            elif cname == "run" or cname in external_run_helpers:
                if cname in external_run_helpers or _run_has_external_egress(
                    node, consts
                ):
                    findings.append(
                        {
                            "severity": "medium",
                            "kind": "external_egress_taint",
                            "function": fn.name,
                            "line": node.lineno,
                            "detail": "sealed field(s) flow into a run() with external model/CLI/network egress",
                        }
                    )
                else:
                    airgapped_mounts += 1
    return findings, airgapped_mounts


def audit_information_flow(source: str) -> dict[str, object]:
    """Static AST information-flow & channel-capacity audit for a Souk program."""
    tree = ast.parse(source)
    consts = _module_constants(tree)
    sealed = _sealed_fields(tree, consts)
    egress = _egress_info(tree, consts)
    harnesses = declared_harnesses(source)
    models = declared_models(source)
    taint_findings, airgapped_mounts = _analyze_taint(tree, set(sealed), consts)

    external_hosts = sorted(
        {host for h in harnesses for host in HARNESS_SPECS[h].api_hosts}
        | {m.split(":", 1)[0] for m in models}
    )
    high_leaks = [f for f in taint_findings if f["severity"] == "high"]
    if high_leaks:
        verdict = "review_required"
    elif (
        not taint_findings
        and not external_hosts
        and egress["allow_freeform_reply"] is False
        and egress["bits_per_output"] is not None
    ):
        verdict = "verified_airgapped_bounded"
    elif not high_leaks:
        verdict = "verified_no_direct_leak"
    else:
        verdict = "review_required"

    return {
        "verdict": verdict,
        "sealed_fields": sealed,
        "airgapped_enclave_mounts": airgapped_mounts,
        "egress": egress,
        "external_providers": external_hosts,
        "taint_findings": taint_findings,
    }
