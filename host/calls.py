import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from engine import Engine

import tool_keys
import views
from lifecycles import OPEN
from sandbox import EvaluationUnavailable, names_tool
from schema import Schema, validate
from shapes import (
    JSON,
    Approval,
    ApprovalArgs,
    CallResult,
    DebugGrantResult,
    GuardDecision,
    JournalRow,
    PendingCallRow,
    QuestionRow,
    Ruling,
    ThreadRow,
    TimerRow,
)
from souk_sdk import Answer, ToolDone
from store import VIEW_VERSION, dumps
from tools import (
    DEBUG_DEFAULT_DAYS,
    DEBUG_EVERY_MEMBER,
    DEBUG_OPEN,
    DEBUG_OWN_RULE,
    DEBUG_REFUSED,
    DebugReadArgs,
    NotSent,
    Tool,
    debug_card,
    native_schema,
)

# A tool's run returns this when its result comes later, as its ToolDone.
STARTED = object()


def digest(value: object) -> str:
    return sha256(dumps(value).encode()).hexdigest()


@dataclass(frozen=True)
class Context:
    engine: object
    thread: str | None
    origin: str
    at: float
    call_id: str


def call_cause(self: "Engine", call_id: str) -> int | None:
    decision = self.store.row("decisions", self.souk, call_id.split(":")[0])
    return decision["event_seq"] if decision else None


def call_origin(self: "Engine", call_id: str, origin: str) -> str:
    if origin != "approved":
        return origin
    # A row out of SQLite: an approved call's pending row was written when it was asked.
    pending = cast(PendingCallRow, self.store.row("pending_calls", self.souk, call_id))
    return pending["origin"]


def before_tool(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    origin: str,
    call_id: str,
) -> tuple[str, JSON, GuardDecision, str | None]:
    """The program's decision on a call, evaluated outside the store lock and not logged."""
    revision = self.program(thread)[0]
    argument: JSON = dict(
        tool=tool, args=args, origin=origin, thread=thread, call_id=call_id
    )
    with self.lock:
        bundle = self.bundle(revision)
        snapshot = self.store.view(self.souk)
    result, error = self.sandbox.evaluate_result(
        bundle, "before_tool", argument, snapshot, read=self.program_read
    )
    return revision, argument, result, error


def debug_rule(self: "Engine") -> str:
    """How this Souk answers operators' read requests, in one sentence: its before_tool on an
    example debug_read request, decided as the guard would, with nothing logged or asked."""
    call: JSON = dict(question="Why did a run take so long?", days=DEBUG_DEFAULT_DAYS)
    call["until"] = self.clock() + DEBUG_DEFAULT_DAYS * 86400
    *_, result, error = self.before_tool(None, "debug_read", call, "operator", "debug")
    if error is None and result["kind"] == "modify":
        # A rewritten call is guarded once more; a second rewrite fails closed.
        *_, result, error = self.before_tool(
            None, "debug_read", result["args"], "operator", "debug"
        )
    if error is not None:
        return DEBUG_REFUSED
    if result["kind"] == "allow":
        governed = (
            result["args"].get("rule") == "governance" and self.open_since_alone()
        )
        return DEBUG_OPEN if governed else DEBUG_EVERY_MEMBER
    return DEBUG_OWN_RULE if result["kind"] == "approve_by" else DEBUG_REFUSED


def open_since_alone(self: "Engine") -> bool:
    """Whether the revision in effect took effect before anyone but the creator joined, so
    every member's words were written under it."""
    return not self.scoped.execute(
        "SELECT 1 FROM events m JOIN instances i ON i.id=m.souk WHERE m.souk=?"
        " AND m.kind='State' AND json_extract(m.payload,'$.table')='members'"
        " AND json_extract(m.payload,'$.id')!=i.created_by AND m.seq<(SELECT max(seq)"
        " FROM events WHERE souk=m.souk AND kind='State'"
        " AND json_extract(payload,'$.table')='souks' AND json_extract(payload,'$.id')='current')"
    ).fetchone()


def debug_joined(self: "Engine", person: str, at: float) -> None:
    """A newcomer is asked on each open card the host made to ask every member, and every
    grant given before they joined ends: no operator reads their words without asking again."""
    others = self.rows("members").keys() - {person}
    for id, p in self.rows("pending_calls").items():
        if (
            p["tool"] == "debug_read"
            and p["state"] == "pending"
            and not {"needed", "weights"} & p.keys()
            and others <= set(p["approvers"])
        ):
            q = cast(QuestionRow, self.store.row("questions", self.souk, id))
            self.put(
                "pending_calls",
                id,
                {**p, "approvers": [*p["approvers"], person]},
                p["thread"],
                at,
            )
            self.put(
                "questions",
                id,
                {**q, "members": [*q["members"], person]},
                q["thread"],
                at,
            )
    for id, j in self.rows("tool_journal").items():
        r = cast(DebugGrantResult, j["result"])
        if j["tool"] == "debug_read" and j["state"] == "done" and r["until"] > at:
            self.put(
                "tool_journal", id, {**j, "result": {**r, "until": at}}, j["thread"], at
            )


def guard(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    origin: str,
    call_id: str,
    at: float,
) -> GuardDecision:
    if thread and self.helped(thread):
        # The host owns help threads: one post per run, which effect keeps
        # inside the thread; nothing else acts in them.
        if tool != "post":
            return Ruling(kind="deny", args=dict(reason="help threads only take posts"))
        # Agent call ids are "<seq>:<index>:<model call id>"; the run is the first two.
        if origin == "agent" and self.answered(":".join(call_id.split(":")[:2])):
            return Ruling(
                kind="deny",
                args=dict(reason="You have already answered. End your turn now."),
            )
        return Ruling(kind="allow", args={})
    revision, argument, result, error = self.before_tool(
        thread, tool, args, origin, call_id
    )
    if error == "sandbox unavailable" and origin == "program" and self.delivering:
        raise EvaluationUnavailable(error)
    if error is not None:
        self.program_error(
            "before_tool", revision, error, thread, call_id=call_id, tool=tool
        )
    self.log(
        "Evaluation",
        dict(
            function="before_tool",
            view_version=VIEW_VERSION,
            argument=argument,
            program_sha=revision,
            result=result,
        ),
        thread,
        at,
    )
    return result


def guarded(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    *,
    call_id: str,
    origin: str = "program",
    approved_hash: str | None = None,
) -> CallResult:
    with self.delivery_lock:
        at = self.clock()
        args, definition, pending, existing = self.call_identity(
            thread, tool, args, call_id, origin, approved_hash
        )
        if existing is not None:
            return existing
        # The call as its identity is checked; a rewrite below changes args, not this.
        original_args = args
        refused = None
        if definition.program_only and self.call_origin(call_id, origin) != "program":
            reason = "this tool may only be called by the program"
            refused = CallResult(
                state="denied",
                call_id=call_id,
                reason=reason,
                result=dict(status="rejected", error=reason),
            )
        elif definition.auth and not tool_keys.held(
            self.store, self.souk, definition.auth
        ):
            refused = CallResult(
                state="denied",
                call_id=call_id,
                reason={"code": "no_tool_key", "key": definition.auth},
            )
        if refused is not None:
            return self.deny_call(thread, tool, args, call_id, origin, refused)
        schema, failure = self.call_schema(definition, tool, call_id)
        if failure is None:
            failure = self.invalid_call(
                # call_schema gives a schema whenever it gives no failure.
                args,
                cast(Schema, schema),
                definition,
                call_id,
                partial=True,
            )
        if failure is not None:
            return self.deny_call(thread, tool, original_args, call_id, origin, failure)
        args, decision, failure = self.guard_call(
            thread,
            tool,
            args,
            origin,
            call_id,
            at,
            approved_hash,
            # call_schema gives a schema whenever it gives no failure.
            cast(Schema, schema),
            definition,
        )
        if failure is not None:
            return self.deny_call(thread, tool, original_args, call_id, origin, failure)
        # guard_call gives a decision whenever it gives no failure.
        decision = cast(GuardDecision, decision)
        if decision["kind"] == "approve_by":
            result = self.request_approval(
                thread, tool, args, origin, call_id, at, decision, pending
            )
            if result is not None:
                return self.deny_call(
                    thread, tool, original_args, call_id, origin, result
                )
        entry = JournalRow(
            call_id=call_id,
            thread=thread,
            tool=tool,
            args=args,
            origin=origin,
            state="started",
            result=None,
            at=at,
        )
        if definition.internal:
            return self.execute(entry, definition)
        self.put("tool_journal", call_id, entry, thread, at)
    return self.execute(entry, definition)


def deny_call(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    call_id: str,
    origin: str,
    result: CallResult,
) -> CallResult:
    if (
        result["state"] != "denied"
        or self.store.row("tool_journal", self.souk, call_id) is not None
    ):
        return result
    row = JournalRow(
        call_id=call_id,
        thread=thread,
        tool=tool,
        args=args,
        origin=origin,
        state="denied",
        result={"reason": result.get("reason")},
        at=self.clock(),
    )
    resolved = self.call_origin(call_id, origin)
    if resolved == "program" and self.call_cause(call_id) is not None:
        self.complete_tool(row)
    elif resolved == "agent":
        # The thread's receipt; an Amin's arguments may carry what members may not read.
        row.update(args={}, args_hash=digest(args))
        self.put("tool_journal", call_id, row, thread, row["at"])
    return result


def call_identity(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    call_id: object,
    origin: str,
    approved_hash: str | None,
) -> tuple[JSON, Tool, PendingCallRow | None, CallResult | None]:
    pending = None
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("missing call identity")
    if origin == "agent":
        # Under delivery_lock, so it orders against the deadline's commit.
        self.check_active(":".join(call_id.split(":")[:2]))
    args = json.loads(dumps(args))
    if tool == "post" and not args.get("thread"):
        args["thread"] = thread  # a post goes to its own thread unless it names one
    revision = self.program(thread)[0]
    definition = self.definition(revision, tool)
    if approved_hash is not None and digest(args) != approved_hash:
        raise ValueError("approved call changed")
    if origin == "approved":
        pending = self.store.row("pending_calls", self.souk, call_id)
        if (
            not pending
            or pending["state"] != "authorized"
            or approved_hash != pending["args_hash"]
            or thread != pending["thread"]
            or tool != pending["tool"]
        ):
            raise PermissionError("not approved")
    existing = self.store.row("tool_journal", self.souk, call_id)
    if existing:
        same = (
            existing["args_hash"] == digest(args)
            if "args_hash" in existing
            else dumps(existing["args"]) == dumps(args)
        )
        if existing["tool"] != tool or not same:
            raise ValueError("call identity reused with different tool or arguments")
        return (
            args,
            definition,
            pending,
            CallResult(
                state=existing["state"],
                result=existing.get("result"),
                call_id=call_id,
            ),
        )
    return args, definition, pending, None


def call_schema(
    self: "Engine", definition: Tool, tool: str, call_id: str
) -> tuple[Schema | None, CallResult | None]:
    schema = definition.schema
    if schema is None:
        # Native definitions come from the runtime tool offered on this call.
        native = native_schema.get()
        if native is None or native[0] != tool:
            return None, CallResult(
                state="denied",
                call_id=call_id,
                reason={
                    "code": "invalid_tool_arguments",
                    "path": "$",
                    "expected": "active runtime tool schema",
                },
            )
        # The runtime's own JSON Schema for the tool, which validate reads as its subset.
        schema = cast(Schema, native[1])

    return schema, None


def invalid_call(
    self: "Engine",
    arguments: JSON,
    schema: Schema,
    definition: Tool,
    call_id: str,
    partial: bool = False,
) -> CallResult | None:
    error = validate(
        arguments,
        Schema(type="object") | schema,
        partial=partial,
        required=definition.completed_required,
    )
    if error:
        return CallResult(
            state="denied",
            call_id=call_id,
            reason={"code": "invalid_tool_arguments", **error},
        )
    return None


NO_DELETE_RULE = (
    "This Souk's program has no rule for ending a Souk others have joined, so it can't be"
    " deleted."
)


def _apply_revise_notice(
    tool: str,
    args: JSON,
    decision: GuardDecision,
    modified_notice: bool,
    call_id: str,
) -> tuple[JSON, CallResult | None]:
    """Apply explicit programmable notice from before_tool (allow/approve_by/modify) on revise."""
    if tool != "revise":
        return args, None
    kind = decision["kind"]
    if kind in ("allow", "approve_by") and "notice" in decision["args"]:
        raw = cast(Mapping[str, object], decision["args"])["notice"]
        if type(raw) is not int or raw < 0:
            return args, CallResult(
                state="denied",
                call_id=call_id,
                reason="before_tool notice must be a nonnegative integer of seconds",
            )
        return {**args, "notice": raw, "notice_ruled": True}, None
    if modified_notice:
        raw = args.get("notice")
        if type(raw) is not int or raw < 0:
            return args, CallResult(
                state="denied",
                call_id=call_id,
                reason="before_tool notice must be a nonnegative integer of seconds",
            )
        return {**args, "notice_ruled": True}, None
    return args, None


def _eval_with_modify(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    origin: str,
    call_id: str,
    at: float,
    approved_hash: str | None,
    schema: Schema,
    definition: Tool,
) -> tuple[JSON, GuardDecision | None, CallResult | None]:
    orig_notice = args.get("notice")
    modified_notice = False
    decision: GuardDecision = self.guard(thread, tool, args, origin, call_id, at)
    if decision["kind"] == "modify":
        if approved_hash:
            return args, None, CallResult(state="denied", call_id=call_id)
        # The rewritten call is guarded again; a second rewrite fails closed.
        args = decision["args"]
        modified_notice = (
            tool == "revise" and "notice" in args and args.get("notice") != orig_notice
        )
        if failure := self.invalid_call(args, schema, definition, call_id):
            return args, None, failure
        decision = self.guard(thread, tool, args, origin, call_id, at)
        if decision["kind"] == "modify":
            return args, None, CallResult(state="denied", call_id=call_id)
    args, notice_err = _apply_revise_notice(
        tool, args, decision, modified_notice, call_id
    )
    if notice_err is not None:
        return args, None, notice_err
    return args, decision, None


def guard_call(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    origin: str,
    call_id: str,
    at: float,
    approved_hash: str | None,
    schema: Schema,
    definition: Tool,
) -> tuple[JSON, GuardDecision | None, CallResult | None]:
    # Reads are guarded too: a program may deny reading another member's data.
    args, maybe_decision, failure = _eval_with_modify(
        self, thread, tool, args, origin, call_id, at, approved_hash, schema, definition
    )
    if failure is not None or maybe_decision is None:
        return args, None, failure
    decision: GuardDecision = maybe_decision
    if (
        tool == "revise"
        and origin == "member"
        and decision["kind"] == "allow"
        and decision["args"].get("rule") != "governance"
        and args.get("by") != args.get("creator")
    ):
        # A plain allow() is often a fall-through: only a kit rule lets a member other than
        # the creator schedule a revision.
        reason = "Only this Souk's creator revises its program."
        decision = {"kind": "deny", "args": {"reason": reason}}
    if tool == "delete" and origin == "agent":
        decision = {
            "kind": "deny",
            "args": {"reason": "The Amin can't delete its Souk."},
        }
    elif (
        tool == "delete"
        and origin == "member"
        and (
            not names_tool(self.program()[1], "delete")
            or (
                decision["kind"] == "allow"
                and decision["args"].get("rule") != "governance"
            )
        )
    ):
        # A program rules on deletion only by naming the tool; otherwise, or with a plain
        # allow() that may be a fall-through, a member deletes only a Souk nobody else was in.
        if any(m != args.get("by") for m in self.ever_members()):
            decision = {"kind": "deny", "args": {"reason": NO_DELETE_RULE}}
        else:
            decision = {"kind": "allow", "args": {}}
            self.fallback_deletes.add(call_id)
    if (
        tool == "debug_read"
        and self.call_origin(call_id, origin) == "operator"
        and decision["kind"] == "allow"
        and (
            decision["args"].get("rule") != "governance" or not self.open_since_alone()
        )
    ):
        # A plain allow() is often a fall-through: without a kit rule's allow, opening the
        # Souk to operators takes every member's approval, and the cards lapse with the read.
        # A kit rule opens only words written under it: once someone joined before the
        # revision in effect, reads take every member's approval too.
        # Out of json.loads (_call_identity's, or the sandbox's for a rewrite); the schema
        # checked until is a number.
        until = cast(float, args["until"])
        members, wait = sorted(self.rows("members")), until - at
        options = ["approve", "reject"]
        decision = {
            "kind": "approve_by",
            "args": {"members": members, "options": options, "wait": wait},
        }
    decision = _enforce_trace_export(tool, origin, decision)
    kind = decision["kind"]
    if kind == "deny":
        # The program's own words tell the agent what to change.
        return (
            args,
            None,
            CallResult(
                state="denied",
                call_id=call_id,
                reason=decision["args"].get("reason", ""),
            ),
        )
    if failure := self.invalid_call(args, schema, definition, call_id):
        return args, None, failure
    return args, decision, None


def _enforce_trace_export(
    tool: str, origin: str, decision: GuardDecision
) -> GuardDecision:
    """Fail-closed rule for trace_export: block the Amin and plain fall-through allow()."""
    if tool != "trace_export":
        return decision
    if origin == "agent":
        return {
            "kind": "deny",
            "args": {"reason": "The Amin can't export its Souk's traces."},
        }
    if (
        origin == "member"
        and decision["kind"] == "allow"
        and decision["args"].get("rule") != "trace_export"
    ):
        return {
            "kind": "deny",
            "args": {"reason": "This Souk does not explicitly allow trace export."},
        }
    return decision


def tally(members: Iterable[str], weights: Mapping[str, int] | None) -> int:
    """What the members' approvals count for: one each, or their weights."""
    members = set(members)
    return len(members) if weights is None else sum(weights.get(m, 0) for m in members)


def request_approval(
    self: "Engine",
    thread: str | None,
    tool: str,
    args: JSON,
    origin: str,
    call_id: str,
    at: float,
    decision: Approval,
    pending: PendingCallRow | None,
) -> CallResult | None:
    approvers = decision["args"]["members"]
    weights = decision["args"].get("weights")
    needed = decision["args"].get("needed", len(set(approvers)))
    wait = decision["args"].get("wait")
    if (
        not approvers
        or (wait is not None and (type(wait) not in (int, float) or wait <= 0))
        or not set(approvers) <= self.rows("members").keys()
        or type(needed) is not int
        or (
            weights is not None
            and not all(type(w) is int and w >= 0 for w in weights.values())
        )
        or not 0 < needed <= tally(approvers, weights)
    ):
        return CallResult(state="denied", call_id=call_id)
    if origin == "approved":
        # _call_identity refused an approved call with no pending row.
        approved = cast(PendingCallRow, pending)["approved"]
        if tally(set(approvers) & set(approved), weights) < needed:
            return CallResult(state="denied", call_id=call_id)
    else:
        if self.store.row("pending_calls", self.souk, call_id) is None:
            row = PendingCallRow(
                call_id=call_id,
                args_hash=digest(args),
                origin=origin,
                tool=tool,
                args=args,
                thread=thread,
                approvers=approvers,
                approved=[],
                state="pending",
            )
            if "needed" in decision["args"]:
                row["needed"] = needed
            if weights is not None:
                row["weights"] = weights
            self.put("pending_calls", call_id, row, thread, at)
        if self.store.row("questions", self.souk, call_id) is None:
            self.effect(
                "ask",
                dict(
                    members=approvers,
                    # The card's own id is the call's: a model's tool-call id stays out of the text.
                    question=dumps(
                        dict(
                            args_hash=digest(args),
                            member_names=self.store.member_names(self.souk, args),
                            tool=tool,
                            args=args,
                            **(
                                {"needed": needed}
                                if "needed" in decision["args"]
                                else {}
                            ),
                            **({"weights": weights} if weights is not None else {}),
                            **(
                                # Out of _call_identity's json.loads, as debug_read's
                                # schema checked them.
                                {"text": debug_card(cast(DebugReadArgs, args))}
                                if tool == "debug_read"
                                else {}
                            ),
                        )
                    ),
                    options=decision["args"]["options"],
                    # A card with a wait lapses then: expiry is an Answer valued "expired".
                    until=None if wait is None else at + wait,
                ),
                Context(self, thread, "program", at, call_id),
            )
        return CallResult(state="pending", call_id=call_id)
    return None


def execute(self: "Engine", entry: JournalRow, definition: Tool) -> CallResult:
    ctx = Context(self, entry["thread"], entry["origin"], entry["at"], entry["call_id"])
    try:
        if definition.internal:
            with self.store.transaction():
                result = definition.run(entry["args"], ctx)
                dumps(result)
                entry.update(state="done", result=result)
                return self.complete_tool(entry)
        result = definition.run(entry["args"], ctx)
        if result is STARTED:
            return CallResult(state="started", result=None, call_id=entry["call_id"])
        dumps(result)
        entry.update(state="done", result=result)
    except Exception as exc:
        state = (
            "failed"
            if definition.internal or definition.sandboxed or isinstance(exc, NotSent)
            else "unknown"
        )
        entry.update(
            state=state, result={"error": str(exc)}, error_class=type(exc).__name__
        )
        if definition.internal:
            return self.complete_tool(entry)
    with self.delivery_lock, self.lock:
        return self.complete_tool(entry)


def complete_tool(self: "Engine", entry: JournalRow) -> CallResult:
    at = self.clock()
    with self.store.transaction():
        self.put("tool_journal", entry["call_id"], entry, entry["thread"], at)
        pending = self.store.row("pending_calls", self.souk, entry["call_id"])
        if pending:
            pending["state"] = entry["state"]
            self.put("pending_calls", entry["call_id"], pending, entry["thread"], at)
        self.receive(
            ToolDone(
                entry["tool"],
                entry["args"],
                entry["result"],
                self.call_origin(entry["call_id"], entry["origin"]),
                state=entry["state"],
                cause=self.call_cause(entry["call_id"]),
                souk=self.souk,
                thread=entry["thread"],
                at=at,
            ),
            deliver=False,
        )
    return CallResult(
        state=entry["state"], result=entry["result"], call_id=entry["call_id"]
    )


def _fresh_weights(
    self: "Engine", p: PendingCallRow, call_id: str, at: float
) -> ApprovalArgs | None:
    decision = self.guard(p["thread"], p["tool"], p["args"], p["origin"], call_id, at)
    if decision["kind"] == "approve_by" and "weights" in decision["args"]:
        return decision["args"]
    return None


def _apply_weights(p: PendingCallRow, fresh: ApprovalArgs) -> None:
    # With no needed, every approver's count is needed, as when the call was asked.
    if "weights" not in fresh:
        return
    stored = p.get("needed", len(set(p["approvers"])))
    p.update(weights=fresh["weights"], needed=fresh.get("needed", stored))


def _run_authorized(self: "Engine", p: PendingCallRow, call_id: str) -> CallResult:
    result = self.guarded(
        p["thread"],
        p["tool"],
        p["args"],
        origin="approved",
        approved_hash=p["args_hash"],
        call_id=call_id,
    )
    if result["state"] != "started":
        p["state"] = result["state"]
        self.put("pending_calls", call_id, p, p["thread"], self.clock())
    return result


def approve(
    self: "Engine", call_id: str, member: str, *, value: object, at: float
) -> CallResult | None:
    # A row out of SQLite: answer reaches here only for a call with a pending row.
    p = cast(PendingCallRow, self.store.row("pending_calls", self.souk, call_id))
    # Weighted approvals count the weights the program's rule gives at this answer.
    fresh = None
    answered = member in p["approved"] or member in p.get("rejected", ())
    if "weights" in p and p["state"] in OPEN["pending_calls"] and not answered:
        fresh = _fresh_weights(self, p, call_id, at)
    with self.delivery_lock, self.lock:
        p = cast(PendingCallRow, self.store.row("pending_calls", self.souk, call_id))
        if fresh is not None:
            _apply_weights(p, fresh)
        if member not in p["approvers"]:
            raise PermissionError("not an approver")
        if p["state"] not in OPEN["pending_calls"]:
            journal = self.store.row("tool_journal", self.souk, call_id) or {}
            return CallResult(
                state=p["state"], call_id=call_id, result=journal.get("result")
            )
        # A row out of SQLite: the call's card was asked with its pending row.
        options = cast(QuestionRow, self.store.row("questions", self.souk, call_id))[
            "options"
        ]
        if value not in options:
            raise ValueError("invalid approval")
        if member in p["approved"]:
            if p["state"] != "authorized" or self.store.row(
                "tool_journal", self.souk, call_id
            ):
                return None
        elif member in p.get("rejected", ()):
            return None
        else:
            # Rejected once too few approvers are left, authorized once enough approved.
            needed, weights = (
                p.get("needed", len(set(p["approvers"]))),
                p.get("weights"),
            )
            if value != options[0]:
                p["rejected"] = sorted(set(p.get("rejected", ())) | {member})
                left = set(p["approvers"]) - set(p["rejected"])
                if tally(left, weights) < needed:
                    p["state"] = "rejected"
            else:
                p["approved"] = sorted(set(p["approved"]) | {member})
                if tally(p["approved"], weights) >= needed:
                    p["state"] = "authorized"
            self.put("pending_calls", call_id, p, p["thread"], at)
            q = cast(QuestionRow, self.store.row("questions", self.souk, call_id))
            if "needed" in p and p["state"] != "pending" and not q["expired"]:
                # Decided either way: the other approvers' cards close.
                closed: QuestionRow = {**q, "expired": True}
                self.put("questions", call_id, closed, p["thread"], at)
    if p["state"] == "authorized":
        return _run_authorized(self, p, call_id)
    return None


def left_cards(self: "Engine", person: str, *, at: float) -> None:
    """Someone who left is no longer asked: each open card they hadn't answered goes on with
    who remains. An approval is decided again without them, and a card nobody is left to
    answer closes as an expired one does."""
    authorized: list[PendingCallRow] = []
    with self.delivery_lock, self.lock, self.store.transaction():
        for id, q in list(self.rows("questions").items()):
            if q["expired"] or person not in q["members"] or person in q["answers"]:
                continue
            q["members"] = [m for m in q["members"] if m != person]
            p = self.store.row("pending_calls", self.souk, id)
            if p is not None and p["state"] == "pending":
                # Weighted approvals count the weights the program's rule gives now.
                if "weights" in p and (fresh := _fresh_weights(self, p, id, at)):
                    _apply_weights(p, fresh)
                p["approvers"] = [m for m in p["approvers"] if m != person]
                needed, weights = (
                    p.get("needed", len(set(p["approvers"]))),
                    p.get("weights"),
                )
                left = set(p["approvers"]) - set(p.get("rejected", ()))
                if not left or tally(left, weights) < needed:
                    p["state"] = "rejected"
                elif tally(p["approved"], weights) >= needed:
                    p["state"] = "authorized"
                    authorized.append(p)
                self.put("pending_calls", id, p, p["thread"], at)
            if q["members"] and (p is None or p["state"] != "rejected"):
                closed = p is not None and p["state"] == "authorized"
                self.put("questions", id, {**q, "expired": closed}, q["thread"], at)
                continue
            self.put("questions", id, {**q, "expired": True}, q["thread"], at)
            lapsed = Answer(
                id, None, "expired", souk=self.souk, thread=q["thread"], at=at
            )
            self.receive(lapsed, deliver=False)
    for p in authorized:
        _run_authorized(self, p, p["call_id"])
    self.deliver()


def _release_files(self: "Engine", raw_files: list[JSON]) -> list[JSON]:
    # Only the reference and what the recipient sees before downloading it.
    return [
        dict(message_id=f["message_id"], file_index=f["file_index"])
        | {
            k: v
            for k, v in views.attachment(
                self.store, self.souk, f["message_id"], f["file_index"]
            ).items()
            if k in ("filename", "mime_type")
        }
        for f in raw_files
    ]


# A post's, reply's or card's data for members' clients: small, since every inbox read carries it.
DATA_LIMIT = 4096


def client_data(self: "Engine", args: JSON, ctx: Context) -> JSON | None:
    """The program's data on a post, reply or card, checked; None when there is none."""
    if "data" not in args or args["data"] is None:
        return None
    if self.call_origin(ctx.call_id, ctx.origin) != "program":
        raise PermissionError("only the program attaches data")
    data = args["data"]
    if not isinstance(data, dict):
        raise ValueError("data is a JSON object")
    if len(json.dumps(data, ensure_ascii=False).encode()) > DATA_LIMIT:
        raise ValueError(f"data is at most {DATA_LIMIT} bytes as JSON")
    return cast(JSON, data)


def effect(self: "Engine", name: str, args: JSON, ctx: Context) -> JSON:
    thread, at, id = ctx.thread, ctx.at, ctx.call_id
    if ctx.origin == "agent" and name in {"reply", "ask", "post"}:
        # A row out of SQLite: an Amin's run works in its thread.
        members = cast(ThreadRow, self.store.row("threads", self.souk, thread))[
            "members"
        ]
        recipients = (
            [cast(str, args["member"])]
            if name == "reply"
            else members
            if name == "post"
            else cast(list[str], args["members"])
        )
        if not set(recipients) <= set(members):
            raise PermissionError(
                f"{name} takes person IDs of this thread's members; "
                "post with no thread reaches all of them"
            )
    if name == "record":
        # A row out of SQLite: a finding is recorded in its own thread.
        t = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        t["records"][cast(str, args["finding"])] = args
        # The thread's row was just read, so it has an ID.
        self.put("threads", cast(str, thread), t, thread, at)
    elif name in {"reply", "post"}:
        if name == "reply":
            recipients = [cast(str, args["member"])]
            if not set(recipients) <= self.rows("members").keys():
                raise ValueError("unknown recipient")
        else:
            if args["thread"] != thread:
                raise PermissionError(
                    f"post reaches only this thread, {thread}; leave thread out"
                )
            # A row out of SQLite: a post reaches its own thread.
            recipients = cast(ThreadRow, self.store.row("threads", self.souk, thread))[
                "members"
            ]
        origin = self.call_origin(id, ctx.origin)
        output: JSON = dict(
            text=cast(str, args["text"]),
            recipients=recipients,
            origin=origin,
            kind=name,
        )
        if raw_files := args.get("files"):
            if origin != "program":
                raise PermissionError("only the program releases attachments")
            output["files"] = _release_files(self, cast(list[JSON], raw_files))
        if (data := client_data(self, args, ctx)) is not None:
            output["data"] = data
        decision = self.store.row("decisions", self.souk, id.split(":")[0])
        if decision and decision.get("notice_checked") is False:
            output["call_id"] = id
        self.log("Output", output, thread, at)
    elif name in {"ask", "propose"}:
        ask_members = cast(list[str], args["members"])
        if not set(ask_members) <= self.rows("members").keys():
            raise ValueError("unknown question member")
        options = cast(list[str], args.get("options", []))
        question = QuestionRow(
            id=id,
            thread=thread,
            members=ask_members,
            prompt=cast(str, args["question"]),
            options=options,
            # A question without options can only be answered in words.
            free_text=cast(bool, args.get("free_text", not options)),
            until=cast(float | None, args.get("until")),
            answers={},
            expired=False,
            proposal_id=cast(str | None, args.get("proposal_id")),
        )
        if (data := client_data(self, args, ctx)) is not None:
            question["data"] = data
        self.put("questions", id, question, thread, at)
    elif name == "set_timer":
        if (args.get("thread") or thread) != thread:
            raise PermissionError("cross-thread timer")
        row = TimerRow(
            id=id,
            souk=self.souk,
            thread=thread,
            name=cast(str, args["name"]),
            at=self.timer_at(id, cast(float, args["at"]), at),
            fired=False,
        )
        self.put("timers", id, row, thread, at)
    return {"id": id}


def answer(
    self: "Engine", question: str, member: str, value: object, *, at: float
) -> CallResult | None:
    with self.delivery_lock, self.lock:
        q = self.store.row("questions", self.souk, question)
        if q is None:
            raise ValueError(
                "no such question: souk_inbox lists your open cards, each with its id"
            )
        if member not in q["members"]:
            raise PermissionError("not asked")
        if q["expired"] or (q["until"] is not None and at >= q["until"]):
            raise ValueError("question expired")
        if member in q["answers"]:
            raise ValueError("already answered")
        if not q["free_text"] and value not in q["options"]:
            raise ValueError(f"answer must be one of {q['options']}")
        q["answers"][member] = value
        q["answered_at"] = at
        with self.store.transaction():
            self.question_event(
                q,
                Answer(
                    question,
                    member,
                    value,
                    souk=self.souk,
                    thread=q["thread"],
                    at=at,
                ),
            )
    result = None
    if self.store.row("pending_calls", self.souk, question) is not None:
        result = self.approve(question, member, value=value, at=at)
    self.deliver()
    return result
