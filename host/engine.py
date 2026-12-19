"""Serialized host loop; external effects are never replayed."""

import itertools
import json
import logging
import os
import re
import sqlite3
import time
from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, replace
from datetime import UTC, datetime
from threading import Lock, RLock, Thread
from typing import Literal, cast, overload

import calls
import help
import runs
import tool_fetch
import tool_keys
import views
from auth import RUNS_PER_DAY, Auth
from calls import Context as Context
from calls import digest as digest
from help import HELP_PROMPT as HELP_PROMPT
from help import help_actions as help_actions
from help import help_prompt as help_prompt
from lifecycles import LIFECYCLES, OPEN
from repin import held_reason, in_flight, is_dev_env
from runs import RunDeadline as RunDeadline
from runs import RunFailed as RunFailed
from runs import seq_order as seq_order
from sandbox import (
    CLIENT,
    DECISIONS,
    NO_MODEL_WHEN_DRIVEN,
    RESULT_LIMIT,
    EvaluationUnavailable,
    Sandbox,
    check_roles,
    check_sizes,
    creator_roles,
    declared_drivers,
    declared_harnesses,
    declared_kits,
    declared_models,
    declared_revision_notice,
    declared_roles,
    declared_run_budget,
    imports_tool,
    program_bundle,
    validate_revision_notice,
    widened,
)
from schedules import PROGRAM_ERROR_LIMIT, dispatch
from schema import schema_problem
from shapes import (
    JSON,
    ActionRow,
    AdmitArgs,
    CallArgs,
    ClearArgs,
    Cleared,
    Cron,
    CurrentRow,
    DecisionRow,
    EndingRow,
    EventRow,
    FetchOutcome,
    FetchResponse,
    FlagArgs,
    InputEvent,
    JournalRow,
    KitModule,
    LaunchRow,
    MemberRow,
    MessageEvent,
    OpenThreadArgs,
    PendingCallRow,
    PendingKeysRow,
    PendingRow,
    PostArgs,
    QuestionRow,
    ReviseToolArgs,
    RevisionRow,
    Row,
    RunArgs,
    RunRow,
    SetRolesArgs,
    SetTimerArgs,
    Snapshot,
    SoukRow,
    ThreadRow,
    TimerRow,
    ToolDonePayload,
    ToolSpec,
)
from souk_sdk import (
    EVENTS,
    Answer,
    Event,
    Input,
    Invite,
    Joined,
    Left,
    Member,
    Message,
    RunInterrupted,
    Timer,
    event_dict,
    event_from,
)
from store import VIEW_VERSION, Store, dumps, program_event
from tools import (
    NATIVES,
    Handler,
    NotSent,
    Registry,
    Tool,
    ToolContext,
    builtins,
)
from views import NOT_THREAD_MEMBER as NOT_THREAD_MEMBER

ACTION_HANDLERS = {
    "admit": ("_apply_admit", True),
    "set_roles": ("_apply_set_roles", False),
    "run": ("_apply_run", False),
    "store": ("_apply_store", False),
    "redact": ("_apply_redact", False),
    "reply": ("_apply_reply", True),
    "post": ("_apply_post", True),
    "open_thread": ("_apply_open_thread", False),
    "set_timer": ("_apply_set_timer", True),
    "ask": ("_apply_ask", True),
    "call": ("_apply_call", True),
    "set_flag": ("_apply_set_flag", False),
    "clear_flag": ("_apply_clear_flag", False),
    "clear": ("_apply_clear", False),
}
ACTIONS = set(ACTION_HANDLERS)
# A chain of a program's own actions with nothing from outside in between: real programs
# act a handful of times per message, so this only stops one reacting to itself.
MAX_PROGRAM_CHAIN = 1000
RUNAWAY = (
    f"Stopped: this program took {MAX_PROGRAM_CHAIN} actions in a row with no member, agent "
    "or timer event between them, so it is probably reacting to its own actions."
)

# A program that re-arms its own timer never trips MAX_PROGRAM_CHAIN, because each firing is a
# new outside event, so this is what bounds such a loop.
TIMER_REARM_SECONDS = 60

# A generous ceiling stops a program from filling the host with pending timers.
TIMERS_PER_SOUK = 1000
# Amin runs one member's messages may start per rolling window, unless souk.py sets RUN_BUDGET.
RUN_BUDGET = 100
# A Souk's name, as members and discovery show it.
NAME_LIMIT = 80
# What one program tool call may do unless its @tool states limits: requests it makes, seconds
# for all of them, and bytes of each response and of what it hands back to the journal and the
# Amin's context.
TOOL_LIMITS = dict(seconds=25, requests=32, bytes=64 << 10)
# shortcut: a tool's result is at most what the sandbox may return, 16 MiB, since the journal
# carries it into every later snapshot the delivery thread builds; raise both together.
TOOL_BYTES_CEILING = RESULT_LIMIT
# A Souk's program-started network calls run 4 at a time on host threads, the rest waiting
# their turn as started, so a program can't start a host thread per call.
PROGRAM_FETCH_CALLS = 4
# A domain or *.domain, as a run's allow_out names one.
NETWORK_HOST = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
RUN_WINDOW_SECONDS = 3600
HELP_NEEDS_INVITE = (
    "The Amin answers help questions only for people invited to this Souk host, because the"
    " host pays for those answers itself. Anyone already invited can give you a network invite"
    " link, or invite you into one of their Souks. This Souk's guide (souk_guide) says how to"
    " take part, and what its program does with your messages is unchanged."
)
OVER_BUDGET = "run budget"


# Why a program's fetch failed, as the creator may see it: a member's private input can name
# the host, so only these reasons pass, with the host left out.
FETCH_REASONS = [
    (re.compile(r"fetch failed: (over the call's (\d+ s )?time limit)$"), r"\1"),
    (
        re.compile(
            r"fetch failed: [^: ]+: ([A-Z][A-Za-z]*(Error|Disconnected|Read|Line))$"
        ),
        r"\1",
    ),
    (
        re.compile(r"fetch failed: the response from .+ (exceeds \d+ KiB)$"),
        r"the response \1",
    ),
    (
        re.compile(r"fetch refused: .+ is not in .+'s network$"),
        "the host is not listed",
    ),
    (re.compile(r"fetch refused: .+ (does not resolve)$"), r"the host \1"),
    (re.compile(r"fetch refused: .+ (resolves to a private address)$"), r"the host \1"),
]


def fetch_reason(error: str) -> str:
    """The creator's view of a failed fetch: a listed reason, else only that it failed."""
    kind = "fetch refused" if error.startswith("fetch refused") else "fetch failed"
    for pattern, reason in FETCH_REASONS:
        if pattern.match(error):
            return f"{kind}: {pattern.sub(reason, error)}"
    return kind


class RevisionBlocked(ValueError):
    """A program aimed an action at a thread pinned to another revision."""

    def __init__(self, message: str, thread: str) -> None:
        super().__init__(
            f"{message}. A member of this thread can try souk_repin on it, or the program"
            " can open a new one under a different key"
        )
        self.thread = thread


def check_souk_name(name: str) -> None:
    if not name.isprintable() or len(name) > NAME_LIMIT:
        raise ValueError(f"name is at most {NAME_LIMIT} printable characters")


def seq_of(event: EventRow) -> int:
    return event["seq"]


# 2026-11-22T00:00:00Z: Souks created before it, without the flag, count as engaged.
ENGAGED_BEFORE = 1795305600


def high_velocity_host() -> bool:
    """Dev, Staging and previews apply every revision at once, whatever a Souk's notice."""
    return is_dev_env()


class Engine:
    call_cause = calls.call_cause
    call_origin = calls.call_origin
    guarded = calls.guarded
    deny_call = calls.deny_call
    call_identity = calls.call_identity
    call_schema = calls.call_schema
    invalid_call = calls.invalid_call
    guard_call = calls.guard_call
    request_approval = calls.request_approval
    execute = calls.execute
    complete_tool = calls.complete_tool
    effect = calls.effect
    answer = calls.answer
    helped = help.helped
    carried_copy = help.carried_copy
    help_message = help.help_message
    open_help = help.open_help
    answered = help.answered
    retried = help.retried
    inbox = views.inbox
    program_errors = views.program_errors
    kit_views = views.kit_views
    agent_context = views.agent_context
    resolve_files = views.resolve_files
    run_next = runs.run_next
    claim_run = runs.claim_run
    queued = runs.queued
    finish_run = runs.finish_run
    check_active = runs.check_active
    touched = runs.touched
    set_run_ref = runs.set_run_ref
    set_run_model_calls = runs.set_run_model_calls
    set_run_routing = runs.set_run_routing
    driven_run = runs.driven_run
    drive_call = runs.drive_call
    finish_driven = runs.finish_driven

    guard = calls.guard
    before_tool = calls.before_tool
    debug_rule = calls.debug_rule
    debug_joined = calls.debug_joined
    open_since_alone = calls.open_since_alone
    approve = calls.approve
    left_cards = calls.left_cards
    read = views.read

    def __init__(
        self,
        store: Store,
        souk: str,
        *,
        sandbox: Sandbox | None = None,
        tools: Registry | None = None,
        clock: Callable[[], float] = time.time,
        auth: Auth | None = None,
        template: str | None = None,
        deliver: bool = True,
    ) -> None:
        self.auth = auth or Auth(store, clock=clock)
        self.store, self.souk = store, souk
        self.scoped = store.scoped(souk)
        # The template it was created from, if any: one that has left the image still names a kit.
        self.template = template
        self.sandbox = sandbox or Sandbox()
        self._tools = tools or builtins()
        self.lock = store.lock
        self.clock = clock
        self.delivery_lock, self.redeliver = RLock(), False
        self.delivering = False
        # Every program event up to this seq has a fully applied decision.
        self.delivered = self._decided_through()
        self.checked_slot: int | None = None
        # The revision whose empty SCHEDULES the last finished dispatch read, if it was empty.
        self.unscheduled: str | None = None
        # A revision's schedules, worked out once; None where evaluating them failed.
        self.schedules: dict[str, list[Cron] | None] = {}
        self._kit_tools: dict[str, Registry] = {}
        self.kit_modules: dict[str, dict[str, KitModule]] = {}
        # In memory: a restart only gives a runaway program another run at the limit.
        self.chains: dict[int, int] = {}
        self._kits_loaded = False
        # When each sender's last run started; in memory, so a restart is oldest-first again.
        self.served: dict[str | None, int] = {}
        self.turns = itertools.count(1)
        self._decided: dict[str, bool] = {}
        # A member's bundle the revise tool may schedule before it is stored.
        self.offered: tuple[str, dict[str, str], list[ToolSpec]] | None = None
        # Program-started network calls waiting their turn, and how many workers run them.
        self.fetch_queue: deque[tuple[Handler, JSON, ToolContext, bool]] = deque()
        self.fetch_workers, self.fetch_lock = 0, Lock()
        # The runtime's record of a run, by its runtime run ID; the runtime runner sets it.
        self.run_trace: Callable[[str], object] | None = None
        # The Souk's browser gate, for kit tools that drive a lease; the runtime runner sets it.
        self.browser: Callable[..., list[object]] | None = None
        # A thread's workspace files as the runtime saved them; the runtime runner sets it.
        self.workspace: Callable[..., object] | None = None
        # Called with this Souk's ID once the host tool delete has run; the host sets it.
        self.on_end: Callable[[str], None] = lambda souk: None
        # Host callbacks delivering opt-in relay Input events and spawning child Souks (ADR 0038).
        self.relay_deliver: Callable[..., JSON] | None = None
        self.relay_spawn: Callable[..., JSON] | None = None
        self.on_activate_model_key: Callable[[str, str], None] | None = None
        self._relay_seen: set[tuple[str, str]] | None = None
        # Delete calls only the host's fallback allowed, rechecked at removal.
        self.fallback_deletes: set[str] = set()
        self.recover(deliver)

    def head_seq(self) -> int:
        # From SQLite: an aggregate query always returns one row.
        return (
            cast(
                sqlite3.Row,
                self.scoped.execute(
                    "SELECT max(seq) FROM events WHERE souk=?"
                ).fetchone(),
            )[0]
            or 0
        )

    def _decided_through(self) -> int:
        """Where a restart resumes, from the decisions table alone."""
        kinds = ",".join("?" * len(EVENTS))
        if self.store.is_ephemeral(self.souk):
            decisions = self.rows("decisions")
            seqs = [
                int(r[0])
                for r in self.scoped.execute(
                    f"SELECT seq FROM events WHERE souk=? AND kind IN ({kinds}) ORDER BY seq",
                    tuple(EVENTS),
                )
            ]
            for seq in seqs:
                d = decisions.get(str(seq))
                if (
                    d is None
                    or int(d.get("applied", 0)) < len(d.get("actions", ()))
                    or d.get("notice_checked") is False
                ):
                    return seq - 1
            return self.head_seq()
        # Match undecided() so recovery resumes at the first unfinished decision.
        # From SQLite: an aggregate query always returns one row.
        first: int | None = cast(
            sqlite3.Row,
            self.scoped.execute(
                "SELECT min(e.seq) FROM events e LEFT JOIN decisions d"
                " ON d.souk=e.souk AND d.id=CAST(e.seq AS TEXT)"
                f" WHERE e.souk=? AND e.kind IN ({kinds}) AND (d.id IS NULL"
                " OR json_extract(d.body,'$.applied') < json_array_length(d.body,'$.actions')"
                " OR json_extract(d.body,'$.notice_checked') = 0)",
                tuple(EVENTS),
            ).fetchone(),
        )[0]
        if first is not None:
            return first - 1
        return self.head_seq()

    @property
    def tools(self) -> Registry:
        self.load_kits()
        return self._tools

    @property
    def kit_tools(self) -> dict[str, Registry]:
        self.load_kits()
        return self._kit_tools

    def tools_for(self, revision: str) -> set[str]:
        return (
            self.tools.keys() - {t for r in self.kit_tools.values() for t in r}
        ) | self.kit_tools[revision].keys()

    def definition(self, revision: str, tool: str) -> Tool:
        if any(tool in r for r in self.kit_tools.values()):
            definition = self.kit_tools[revision].get(tool)
        else:
            definition = self.tools.get(tool)
        if definition is None:
            raise ValueError(f"unknown tool {tool}")
        return definition

    def load_kits(self) -> None:
        # On first use: a chain kit reads the log to register, and an idle Souk needs neither.
        if self._kits_loaded:
            return
        with self.lock:
            if self._kits_loaded:
                return
            # Pending and cancelled bundles must not install host-side tools.
            active: set[str] = {
                r[0]
                for r in self.scoped.execute(
                    "SELECT json_extract(payload,'$.body.program_sha') FROM events"
                    " WHERE souk=? AND kind='State'"
                    " AND json_extract(payload,'$.table')='souks'"
                    " AND json_extract(payload,'$.id')='current'"
                )
            }
            for revision, row in self.rows("souks").items():
                if "bundle" in row and revision in active:
                    self._register_kits(revision, row)
            self._kits_loaded = True

    def _register_kits(self, revision: str, row: RevisionRow) -> None:
        bundle = row["bundle"]
        registry = Registry()
        registry.engine = self
        registry.source = bundle["souk.py"]
        registry.bundle = bundle
        modules: dict[str, KitModule] = {}
        for name in declared_kits(bundle["souk.py"]):
            modules[name] = self.kit_module(bundle, name)
        for module in modules.values():
            module["register"](registry)
        host = self._tools.keys() - {t for r in self._kit_tools.values() for t in r}
        # Checked once, at create or revise; a host tool added later takes precedence.
        for spec in row.get("tools", ()):
            if spec["name"] not in host and spec["name"] not in registry:
                registry.register(self.program_tool(spec))
        self.kit_modules[revision] = modules
        self._kit_tools[revision] = registry
        self._tools.update(registry)

    def declared_tools(self, bundle: dict[str, str]) -> list[ToolSpec]:
        """Specs of the tools souk.py defines with @tool; raises ValueError for one it can't have.
        Runs untrusted code: call it outside the store lock, and store the result."""
        if not any(
            imports_tool(text)
            for path, text in bundle.items()
            if path == "souk.py" or (path.startswith("lib/") and path.endswith(".py"))
        ):
            return []
        specs, error = self.sandbox.evaluate_result(bundle, "tools", {}, {})
        if error is not None:
            raise ValueError(f"program tools can't load: {error}")
        # Kit and runtime names are dotted, which program tool names never are.
        host = self._tools.keys() - {t for r in self._kit_tools.values() for t in r}
        for raw_spec in specs:
            if not isinstance(raw_spec, dict) or set(
                cast(dict[object, object], raw_spec)
            ) - {
                "network",
                "auth",
                "auth_header",
                "limits",
            } != {
                "name",
                "description",
                "parameters",
            }:
                raise ValueError("define program tools with @tool")
            spec = cast(JSON, raw_spec)
            name, schema = spec["name"], spec["parameters"]
            if not isinstance(name, str) or not re.fullmatch(
                r"[a-z][a-z0-9_]{0,63}", name
            ):
                raise ValueError(
                    f"tool name {name!r} must be lowercase letters, digits and underscores"
                )
            if name in host or name in NATIVES:
                raise ValueError(f"tool {name} is a host tool: give yours another name")
            if not isinstance(spec["description"], str):
                raise ValueError(f"tool {name}'s description must be text")
            network = spec.get("network", [])
            if not isinstance(network, list) or not all(
                isinstance(h, str) and NETWORK_HOST.fullmatch(h)
                for h in cast(list[object], network)
            ):
                raise ValueError(
                    f"tool {name}'s network lists hosts such as api.example.com"
                    " or *.example.com"
                )
            auth_header = spec.get("auth_header")
            if "auth" in spec and (
                not isinstance(spec["auth"], str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", spec["auth"])
                or not isinstance(auth_header, str)
                or auth_header.lower() not in tool_fetch.AUTH_HEADERS
                or not network
            ):
                raise ValueError(
                    f"tool {name}'s auth names a key in lowercase letters, digits, - and _,"
                    " on a tool with network, sent in Authorization (as Bearer), x-api-key,"
                    " api-key or x-goog-api-key"
                )
            raw_limits = spec.get("limits", {})
            limits = (
                cast(dict[object, object], raw_limits)
                if isinstance(raw_limits, dict)
                else None
            )
            limit_bytes = limits.get("bytes", 0) if limits is not None else 0
            if (
                limits is None
                or not set(limits) <= set(TOOL_LIMITS)
                or not all(type(n) is int and n > 0 for n in limits.values())
                or (isinstance(limit_bytes, int) and limit_bytes > TOOL_BYTES_CEILING)
            ):
                raise ValueError(
                    f"tool {name}'s limits are whole, positive seconds, requests and bytes,"
                    f" bytes at most {TOOL_BYTES_CEILING >> 20} MiB"
                )
            try:
                problem = schema_problem(schema)
            except RecursionError:
                problem = "nested too deeply"
            if (
                problem is None
                and isinstance(schema, dict)
                and cast(JSON, schema).get("type") != "object"
            ):
                problem = 'it must have "type": "object"'
            if problem:
                raise ValueError(f"tool {name}'s parameters: {problem}")
        # Each spec passed the checks above.
        return cast(list[ToolSpec], specs)

    def program_tool(self, spec: ToolSpec) -> Tool:
        def run(args: JSON, ctx: ToolContext) -> object:
            return self.call_program_tool(spec, args, ctx)

        return Tool(
            spec["name"],
            spec["parameters"],
            run,
            description=spec["description"],
            sandboxed=True,
        )

    def call_program_tool(self, spec: ToolSpec, args: JSON, ctx: ToolContext) -> object:
        """Run a program tool in the sandbox; the journal keeps its result, so replay never reruns it.
        Its fetch requests are made here, outside the sandbox, and the tool evaluated again.
        A program's or approved call to a network tool waits its turn in this Souk's queue and
        runs off the delivery lock; its ToolDone comes when the requests finish."""
        if spec.get("network") and ctx.origin != "agent":
            return self.offload(
                lambda a, c: self.run_program_tool(spec, a, c),
                args,
                ctx,
                sandboxed=True,
            )
        return self.run_program_tool(spec, args, ctx)

    def offload(
        self, run: Handler, args: JSON, ctx: ToolContext, sandboxed: bool = False
    ) -> object:
        """Run a call that waits on the network on this Souk's own fetch threads, off its
        delivery lock and off the host's clock and request threads; its ToolDone comes
        when run returns. As for any call, a host tool's failure after it may have sent
        is unknown; a sandboxed tool's, or a NotSent, failed."""
        with self.fetch_lock:
            self.fetch_queue.append((run, args, ctx, sandboxed))
            if self.fetch_workers < PROGRAM_FETCH_CALLS:
                self.fetch_workers += 1
                Thread(
                    target=self.fetch_worker, name="souk-tool-fetch", daemon=True
                ).start()
        return calls.STARTED

    def fetch_worker(self) -> None:
        """Run queued program network calls, oldest first, until none wait."""
        try:
            while True:
                with self.fetch_lock:
                    if not self.fetch_queue:
                        return
                    job = self.fetch_queue.popleft()
                self.finish_program_tool(*job)
        finally:
            with self.fetch_lock:
                self.fetch_workers -= 1

    def finish_program_tool(
        self, run: Handler, args: JSON, ctx: ToolContext, sandboxed: bool
    ) -> None:
        try:
            state, result = "done", run(args, ctx)
        except Exception as error:
            state = "failed" if sandboxed or isinstance(error, NotSent) else "unknown"
            result = {"error": str(error)}
        with self.delivery_lock, self.lock:
            entry = self.store.row("tool_journal", self.souk, ctx.call_id)
            # A restart in between already settled it as unknown.
            if entry is None or entry["state"] != "started":
                return
            completed: JournalRow = {**entry, "state": state, "result": result}
            self.complete_tool(completed)
        self.deliver()

    def _logged_fetch(
        self,
        name: str,
        request: object,
        ctx: ToolContext,
        do_fetch: Callable[[], FetchResponse],
    ) -> tuple[FetchResponse | None, FetchOutcome, bool]:
        response: FetchResponse | None = None
        sent = True
        try:
            response = do_fetch()
            outcome = FetchOutcome(status=response["status"])
        except tool_fetch.Refused as refused:
            outcome = FetchOutcome(error=f"fetch refused: {refused}")
            sent = False
        except ValueError as failure:
            outcome = FetchOutcome(error=str(failure))
        # The request is the tool's external effect; replay reads the journal, never this.
        self.log(
            "Fetched",
            dict(
                call_id=ctx.call_id,
                tool=name,
                **tool_fetch.summary(request),
                **outcome,
            ),
            ctx.thread,
        )
        return response, outcome, sent

    def run_program_tool(self, spec: ToolSpec, args: JSON, ctx: ToolContext) -> object:
        name, network = spec["name"], spec.get("network", [])
        revision = self.program(ctx.thread)[0]
        argument = dict(
            tool=name,
            args=args,
            origin=ctx.origin,
            thread=ctx.thread,
            call_id=ctx.call_id,
        )
        with self.lock:
            bundle = self.bundle(revision)
            snapshot = self.store.view(self.souk)
            rules = self.network_rules(name, network, ctx)
        if "auth" in spec and not tool_keys.held(self.store, self.souk, spec["auth"]):
            self.program_error(
                "on_call",
                revision,
                "no key",
                ctx.thread,
                call_id=ctx.call_id,
                tool=name,
            )
            raise ValueError(
                f"{name} failed: this Souk holds no key {spec['auth']}; whoever its rule"
                " lets revise supplies it with souk_revise tool_keys"
            )
        limits = TOOL_LIMITS | spec.get("limits", {})
        fetched: list[JSON]
        fetched, deadline = [], time.monotonic() + limits["seconds"]
        while True:
            result, error = self.sandbox.evaluate_result(
                bundle, "on_call", argument, snapshot, fetched, self.program_read
            )
            if error is not None or set(result) != {"program_fetch"}:
                break
            request = result["program_fetch"]

            def _fetch_step() -> FetchResponse:
                if len(fetched) == limits["requests"]:
                    raise tool_fetch.Refused(
                        f"a call makes at most {limits['requests']} requests"
                    )
                if time.monotonic() >= deadline:
                    raise ValueError(
                        f"fetch failed: over the call's {limits['seconds']} s time limit"
                    )
                if "auth" in spec:
                    return tool_keys.fetch(
                        self.store,
                        self.souk,
                        spec["auth"],
                        cast(str, spec.get("auth_header")),  # beside every auth
                        request,
                        rules,
                        limits["bytes"],
                        deadline,
                    )
                return tool_fetch.fetch(request, rules, limits["bytes"], deadline)

            response, outcome, _ = self._logged_fetch(name, request, ctx, _fetch_step)
            if "error" in outcome:
                self.program_error(
                    "on_call",
                    revision,
                    fetch_reason(outcome["error"]),
                    ctx.thread,
                    call_id=ctx.call_id,
                    tool=name,
                )
                raise ValueError(f"{name} failed: {outcome['error']}")
            fetched.append(dict(request=request, response=response))
        if error is not None:
            self.program_error(
                "on_call", revision, error, ctx.thread, call_id=ctx.call_id, tool=name
            )
            raise ValueError(f"{name} failed: {error}")
        if len(dumps(result).encode()) > limits["bytes"]:
            error = f"its result exceeds {limits['bytes'] >> 10} KiB"
            self.program_error(
                "on_call", revision, error, ctx.thread, call_id=ctx.call_id, tool=name
            )
            raise ValueError(f"{name} failed: {error}")
        return result

    def network_rules(
        self, name: str, network: list[str], ctx: ToolContext
    ) -> dict[str, list[str]]:
        """The hosts a tool call may reach: the tool's own list, within its run's allowlist
        when the Amin calls it in a run."""
        rules = {f"{name}'s network": network}
        if self.call_origin(ctx.call_id, ctx.origin) != "agent":
            return rules
        run = self.rows("runs").get(":".join(ctx.call_id.split(":")[:2]))
        if run is None:
            rules["a run the host can't find"] = []
            return rules
        rule = run.get("network") or {}
        # As for the run's web tools: only a run that denies all traffic names hosts.
        if "0.0.0.0/0" in rule.get("deny_out", ()):
            rules["this run's allow_out"] = rule.get("allow_out", [])
        return rules

    def kit_fetch(
        self,
        name: str,
        url: str,
        ctx: ToolContext,
        standin: Callable[[str], bytes] | None = None,
    ) -> object:
        """A kit tool's GET of a URL its Souk's records name, as a program tool's fetch goes:
        public HTTPS only, within its run's allow_out, under TOOL_LIMITS, logged as Fetched.
        standin, on Dev and Staging, reads the host's own loopback stand-in instead, under the
        same bounds and log."""
        request: JSON = dict(url=url, method="GET", headers={}, body=None)
        # No list of the tool's own: the kit's NETWORK tells members it reaches any address.
        rules = self.network_rules(name, [], ctx)
        del rules[f"{name}'s network"]
        deadline = time.monotonic() + TOOL_LIMITS["seconds"]

        def _fetch_kit() -> FetchResponse:
            if standin is not None:
                body = standin(url)
                if len(body) > TOOL_LIMITS["bytes"] or time.monotonic() > deadline:
                    raise ValueError("fetch failed: over the call's limits")
                return {"status": 200, "text": body.decode(errors="replace")}
            return tool_fetch.fetch(request, rules, TOOL_LIMITS["bytes"], deadline)

        response, outcome, sent = self._logged_fetch(name, request, ctx, _fetch_kit)
        if "error" in outcome or response is None:
            failure = f"{name} failed: {outcome.get('error', 'fetch failed')}"
            raise ValueError(failure) if sent else NotSent(failure)
        if response["status"] != 200:
            raise ValueError(f"{name} failed: HTTP {response['status']}")
        return json.loads(str(response["text"]))

    @staticmethod
    def kit_module(bundle: dict[str, str], name: str) -> KitModule:
        namespace: dict[str, object] = {"__name__": "souk_" + name}
        exec(bundle["kits/" + name + ".py"], namespace)
        # A kit module's globals, which define its entry points.
        return cast(KitModule, namespace)

    def bundle(self, revision: str) -> dict[str, str]:
        # From SQLite: a revision a thread or the Souk runs is stored.
        return cast(RevisionRow, self.store.row("souks", self.souk, revision))["bundle"]

    def recover(self, deliver: bool = True) -> None:
        # Nothing to recover writes nothing: an engine first built on a frozen store only reads.
        if any(
            r["state"] == "started" for r in self.rows("tool_journal").values()
        ) or any(r["state"] == "active" for r in self.rows("runs").values()):
            with self.store.transaction():
                for row in self.rows("tool_journal").values():
                    if row["state"] == "started":
                        row.update(
                            state="unknown",
                            result={"error": "host interrupted external call"},
                        )
                        self.complete_tool(row)
                for id, row in self.rows("runs").items():
                    if row["state"] == "active":
                        # A run that left nothing behind runs again, once: a restart that
                        # repeats on it (out of memory) then reaches the program.
                        if not self.touched(id) and not row.get("retried"):
                            row.update(state="queued", retried=1)
                            self.put("runs", id, row, row["thread"], self.clock())
                            continue
                        row["state"] = "interrupted"
                        self.put("runs", id, row, row["thread"], self.clock())
                        self.receive(
                            RunInterrupted(
                                id,
                                row.get("runtime_ref"),
                                souk=self.souk,
                                thread=row["thread"],
                                at=self.clock(),
                            ),
                            deliver=False,
                        )
        if deliver and self.store.row("souks", self.souk, "current"):
            self.deliver()

    def resume_approvals(self) -> None:
        for id, pending in self.rows("pending_calls").items():
            if pending["state"] not in OPEN["pending_calls"]:
                continue
            question = self.store.row("questions", self.souk, id) or {}
            for member, value in question.get("answers", {}).items():
                # answer() records answered_at with every answer.
                answered_at = cast(float, question.get("answered_at"))
                self.approve(id, member, value=value, at=answered_at)

    def program_read(self, request: object) -> object:
        return views.program_read(self.store, self.souk, request)

    @overload
    def rows(self, table: Literal["souks"]) -> dict[str, SoukRow]: ...
    @overload
    def rows(self, table: Literal["members"]) -> dict[str, MemberRow]: ...
    @overload
    def rows(self, table: Literal["threads"]) -> dict[str, ThreadRow]: ...
    @overload
    def rows(self, table: Literal["decisions"]) -> dict[str, DecisionRow]: ...
    @overload
    def rows(self, table: Literal["questions"]) -> dict[str, QuestionRow]: ...
    @overload
    def rows(self, table: Literal["pending_calls"]) -> dict[str, PendingCallRow]: ...
    @overload
    def rows(self, table: Literal["tool_journal"]) -> dict[str, JournalRow]: ...
    @overload
    def rows(self, table: Literal["timers"]) -> dict[str, TimerRow]: ...
    @overload
    def rows(self, table: Literal["runs"]) -> dict[str, RunRow]: ...
    @overload
    def rows(self, table: str) -> Mapping[str, Row]: ...
    def rows(self, table: str) -> Mapping[str, Row]:
        with self.lock:
            return self.store.rows(table, self.souk)

    @overload
    def rows_with(
        self, table: Literal["decisions"], field: str, value: str | None = None
    ) -> dict[str, DecisionRow]: ...
    @overload
    def rows_with(
        self, table: Literal["tool_journal"], field: str, value: str | None = None
    ) -> dict[str, JournalRow]: ...
    @overload
    def rows_with(
        self, table: str, field: str, value: str | None = None
    ) -> Mapping[str, Row]: ...
    def rows_with(
        self, table: str, field: str, value: str | None = None
    ) -> Mapping[str, Row]:
        with self.lock:
            return self.store.rows_with(table, self.souk, field, value)

    def completed(self, prefix: str) -> Iterator[JournalRow]:
        """Completed tool rows in journal commit order."""
        for event in self.store.events(self.souk):
            if event["kind"] == "State" and event["payload"]["table"] == "tool_journal":
                row = event["payload"]["body"]
                if row["state"] == "done" and row["tool"].startswith(prefix):
                    yield row

    def put(
        self,
        table: str,
        id: str,
        body: Row,
        thread: str | None = None,
        at: float | None = None,
    ) -> int:
        if table in LIFECYCLES:
            states = LIFECYCLES[table]
            before = (self.store.row(table, self.souk, id) or {}).get("state")
            after = body.get("state")
            if after not in states or (
                before is not None
                and after != before
                and after not in states.get(before, ())
            ):
                raise ValueError(f"{table} {id}: {before} -> {after} is not a move")
        return self.store.put(
            self.souk, table, id, body, thread, self.clock() if at is None else at
        )

    def ever_members(self) -> set[str]:
        """Everyone who has ever been a member of this Souk, from its own log: leaving or
        being removed doesn't take a person out."""
        return {
            r[0]
            for r in self.scoped.execute(
                "SELECT DISTINCT json_extract(payload,'$.id') FROM events WHERE souk=?"
                " AND kind='State' AND json_extract(payload,'$.table')='members'"
            )
        }

    def end(self, args: JSON, ctx: ToolContext) -> JSON:
        """The host tool delete, once the program's rule allowed it: recorded as waiting, and
        the host removes the Souk (at once for a member's request, else once no run works).
        A member's request is refused while a run works."""
        working = any(r["state"] == "active" for r in self.rows("runs").values())
        if working and ctx.origin == "member":
            raise ValueError("this Souk has an active run; try after it ends")
        self.put(
            "souks",
            "ending",
            EndingRow(
                by=args.get("by"),
                fallback=ctx.call_id in self.fallback_deletes,
                at=ctx.at,
            ),
        )
        self.on_end(self.souk)
        return {"ending": True}

    def log(
        self,
        kind: str,
        payload: Mapping[str, object],
        thread: str | None = None,
        at: float | None = None,
        author: str | None = None,
    ) -> int:
        return self.store.append(
            self.souk, thread, kind, payload, self.clock() if at is None else at, author
        )

    def enqueue_relay(
        self,
        data: JSON,
        at: float,
        files: Sequence[Mapping[str, object]] = (),
    ) -> bool:
        """Append an opt-in relay Input solely under the store lock (never delivery_lock),
        deduplicated by (from_souk, seq), so bidirectional relays cannot deadlock (ADR 0038)."""
        with self.lock:
            if self._relay_seen is None:
                self._relay_seen = {
                    (str(d["from_souk"]), str(d["seq"]))
                    for ev in self.store.events(self.souk)
                    if ev["kind"] == "Input"
                    and ev["payload"].get("kind") == "relay"
                    and "from_souk" in (d := ev["payload"]["data"])
                    and "seq" in d
                }
            key = (str(data["from_souk"]), str(data["seq"]))
            if key in self._relay_seen:
                return False
            event = Input("relay", data, files=list(files), souk=self.souk, at=at)
            self.log("Input", event_dict(event), None, at, None)
            self._relay_seen.add(key)
            return True

    def install(
        self,
        source: str,
        created_by: str | None = None,
        bundle: dict[str, str] | None = None,
        *,
        deliver: bool = True,
        tools: list[ToolSpec] | None = None,
        ruled: bool = False,
        named: bool = False,
    ) -> str:
        """The creator's revision, scheduled at once: a Souk's first program, and every
        change to a program not marked `ruled`. `ruled` says the host checked that this
        program states its rule for revise; `named`, that the creator holds only the roles
        CREATOR_ROLES names."""
        check_sizes(dict(bundle or {}, **{"souk.py": source}))
        roles = creator_roles(source, named)
        bundle = program_bundle(source, bundle)
        validate_revision_notice(bundle)
        declared_run_budget(source, RUN_BUDGET)
        declared_harnesses(source)
        if tools is None:
            tools = self.declared_tools(bundle)
        with self.delivery_lock, self.store.transaction():
            current = self.store.row("souks", self.souk, "current") or {}
            first_install = not current
            revision = digest(bundle)
            at = self.clock()
            creator = current.get("created_by", created_by)
            # The first program is the Souk's own, as is any its program schedules.
            row = RevisionRow(
                program_sha=revision, bundle=bundle, created_by=created_by
            )
            # Absent on revisions from before program tools: they have none.
            if tools:
                row["tools"] = tools
            if ruled:
                row["ruled"] = True
            if named:
                row["named"] = True
            if first_install:
                row["decided"] = True
            self.put("souks", revision, row)
            self.schedule(revision, at, creator, "The creator", first=first_install)
            # The creator joins with the roles the program names. With none it isn't
            # admitted, and joins later as anyone does.
            if first_install and created_by is not None and roles is not None:
                self.receive(
                    Joined(
                        Member(created_by, roles, joined_at=self.clock()),
                        souk=self.souk,
                        at=self.clock(),
                    ),
                    deliver=False,
                )
        if deliver:
            self.deliver()
        return revision

    def schedule(
        self,
        revision: str,
        at: float,
        creator: str | None,
        who: str,
        *,
        first: bool = False,
        wait: float = 0,
        explicit_wait: bool = False,
    ) -> float:
        """Make a stored revision the pending one, public for the notice before it takes
        effect, so members who disagree can leave first. Immediate while nobody else has joined,
        and on hosts that apply every revision at once."""
        # From SQLite: install, stage and revise store a revision before scheduling it.
        row = cast(RevisionRow, self.store.row("souks", self.souk, revision))
        added = (
            []
            if first
            else widened(
                # From SQLite: the revision the Souk runs is stored.
                cast(
                    RevisionRow, self.store.row("souks", self.souk, self.program()[0])
                ),
                row,
                self.template,
            )
        )
        if first or high_velocity_host():
            notice: float = 0
        elif not any(member != creator for member in self.rows("members")):
            notice = 0
        elif explicit_wait:
            notice = wait
        else:
            notice = max(self.effective_notice(), wait)
        effective_at = at + notice
        self.put("souks", revision, {**row, "effective_at": effective_at}, at=at)
        self.put(
            "souks",
            "pending",
            PendingRow(
                program_sha=revision, effective_at=effective_at, created_by=creator
            ),
            at=at,
        )
        if not first:
            self.log(
                "RevisionNotice",
                dict(
                    text=f"{who} scheduled program revision {revision}, effective at {effective_at}"
                    " (Unix seconds). Read the full change with souk_program."
                    " If you disagree, stop taking part and settle within the notice using the program's exit path, if any."
                    + "".join(" " + line for line in added),
                    recipients=list(self.rows("members")),
                    revision=revision,
                    effective_at=effective_at,
                    **({"widens": added} if added else {}),
                ),
                at=at,
            )
        if not notice:
            self._activate_revision(at)
        return effective_at

    def stage(
        self,
        bundle: dict[str, str],
        by: str | None,
        at: float,
        tools: list[ToolSpec] | tuple[()] = (),
    ) -> str:
        """A member's bundle that wasn't scheduled at once: kept for members to read, and
        scheduled only if the program's rule later allows it. The host validated it, so it
        states its rule."""
        revision = digest(bundle)
        # By its digest: a revision's row, if this bundle was stored before.
        existing = cast(
            "RevisionRow | None", self.store.row("souks", self.souk, revision)
        )
        if existing:
            row: RevisionRow = {
                **existing,
                "staged_at": at,
                "staged_by": by,
                "ruled": True,
            }
        else:
            row = RevisionRow(
                program_sha=revision,
                bundle=bundle,
                created_by=by,
                candidate=True,
                ruled=True,
                staged_at=at,
            )
            if tools:
                row["tools"] = tools
        self.put("souks", revision, row, at=at)
        if not existing:
            self.log(
                "RevisionNotice",
                dict(
                    text=f"A member published a candidate program revision, {revision}."
                    " It takes effect only if this Souk decides to adopt it; read it"
                    " with souk_program and that revision.",
                    recipients=list(self.rows("members")),
                    revision=revision,
                ),
                at=at,
            )
        return revision

    def revise(self, args: JSON, ctx: ToolContext) -> JSON:
        """The revise tool, once the program's rule allowed it."""
        pending = self.store.row("souks", self.souk, "pending")
        if "pending" in args and args["pending"] != (pending or {}).get("program_sha"):
            raise ValueError("the pending revision changed since this was asked")
        if "name" in args:
            check_souk_name(cast(str, args["name"]))
        result: JSON = {}
        if args.get("cancel"):
            result = dict(cancelled=bool(self.cancel_revision()))
        elif "revision" in args or not {"listed", "name"} & args.keys():
            # From json.loads: the revise tool's arguments, which its schema admitted.
            result = self.schedule_revision(cast(ReviseToolArgs, args), ctx, pending)
        for field in ("listed", "name"):
            if field in args:
                with self.store.transaction():
                    self.store.db.execute(
                        f"UPDATE instances SET {field}=? WHERE id=?",
                        (args[field], self.souk),
                    )
                result[field] = args[field]
        return result

    def schedule_revision(
        self,
        args: ReviseToolArgs,
        ctx: ToolContext,
        pending: PendingRow | Cleared | None,
    ) -> JSON:
        revision = args.get("revision", "")
        row = self.store.row("souks", self.souk, revision)
        if not row and self.offered and self.offered[0] == revision:
            row = RevisionRow(
                program_sha=self.offered[0],
                bundle=self.offered[1],
                created_by=args.get("by"),
                # Offered only after the host validated it, so it states its rule.
                ruled=True,
            )
            if self.offered[2]:
                row["tools"] = self.offered[2]
        if not row or "bundle" not in row:
            raise ValueError("no such revision of this Souk")
        if revision == self.program()[0]:
            raise ValueError("that revision is already in effect")
        if pending and not args.get("replace"):
            raise ValueError("another revision is already pending")
        decided = self.call_origin(ctx.call_id, ctx.origin) == "program"
        self._decided.pop(revision, None)
        self.put(
            "souks", revision, {**row, "decided": True} if decided else row, at=ctx.at
        )
        # From SQLite: a Souk with a program has its current row.
        current = cast(CurrentRow, self.store.row("souks", self.souk, "current"))
        who = (
            "This Souk's program"
            if decided
            else "The creator"
            if args.get("by") == current["created_by"]
            else "A member"
        )
        wait = args.get("notice") or 0
        effective_at = self.schedule(
            revision,
            ctx.at,
            current["created_by"],
            who,
            wait=wait,
            explicit_wait=bool(args.get("notice_ruled")),
        )
        return dict(revision=revision, effective_at=effective_at)

    def revision_notice(self) -> int:
        # Set at launch, this holds until a revision changes the program's REVISION_NOTICE.
        launch = self.store.row("souks", self.souk, "launch") or {}
        if "revision_notice" in launch:
            return launch["revision_notice"]
        return declared_revision_notice(self.program()[1]) or 0

    def notice_engaged(self) -> bool:
        launch = self.store.row("souks", self.souk, "launch") or {}
        if "notice_engaged" in launch:
            return launch["notice_engaged"]
        # Without the flag, a Souk whose log began before the cutoff keeps the notice it had.
        # From SQLite: a Souk with a program has logged it.
        (created_at,) = cast(
            sqlite3.Row,
            self.scoped.execute(
                "SELECT at FROM events WHERE souk=? ORDER BY seq LIMIT 1"
            ).fetchone(),
        )
        return created_at < ENGAGED_BEFORE

    def high_velocity(self) -> bool:
        """Revisions take effect at once, open threads included."""
        return high_velocity_host() or not self.notice_engaged()

    def effective_notice(self) -> int:
        return 0 if self.high_velocity() else self.revision_notice()

    def _creator_id(self) -> str | None:
        current = self.store.row("souks", self.souk, "current")
        if current and current.get("created_by"):
            return str(current["created_by"])
        row = self.store.db.execute(
            "SELECT created_by FROM instances WHERE id=?", (self.souk,)
        ).fetchone()
        return str(row[0]) if row and row[0] else None

    def _auto_engage_notice(self, person: str) -> None:
        """Permanently engage revision notice as soon as the first non-creator joins."""
        if self.notice_engaged():
            return
        creator = self._creator_id()
        if creator is None or person == creator:
            return
        launch = cast(LaunchRow, self.store.row("souks", self.souk, "launch") or {})
        self.put("souks", "launch", {**launch, "notice_engaged": True})
        self.log(
            "RevisionNotice",
            dict(
                text="Revision notice engaged automatically when another member joined:"
                f" program changes now wait {self.revision_notice()} seconds,"
                " and this can't be undone.",
                recipients=list(self.rows("members")),
            ),
        )

    def engage_notice(self) -> None:
        """The creator's one-way choice: revisions wait the notice from now on."""
        if self.notice_engaged():
            return
        # From SQLite: the host writes the launch row when it creates the Souk.
        launch = cast(LaunchRow, self.store.row("souks", self.souk, "launch") or {})
        self.put("souks", "launch", {**launch, "notice_engaged": True})
        self.log(
            "RevisionNotice",
            dict(
                text="The creator engaged this Souk's revision notice: program changes now"
                f" wait {self.revision_notice()} seconds, and this can't be undone.",
                recipients=list(self.rows("members")),
            ),
        )

    def _activate_pending_keys(self, at: float) -> None:
        pending_keys = cast(
            "PendingKeysRow | None", self.store.row("souks", self.souk, "pending_keys")
        )
        if not pending_keys or pending_keys["effective_at"] > at:
            return
        eff_at = pending_keys["effective_at"]
        activated: list[str] = []
        for name in pending_keys.get("tool_keys", []):
            if tool_keys.promote_pending_tool(self.store, self.souk, name):
                activated.append(f"the tool key {name}")
        for model in pending_keys.get("model_keys", []):
            secret = tool_keys.pop_pending_model(self.store, self.souk, model)
            if secret is not None and self.on_activate_model_key is not None:
                self.on_activate_model_key(model, secret)
                activated.append(f"the key for model {model}")
        self.put("souks", "pending_keys", {}, at=eff_at)
        if activated:
            self.log(
                "RevisionNotice",
                dict(
                    text=f"This Souk's scheduled {', '.join(activated)} took effect; its program is unchanged.",
                    recipients=list(self.rows("members")),
                ),
                at=eff_at,
            )

    def _activate_revision(self, at: float) -> None:
        self._activate_pending_keys(at)
        # One row, not the table: this runs every tick, and the table holds whole bundles.
        # From SQLite: the empty row left once none is pending is falsy, as None is.
        pending = cast(
            "PendingRow | None", self.store.row("souks", self.souk, "pending")
        )
        if not pending or pending["effective_at"] > at:
            return
        revision = pending["program_sha"]
        self.load_kits()
        # From SQLite: schedule made a stored revision the pending one.
        self._register_kits(
            revision, cast(RevisionRow, self.store.row("souks", self.souk, revision))
        )
        launch = self.store.row("souks", self.souk, "launch")
        if launch and "revision_notice" in launch:
            before = declared_revision_notice(self.program()[1])
            after = declared_revision_notice(self.bundle(revision)["souk.py"])
            if after != before:
                # The revision changes REVISION_NOTICE: that replaces the notice chosen at launch.
                kept = LaunchRow(notice_engaged=self.notice_engaged())
                self.put("souks", "launch", kept, at=pending["effective_at"])
        self.put(
            "souks",
            "current",
            CurrentRow(program_sha=revision, created_by=pending["created_by"]),
            at=pending["effective_at"],
        )
        self.put("souks", "pending", {}, at=pending["effective_at"])
        for id in self.rows("threads"):
            self.follow(id)

    def follow(self, thread: str) -> bool:
        """Move a thread opened with follow=True, or any thread while the Souk is in
        high-velocity mode, to the revision in effect, telling its members, unless work in
        it is unresolved; whether it moved."""
        # From SQLite: callers name a stored thread.
        row = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        current = self.program()[0]
        follows = row.get("follow") or (not row.get("help") and self.high_velocity())
        if not follows or row["program_sha"] == current:
            return False
        if in_flight(self, thread):
            return False
        at = self.clock()
        with self.store.transaction():
            self.log(
                "ThreadRepinned",
                dict(
                    from_revision=row["program_sha"],
                    to_revision=current,
                    follow=bool(row.get("follow")),
                ),
                thread,
                at,
            )
            self.put("threads", thread, {**row, "program_sha": current}, thread, at)
            self.log(
                "Output",
                dict(
                    text=f"This thread now runs program revision {current}, the one in"
                    " effect. souk_program shows the change; if you disagree, stop taking part.",
                    recipients=row["members"],
                ),
                thread,
                at,
            )
        return True

    def cancel_revision(self) -> PendingRow | PendingKeysRow | Cleared | None:
        with self.delivery_lock, self.store.transaction():
            # From SQLite: the empty row left once none is pending is falsy, as None is.
            pending = cast(
                "PendingRow | None", self.store.row("souks", self.souk, "pending")
            )
            pending_keys = cast(
                "PendingKeysRow | None",
                self.store.row("souks", self.souk, "pending_keys"),
            )
            self.put("souks", "pending", {})
            if pending_keys:
                tool_keys.clear_pending(self.store, self.souk)
                self.put("souks", "pending_keys", {})
                self.log(
                    "RevisionNotice",
                    dict(
                        text="The pending key replacement was cancelled.",
                        recipients=list(self.rows("members")),
                    ),
                )
            if pending:
                self.log(
                    "RevisionNotice",
                    dict(
                        text="The pending program revision was cancelled. Read souk_program for the current program.",
                        recipients=list(self.rows("members")),
                        revision=pending["program_sha"],
                    ),
                )
            return pending or pending_keys

    def program(self, thread: str | None = None) -> tuple[str, str]:
        # From SQLite: a thread named is stored, and a Souk asked for its program has one.
        revision = (
            cast(ThreadRow, self.store.row("threads", self.souk, thread))["program_sha"]
            if thread
            else cast(CurrentRow, self.store.row("souks", self.souk, "current"))[
                "program_sha"
            ]
        )
        return revision, self.bundle(revision)["souk.py"]

    def repin(self, thread: str, person: str) -> JSON:
        """Any member of the thread may move it, once broken, to the revision the Souk adopted."""
        with self.delivery_lock, self.store.transaction():
            row = self.store.row("threads", self.souk, thread)
            if row is None or person not in row["members"]:
                raise PermissionError(NOT_THREAD_MEMBER)
            previous, current = row["program_sha"], self.program()[0]
            if not any(
                e["kind"] == "ProgramError"
                and (
                    # The thread's own revision failed, or the current one is locked out.
                    e["thread"] == thread
                    and e["payload"]["program_sha"] == previous
                    and e["payload"]["function"] in {"on_event", "before_tool"}
                    or e["payload"].get("blocked_thread") == thread
                    and e["payload"]["program_sha"] == current
                )
                for e in self.store.events(self.souk)
            ):
                raise ValueError(
                    "this thread's revision isn't failing, and the current revision"
                    " hasn't been blocked from it. New threads already use the current"
                    " revision; an open thread moves to it only once its own has failed"
                )
            if previous == current:
                raise ValueError("this thread already uses the current revision")
            reason = in_flight(self, thread)
            if reason:
                raise ValueError(reason)
            if any(
                q["thread"] == thread
                and not q["expired"]
                and not set(q["members"]) <= q["answers"].keys()
                for q in self.rows("questions").values()
            ):
                raise ValueError("this thread has a question awaiting answers")
            reason = held_reason(self, thread)
            if reason:
                raise ValueError(reason)
            at = self.clock()
            self.log(
                "ThreadRepinned",
                dict(from_revision=previous, to_revision=current),
                thread,
                at,
                person,
            )
            self.put("threads", thread, {**row, "program_sha": current}, thread, at)
            name = self.rows("members").get(person, {}).get("name") or "A member"
            self.log(
                "Output",
                dict(
                    text=f"{name} moved this thread to the Souk's current program.",
                    recipients=row["members"],
                ),
                thread,
                at,
            )
            return dict(souk_id=self.souk, thread_id=thread, revision=current)

    def open_thread(
        self,
        members: Sequence[str],
        *,
        key: str | None = None,
        data: JSON | None = None,
        opener: str | None = None,
        at: float = 0,
        revision: str | None = None,
        help: str | None = None,
        follow: bool = False,
    ) -> str:
        with self.delivery_lock, self.lock:
            if not set(members) <= self.rows("members").keys():
                raise ValueError(
                    "unknown thread member: thread members must have joined the Souk;"
                    " an invitee joins after their Invite (open the thread on Joined)"
                )
            for id, t in self.rows("threads").items():
                if key is not None and t["key"] == key:
                    if self.follow(id):
                        # From SQLite: follow just stored it.
                        t = cast(ThreadRow, self.store.row("threads", self.souk, id))
                    # Reopening a keyed thread adds anyone not yet in it, but only from
                    # the revision the thread is pinned to; say so rather than ignore it.
                    added = [m for m in members if m not in t["members"]]
                    if (
                        added
                        and revision is not None
                        and revision != t["program_sha"]
                        and not self.decided(revision, t["program_sha"])
                    ):
                        raise RevisionBlocked(
                            f"thread {id} runs an earlier program revision, so a newer"
                            " revision can't add members to it; a thread keeps the"
                            " revision it was opened with",
                            id,
                        )
                    if added:
                        t["members"] = t["members"] + added
                        self.put("threads", id, t, id, at)
                    return id
            id = f"thread-{len(self.rows('threads')) + 1}"
            row = ThreadRow(
                id=id,
                souk=self.souk,
                key=key,
                program_sha=revision or self.program()[0],
                members=list(members),
                data=data or {},
                flags=[],
                records={},
                opener=opener,
                created_at=at,
            )
            if help is not None:
                row["help"] = help
            if follow:
                row["follow"] = True
            self.put("threads", id, row, id, at)
            return id

    def receive(self, event: Event, *, deliver: bool = True, name: str = "") -> int:
        """name: a new member's own, which the host checked; never an event's."""
        with self.delivery_lock, self.lock:
            if event.souk != self.souk or type(event).__name__ not in EVENTS:
                raise ValueError("invalid event")
            if isinstance(event, (Message, Invite)):
                member = self.store.row("members", self.souk, event.sender.person)
                if member is None:
                    raise PermissionError("unknown sender")
                event = replace(event, sender=type(event.sender)(**member))
                if event.thread and event.sender.person not in (
                    self.store.row("threads", self.souk, event.thread) or {}
                ).get("members", ()):
                    raise PermissionError(NOT_THREAD_MEMBER)
            if isinstance(event, Joined):
                previous = self.store.row("members", self.souk, event.member.person)
                self.put(
                    "members",
                    event.member.person,
                    MemberRow(
                        **(
                            asdict(event.member)
                            | {"name": previous["name"] if previous else name}
                        )
                    ),
                    at=event.at,
                )
                if previous is None:
                    self.debug_joined(event.member.person, event.at)
                    self._auto_engage_notice(event.member.person)
                # From SQLite: just stored.
                joined = cast(
                    MemberRow, self.store.row("members", self.souk, event.member.person)
                )
                event = replace(event, member=Member(**joined))
            if isinstance(event, Left):
                member = self.store.row("members", self.souk, event.member.person)
                if member is None:
                    raise PermissionError("not a member of this Souk")
                self.leave(member, event.at)
                event = replace(event, member=Member(**member))
            id = self.log(
                type(event).__name__,
                event_dict(event),
                event.thread,
                event.at,
                event.sender.person if isinstance(event, Message) else None,
            )
        if deliver:
            self.deliver()
        return id

    def leave(self, member: MemberRow, at: float) -> None:
        """A member out of every thread and then the Souk, as State events replay rebuilds."""
        person = member["person"]
        for id, t in self.rows("threads").items():
            if person in t["members"]:
                kept = [m for m in t["members"] if m != person]
                self.put("threads", id, {**t, "members": kept}, id, at)
        self.store.remove(self.souk, "members", person, at)

    def deliver(self) -> None:
        with self.delivery_lock:
            self.redeliver = True
            if self.delivering:
                return
            self.delivering = True
            try:
                while self.redeliver:
                    self.redeliver = False
                    self._deliver()
            finally:
                self.delivering = False

    def _deliver(self) -> None:
        self.resume_approvals()
        with self.lock:
            # Events these actions log wait for the next delivery, so no program loops on its own output.
            last = self.head_seq()
        # Nothing past the cursor: an idle Souk's log stays out of memory.
        if last <= self.delivered:
            return
        log = self.store.events(self.souk)
        while True:
            decision = self._decide(last, log)
            if decision is None:
                return
            # From SQLite: a decision's event is in the log.
            event = cast(EventRow, self.store.event(self.souk, decision["event_seq"]))
            if not self._apply_decision(event, decision):
                return
            self._send_failure_notice(event, decision)

    def _next_undecided(self, last: int | None, log: list[EventRow]) -> EventRow | None:
        # Decisions only move forward, and the log is in seq order with gaps.
        event = next(
            (
                e
                for e in log[bisect_right(log, self.delivered, key=seq_of) :]
                if e["kind"] in EVENTS
                and e["seq"] <= (last or 0)
                and self.undecided(e["seq"])
            ),
            None,
        )
        # Only committed decisions move the cursor: a rollback could undo them.
        if not self.store.db.in_transaction:
            self.delivered = event["seq"] - 1 if event else last or 0
        return event

    def _decide(self, last: int | None, log: list[EventRow]) -> DecisionRow | None:
        with self.lock:
            event = self._next_undecided(last, log)
            if event is None:
                return None
            id = str(event["seq"])
            decision = self.store.row("decisions", self.souk, id)
            helped = event["thread"] and self.helped(event["thread"])
            if decision is None and helped:
                decision = self._decide_help_thread(event)
            if (
                decision is None
                and event["kind"] == "Message"
                and event["payload"].get("kind") == "help"
            ):
                decision = self._decide_help_message(event)
            if decision is not None:
                return decision
            if event["thread"]:
                self.follow(event["thread"])
            revision = self.program(event["thread"])[0]
            # From SQLite: a program event's payload, which programs read as JSON.
            payload = program_event(cast(JSON, event["payload"]), event["seq"]) | {
                "id": event["seq"]
            }
            argument: JSON = dict(kind=event["kind"], payload=payload)
            bundle = self.bundle(revision)
            snapshot = self.store.view(self.souk)
            for field in ("sender", "member"):
                member = payload.get(field)
                if isinstance(member, dict):
                    member_map = cast(JSON, member)
                    person_id = member_map.get("person")
                    if isinstance(person_id, str) and person_id in snapshot["members"]:
                        payload[field] = member_map | {
                            "name": snapshot["members"][person_id]["name"]
                        }
        return self._decide_program(event, revision, argument, bundle, snapshot, helped)

    def _decide_help_thread(self, event: EventRow) -> DecisionRow:
        id = str(event["seq"])
        decision = DecisionRow(
            event_seq=event["seq"],
            actions=help_actions(event, self.retried(event)),
            program_sha=None,
            applied=0,
        )
        self.put("decisions", id, decision, event["thread"], self.clock())
        return decision

    def _decide_help_message(self, event: MessageEvent) -> DecisionRow:
        id = str(event["seq"])
        # kind="help" asks the Amin directly, whatever the program reads.
        with self.store.transaction():
            decision = DecisionRow(
                event_seq=event["seq"],
                actions=[],
                program_sha=None,
                applied=0,
                help=self.open_help(event, False),
            )
            self.put("decisions", id, decision, None, self.clock())
        return decision

    def _decide_program(
        self,
        event: EventRow,
        revision: str,
        argument: JSON,
        bundle: dict[str, str],
        snapshot: Snapshot,
        helped: str | None,
    ) -> DecisionRow | None:
        id = str(event["seq"])
        try:
            actions, error = self.sandbox.evaluate_result(
                bundle, "on_event", argument, snapshot, read=self.program_read
            )
        except EvaluationUnavailable:
            logging.warning(
                "Souk %s: event %s waits, program evaluation unavailable",
                self.souk,
                event["seq"],
            )
            return
        root = self.chain_root(event)
        if root is not None:
            self.chains[root] = self.chains.get(root, 0) + 1
            if self.chains[root] > MAX_PROGRAM_CHAIN:
                actions, error = [], RUNAWAY
        decision = DecisionRow(
            event_seq=event["seq"],
            actions=actions,
            program_sha=revision,
            applied=0,
        )
        if root is not None:
            decision["chain_root"] = root
        if self.failure_notice(event, []):
            decision["notice_checked"] = False
        with self.store.transaction():
            if error is not None:
                self.program_error(
                    "on_event",
                    revision,
                    error,
                    event["thread"],
                    event_seq=event["seq"],
                )
            self.log(
                "Evaluation",
                dict(
                    function="on_event",
                    view_version=VIEW_VERSION,
                    argument=argument,
                    program_sha=revision,
                    result=actions,
                ),
                event["thread"],
                self.clock(),
            )
            if (
                not actions
                and event["kind"] == "Message"
                and not helped
                and not self.carried_copy(event)
            ):
                decision["help"] = self.open_help(event, error is not None)
            if not actions and event["kind"] == "Invite":
                self.log(
                    "Output",
                    dict(
                        text="This invite admitted nobody: the guide says who can "
                        "invite and with which roles.",
                        recipients=[event["payload"]["sender"]["person"]],
                    ),
                    None,
                    self.clock(),
                )
            self.put("decisions", id, decision, event["thread"], self.clock())
        return decision

    def _apply_decision(self, event: EventRow, decision: DecisionRow) -> bool:
        id = str(event["seq"])
        for index in range(decision["applied"], len(decision["actions"])):
            action = decision["actions"][index]
            try:
                if ACTION_HANDLERS.get(action["kind"], (None, False))[1]:
                    # Journal reservation must commit before an external effect.
                    self.apply(action, event, index, decision)
                else:
                    with self.store.transaction():
                        child = self.apply(action, event, index, decision)
                        if action["kind"] == "open_thread":
                            decision["new_thread"] = child
                        decision["applied"] = index + 1
                        self.put(
                            "decisions",
                            id,
                            decision,
                            event["thread"],
                            self.clock(),
                        )
                    continue
            except EvaluationUnavailable:
                return False
            except Exception as exc:
                logging.exception("action rejected")
                self.log(
                    "ActionError",
                    dict(event_seq=event["seq"], index=index, error=str(exc)),
                    event["thread"],
                    self.clock(),
                )
                raw_action = cast(object, action)
                action_kind = (
                    cast(JSON, raw_action).get("kind")
                    if isinstance(raw_action, dict)
                    else None
                )
                self.program_error(
                    "on_event",
                    decision["program_sha"],
                    str(exc),
                    event["thread"],
                    event_seq=event["seq"],
                    index=index,
                    action=action_kind
                    if isinstance(action_kind, str) and action_kind in ACTIONS
                    else "unknown",
                    **(
                        {"blocked_thread": exc.thread}
                        if isinstance(exc, RevisionBlocked)
                        else {}
                    ),
                )
            decision["applied"] = index + 1
            self.put("decisions", id, decision, event["thread"], self.clock())
        return True

    def _send_failure_notice(self, event: EventRow, decision: DecisionRow) -> None:
        id = str(event["seq"])
        if decision.get("notice_checked") is False:
            with self.store.transaction():
                notice = self.failure_notice(event, decision["actions"])
                if notice:
                    index = len(decision["actions"])
                    decision["notice"] = index
                    decision["actions"] += notice
                    self.effect(
                        "reply",
                        notice[0]["args"],
                        Context(
                            self,
                            event["thread"],
                            "program",
                            self.clock(),
                            f"{id}:{index}",
                        ),
                    )
                    decision["applied"] += 1
                decision["notice_checked"] = True
                self.put("decisions", id, decision, event["thread"], self.clock())

    def undecided(self, seq: int) -> bool:
        # Match _decided_through() so delivery and recovery agree on unfinished work.
        d = self.store.row("decisions", self.souk, str(seq))
        return (
            d is None
            or d["applied"] < len(d["actions"])
            or d.get("notice_checked") is False
        )

    def failure_notice(
        self, event: EventRow, actions: list[ActionRow]
    ) -> list[ActionRow]:
        if event["kind"] != "ToolDone" or event["payload"]["origin"] != "program":
            return []
        p = event["payload"]
        if p["state"] not in {"failed", "unknown", "denied"} and not (
            p["state"] == "done"
            and isinstance(p["result"], dict)
            and cast(JSON, p["result"]).get("status") == "rejected"
        ):
            return []
        if (cause_seq := p.get("cause")) is None:
            return []
        cause = self.store.event(self.souk, cause_seq)
        if not cause or cause["kind"] != "Message":
            return []
        member = cause["payload"]["sender"]["person"]
        if member not in self.rows("members"):
            return []
        call_ids = {f"{event['seq']}:{i}" for i in range(len(actions))}
        for row in (
            self.scoped.execute(
                "SELECT payload FROM events WHERE souk=? AND seq>? AND kind='Output'",
                (event["seq"],),
            )
            if call_ids
            else ()
        ):
            output = json.loads(row["payload"])
            if output.get("call_id") in call_ids:
                return []
        return [
            ActionRow(
                kind="reply",
                args=dict(
                    member=member,
                    text=(
                        f"A step your message started ({p['tool']}) didn't go through"
                        f"{self.plain_reason(event['thread'], p, member)}. "
                        'The Souk\'s guide says what it needs; send kind "help" to ask the Amin.'
                    ),
                ),
            )
        ]

    def plain_reason(self, thread: str | None, p: ToolDonePayload, member: str) -> str:
        # Only a text the tool declares plain, from a call that did nothing and names nobody else.
        definition = self.definition(self.program(thread)[0], p["tool"])
        result: JSON = cast(JSON, p["result"]) if isinstance(p["result"], dict) else {}
        error = result.get("error")
        args = dumps(p["args"])
        if (
            p["state"] == "unknown"
            or not isinstance(error, str)
            or error not in definition.plain_errors
            or any(f'"{m}"' in args for m in self.rows("members").keys() - {member})
        ):
            return ""
        return ": " + error

    def chain_root(self, event: EventRow) -> int | None:
        """The outside event a program's own action descends from, or None if this is one."""
        # A run refused for its member's budget is the program's own action too.
        if (
            event["kind"] == "RunInterrupted"
            and event["payload"]["reason"] == OVER_BUDGET
        ):
            cause = int(event["payload"]["run_id"].split(":")[0])
        elif event["kind"] != "ToolDone" or event["payload"].get("origin") != "program":
            return None
        else:
            cause = event["payload"].get("cause")
        if cause is None:
            return None
        parent = self.store.row("decisions", self.souk, str(cause)) or {}
        return parent.get("chain_root", cause)

    def caused_by(self, event: EventRow) -> str | None:
        """The member whose message this event is or descends from, or None."""
        root = self.chain_root(event)
        origin = self.store.event(self.souk, root) if root is not None else event
        if origin is None or origin["kind"] != "Message":
            return None
        return origin["payload"]["sender"]["person"]

    def over_budget(
        self, member: str | None, thread: str, event: EventRow, id: str, at: float
    ) -> bool:
        """Whether member's runs fill the current program's RUN_BUDGET; if so, tells them when to ask again."""
        source = self.program()[1]
        budget = declared_run_budget(source, RUN_BUDGET)
        if member is None or budget is None:
            return False
        started = sorted(
            r["at"]
            for r in self.rows("runs").values()
            if r.get("member") == member and r["at"] > at - RUN_WINDOW_SECONDS
        )
        if len(started) < budget:
            return False
        again = datetime.fromtimestamp(started[-budget] + RUN_WINDOW_SECONDS, UTC)
        text = (
            f"Your message did not start an Amin run: your messages started {len(started)}"
            f" in the last {RUN_WINDOW_SECONDS // 60} minutes, this Souk's limit"
            + (
                " (RUN_BUDGET in souk_program)"
                if declared_run_budget(source, None) is not None
                else ""
            )
            + f". You can ask again after {again:%Y-%m-%d %H:%M:%S} UTC."
        )
        self.refuse_run(member, text, thread, event, id, at)
        return True

    def refuse_run(
        self,
        member: str | None,
        text: str,
        thread: str,
        event: EventRow,
        id: str,
        at: float,
    ) -> None:
        """Tells member why no run started, once per message however many runs its program
        chain tries, and the program as it would hear of a failed run in that thread."""
        root = self.chain_root(event) or event["seq"]
        told = self.scoped.execute(
            "SELECT 1 FROM events WHERE souk=? AND kind='Output'"
            " AND json_extract(payload,'$.run_budget')=? LIMIT 1",
            (root,),
        ).fetchone()
        if not told:
            # A run a member's call chain caused may sit in a thread they don't belong to.
            members = (self.store.row("threads", self.souk, thread) or {}).get(
                "members", ()
            )
            self.log(
                "Output",
                dict(text=text, recipients=[member], run_budget=root),
                thread if member in members else None,
                at,
            )
        # The program hears of it as it would a failed run; help threads already answered.
        if not self.helped(thread):
            self.receive(
                RunInterrupted(
                    id, reason=OVER_BUDGET, souk=self.souk, thread=thread, at=at
                ),
                deliver=False,
            )

    def payer(self, thread: str, member: str | None) -> str | None:
        """Whose day on this host a run here counts against, or None: whoever a help thread
        answers, and in a Souk with no second member whoever's message started the run, or
        its creator. Where members share a Souk its program's RUN_BUDGET governs instead."""
        person = self.helped(thread)
        if person is None:
            if len(self.rows("members")) > 1:
                return None
            row = self.store.db.execute(
                "SELECT created_by FROM instances WHERE id=?", (self.souk,)
            ).fetchone()
            # From SQLite: the instance's creator.
            person = member or cast("str | None", row and row[0])
        return person if person and self.auth.counted(person) else None

    def from_own_timer(self, event: EventRow) -> bool:
        root = self.chain_root(event)
        origin = self.store.event(self.souk, root) if root is not None else event
        return origin is not None and origin["kind"] == "Timer"

    def apply(
        self,
        action: ActionRow,
        event: EventRow,
        index: int,
        decision: DecisionRow | None = None,
    ) -> str | None:
        name, args = action["kind"], action["args"]
        at = self.clock()
        id = f"{event['seq']}:{index}"
        if name not in ACTION_HANDLERS:
            kinds = list(ACTION_HANDLERS)
            raise ValueError(
                (f"{name}() is a before_tool decision; " if name in DECISIONS else "")
                + "on_event returns "
                + ", ".join(kinds[:10])
                + " or a thread's "
                + ", ".join(kinds[10:-1])
                + " or "
                + kinds[-1]
            )
        handler, _ = ACTION_HANDLERS[name]
        return getattr(self, handler)(args, event, id, at, decision)

    def _decision(self, event: EventRow, decision: DecisionRow | None) -> DecisionRow:
        # From SQLite: the decision being applied is stored.
        return cast(
            DecisionRow,
            decision or self.store.row("decisions", self.souk, str(event["seq"])),
        )

    def _apply_admit(
        self,
        args: AdmitArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        inviter = args.get("referred_by") or (
            event["payload"]["sender"]["person"] if event["kind"] == "Invite" else None
        )
        if inviter is not None and inviter not in self.rows("members"):
            raise ValueError("referred_by must be a member")
        self.auth.add_invite(
            self,
            args["invitee"],
            args["roles"],
            inviter=inviter,
            # From SQLite: the decision being applied is stored.
            revision=self._decision(event, decision)["program_sha"],
        )

    def _apply_set_roles(
        self,
        args: SetRolesArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        member = self.store.row("members", self.souk, args["member"])
        if member is None:
            raise ValueError("set_roles needs a joined member; admit someone new")
        # From SQLite: the decision being applied is stored, and a program's names its revision.
        revision = cast(str, self._decision(event, decision)["program_sha"])
        check_roles(self.bundle(revision)["souk.py"], args["roles"])
        # The member's name stays.
        self.put(
            "members", args["member"], {**member, "roles": list(args["roles"])}, at=at
        )

    def _apply_open_thread(
        self,
        args: OpenThreadArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> str:
        # Only a logged top-level member message or input, copied from the log: never program data.
        carried = self.logged(args["event"].get("id")) if args["event"] else None
        if args["event"] and not (
            carried
            and carried["thread"] is None
            and (
                carried["kind"] == "Input"
                or carried["kind"] == "Message"
                and not self.help_message(carried)
            )
        ):
            raise ValueError(
                "open_thread(event) carries only the top-level member Message or Input"
                " being handled; leave event out to open an empty thread"
            )
        child = self.open_thread(
            args["members"],
            key=args["key"],
            data=args["data"],
            opener=event["payload"].get("sender", {}).get("person"),
            at=at,
            # From SQLite: the decision being applied is stored.
            revision=self._decision(event, decision)["program_sha"],
            follow=args.get("follow") is True,
        )
        if args["event"]:
            assert carried is not None
            # From SQLite: the check above let only a Message or an Input through.
            kept = cast("MessageEvent | InputEvent", carried)
            copy = self.receive(
                event_from(
                    kept["kind"],
                    program_event(kept["payload"], kept["seq"]) | {"thread": child},
                ),
                deliver=False,
            )
            # The program already handled the original, so the copy needs no help.
            # From SQLite: open_thread just stored it.
            t = cast(ThreadRow, self.store.row("threads", self.souk, child))
            t["carried_seqs"] = t.get("carried_seqs", []) + [copy]
            self.put("threads", child, t, child, at)
        return child

    def _valid_run_executor(self, args: RunArgs, source: str) -> str | None:
        driver = args.get("driver")
        if driver is not None and driver not in declared_roles(source):
            raise ValueError("a run's driver is one of this Souk's declared roles")
        # Only a driver written literally in souk.py, which members were told about.
        if driver is not None and driver not in declared_drivers(source):
            raise ValueError(
                'a run\'s driver must be written literally in souk.py, as driver="<role>"'
            )
        if driver is not None and args.get("require_attested_e2ee"):
            raise ValueError("attested E2EE runs cannot use a member driver")
        if driver is not None and "model" in args:
            raise ValueError(NO_MODEL_WHEN_DRIVEN)
        harness = args.get("harness")
        if harness is not None:
            from cli_harness import normalize_cli_model, validate_cli_effort

            if driver is not None:
                raise ValueError("a driven run cannot use a CLI harness")
            if args.get("require_attested_e2ee"):
                raise ValueError("attested E2EE runs cannot use a CLI harness")
            if str(harness) not in declared_harnesses(source):
                raise ValueError(
                    'run\'s harness must be written literally in souk.py, as harness="claude-code"'
                )
            if (cli_model := args.get("model")) is not None:
                normalize_cli_model(str(harness), str(cli_model))
            if (cli_effort := args.get("effort")) is not None:
                validate_cli_effort(str(cli_effort))
            return driver
        # Only a model written literally in souk.py, which members were told about.
        if "model" in args and str(args["model"]) not in declared_models(source):
            raise ValueError(
                "run's model must be written literally in souk.py, such as"
                ' run(..., model="anthropic:claude-opus-5-5")'
            )
        if args.get("effort") is not None:
            raise ValueError("run's effort is only supported with a CLI harness")
        return driver

    def _apply_run(
        self,
        args: RunArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        # Like post and call: the event's thread, or one the program may act in.
        thread = event["thread"]
        if (target := args.get("thread")) is not None:
            thread = self.reachable(target, event, decision)
        args = {**args}
        args.pop("thread", None)
        if thread is None or not set(args["see"]) <= {
            "thread",
            "sender",
            "resident",
        }:
            raise ValueError("invalid run scope")
        self._valid_run_scope(args)
        revision, source = self.program(thread)
        allowed = self.tools_for(revision)
        if not set(args["tools"]) <= allowed:
            raise ValueError(f"run tools must be among {', '.join(sorted(allowed))}")
        driver = self._valid_run_executor(args, source)
        member = self.caused_by(event)
        asker = self.helped(thread)
        if asker and not self.auth.invited(asker):
            self.log(
                "Output", dict(text=HELP_NEEDS_INVITE, recipients=[asker]), thread, at
            )
            return
        if self.over_budget(member, thread, event, id, at):
            return
        # A driven run is its driver's own work, on their own model.
        payer = None if driver is not None else self.payer(thread, member)
        # The one rerun of a help answer that stopped is part of the question already counted.
        if (
            payer
            and not (asker and event["kind"] == "RunInterrupted")
            and not self.auth.charge_run(payer, at)
        ):
            resets = datetime.fromtimestamp((at // 86400 + 1) * 86400, UTC)
            self.refuse_run(
                payer,
                f"This did not start an Amin run: you have used today's {RUNS_PER_DAY} runs"
                " on this host. They count your help questions and every run of a Souk you"
                f" share with nobody. The count resets at {resets:%Y-%m-%d %H:%M} UTC.",
                thread,
                event,
                id,
                at,
            )
            return
        row: RunRow = {
            **args,
            "id": id,
            "thread": thread,
            # A driven run waits for its driver; no model worker claims it.
            "state": "queued" if driver is None else "driven",
            "runtime_ref": None,
            "sender": event["payload"].get("sender", {}).get("person"),
            "member": member,
            "at": at,
        }
        if payer:
            row["charged"] = payer
        self.put("runs", id, row, thread, at)
        if driver is not None:
            runs.notify_drivers(self, id, driver, at)

    def _apply_store(
        self,
        args: JSON,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = event["thread"]
        if (
            set(args) - {"key"} != {"event", "resident", "sealed"}
            or not isinstance(args["event"], dict)
            or not isinstance(args["resident"], bool)
            or not isinstance(args["sealed"], list)
            or not all(
                isinstance(key, str) for key in cast(list[object], args["sealed"])
            )
            or "key" in args
            and not (isinstance(args["key"], str) and args["resident"])
        ):
            raise ValueError(
                "store() takes an event object, resident True or False, a list of sealed"
                " keys, and a string key for a resident record"
            )
        files = cast(JSON, args["event"]).get("files")
        payload_files = event["payload"].get("files")
        own: set[object] = {event["seq"]} | {
            cast(JSON, f).get("message_id")
            for f in (
                cast(list[object], payload_files)
                if isinstance(payload_files, list)
                else ()
            )
            if isinstance(f, dict)
        }
        if files is not None and (
            not isinstance(files, list)
            or any(
                not isinstance(f, dict)
                or cast(JSON, f).get("message_id", event["seq"]) not in own
                for f in cast(list[object], files)
            )
        ):
            # Files are read by reference, so a record can only carry the handled message's own.
            raise ValueError("store() can carry only the handled message's own files")
        self.log("Stored", args, thread, at)

    def _apply_redact(
        self,
        args: JSON,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        del event, id, at, decision
        mid = args.get("message_id")
        if type(mid) is not int or mid <= 0:
            raise ValueError("redact() requires a positive integer message_id")
        self.store.redact_message(self.souk, mid)

    def _apply_call(
        self,
        args: CallArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = event["thread"]
        if target := args.get("thread"):
            thread = self.reachable(target, event, decision)
        self.guarded(thread, args["tool"], args["args"], call_id=id)

    def _valid_run_scope(self, args: Mapping[str, object]) -> None:
        # The run row is read host-wide and by the workers, so it holds only these and the host's own fields.
        if (
            args.keys()
            - {
                "prompt",
                "see",
                "tools",
                "files",
                "network",
                "driver",
                "until",
                "model",
                "harness",
                "effort",
                "require_attested_e2ee",
            }
            or type(args.get("require_attested_e2ee", False)) is not bool
            or not isinstance(prompt := args.get("prompt"), str)
            or not isinstance(args.get("driver"), (str, type(None)))
            or not isinstance(args.get("harness"), (str, type(None)))
            or not isinstance(args.get("effort"), (str, type(None)))
            or type(args.get("until")) not in {int, float, type(None)}
            or not all(
                isinstance(names := args.get(key), (list, tuple))
                and all(
                    isinstance(value, str) for value in cast(Sequence[object], names)
                )
                for key in ("see", "tools")
            )
        ):
            raise ValueError(
                "run takes a prompt, lists of see and tools names, files, network, a driver"
                " role, until in Unix seconds, model and a boolean require_attested_e2ee"
            )
        if prompt.startswith(CLIENT):
            raise ValueError("a run's prompt is the program's, not a member-side tool")
        files = args.get("files")
        if files is not None:
            if not isinstance(files, dict) or any(
                not isinstance(path, str)
                or not path
                or "\\" in path
                or "\x00" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))
                or ":" in path.split("/")[0]
                or path.split("/")[0] in {"souk", "files"}
                or not (isinstance(text, str) or self.run_attachment(text))
                for path, text in cast(dict[object, object], files).items()
            ):
                raise ValueError("invalid run files")
            self._check_run_files_budget(cast("Mapping[str, object]", files))
        network = args.get("network")
        if network is not None and (
            not isinstance(network, dict)
            or cast(dict[object, object], network).keys() - {"allow_out", "deny_out"}
            or not cast(dict[object, object], network).get("deny_out")
            or any(
                not isinstance(rules, (list, tuple))
                or not all(
                    isinstance(rule, str) for rule in cast(Sequence[object], rules)
                )
                for rules in cast(dict[object, object], network).values()
            )
        ):
            raise ValueError("invalid run network")

    def _check_run_files_budget(self, files: Mapping[str, object]) -> None:
        raw_cap = os.environ.get("SOUK_MAX_RUN_FILES_BYTES", "").strip()
        cap = (
            int(raw_cap)
            if raw_cap.isdigit() and int(raw_cap) > 0
            else 512 * 1024 * 1024
        )
        total = 0
        for value in files.values():
            if isinstance(value, str):
                total += len(value.encode("utf-8"))
            elif isinstance(value, dict):
                ref_map = cast("dict[str, object]", value)
                att = views.attachment(
                    self.store,
                    self.souk,
                    ref_map["message_id"],
                    ref_map["file_index"],
                )
                if isinstance(att.get("upload_id"), str):
                    manifest = self.store.blobs.read_manifest(str(att["upload_id"]))
                    total += int(cast(int, manifest.get("size", 0)))
                elif isinstance(att.get("data_base64"), str):
                    total += (len(str(att["data_base64"])) * 3) // 4
            if total > cap:
                raise ValueError(
                    f"run mounted files exceed {cap} byte per-run safety limit"
                )

    def run_attachment(self, ref: object) -> bool:
        """Whether a run file names an attachment the program may hand a run; its bytes
        are read when the run's workspace is seeded."""
        if not isinstance(ref, dict):
            return False
        ref_map = cast(dict[object, object], ref)
        if set(ref_map) != {"message_id", "file_index"}:
            return False
        views.attachment(
            self.store, self.souk, ref_map["message_id"], ref_map["file_index"]
        )
        return True

    def _apply_set_flag(
        self,
        args: FlagArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = self.reachable(args["thread"], event, decision)
        # From SQLite: reachable found it.
        t = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        t["flags"] = sorted(set(t["flags"]) | {args["name"]})
        self.put("threads", thread, t, thread, at)

    def _apply_clear_flag(
        self,
        args: FlagArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = self.reachable(args["thread"], event, decision)
        # From SQLite: reachable found it.
        t = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        t["flags"] = [f for f in t["flags"] if f != args["name"]]
        self.put("threads", thread, t, thread, at)

    def _apply_clear(
        self,
        args: ClearArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = self.reachable(args["thread"], event, decision)
        # From SQLite: reachable found it.
        t = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        for finding in args["findings"]:
            t["records"].pop(finding, None)
        self.put("threads", thread, t, thread, at)

    def _apply_post(
        self,
        args: PostArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        thread = self.reachable(args["thread"], event, decision)
        self.guarded(thread, "post", args | dict(thread=thread), call_id=id)

    def _apply_reply(
        self,
        args: JSON,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        # Someone who left gets nothing more from this Souk, so a reply to them is dropped.
        if args.get("member") not in self.rows("members") and args.get("member") in (
            self.ever_members()
        ):
            return
        self.guarded(event["thread"], "reply", args, call_id=id)

    def _apply_ask(
        self,
        args: JSON,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        self.guarded(event["thread"], "ask", args, call_id=id)

    def timer_at(self, id: str, at: float, now: float) -> float:
        """When a timer may fire. Every path that writes one asks: the action, a call to the
        tool, an Amin's call, and whatever a guard rewrote."""
        timers = self.rows("timers")
        # Recovering an already journaled timer consumes no additional space.
        if (
            id not in timers
            and sum(not row["fired"] for row in timers.values()) >= TIMERS_PER_SOUK
        ):
            raise ValueError(f"this Souk already has {TIMERS_PER_SOUK} pending timers")
        cause = self.call_cause(id)
        event = self.store.event(self.souk, cause) if cause is not None else None
        if event is not None and self.from_own_timer(event):
            return max(at, now + TIMER_REARM_SECONDS)
        return at

    def _apply_set_timer(
        self,
        args: SetTimerArgs,
        event: EventRow,
        id: str,
        at: float,
        decision: DecisionRow | None,
    ) -> None:
        # Before the guard too, so it sees the time the timer will have.
        timed: JSON = {**args, "at": self.timer_at(id, args["at"], at)}
        if target := args.get("thread"):
            thread = self.reachable(target, event, decision)
            self.guarded(thread, "set_timer", timed | dict(thread=thread), call_id=id)
        else:
            self.guarded(event["thread"], "set_timer", timed, call_id=id)

    def reachable(
        self, thread: str, event: EventRow, decision: DecisionRow | None = None
    ) -> str:
        """The thread a program's action aims at. A thread answers only to the revision it
        is pinned to: a later revision can't act in it and pass its guard as "the program"."""
        decision = self._decision(event, decision)
        if thread == "new":
            opened = decision.get("new_thread")
            if opened is None:
                raise ValueError(
                    'thread="new" names no thread: no open_thread in this action list opened one'
                )
            thread = opened
        if thread == event["thread"]:
            return thread
        target = self.store.row("threads", self.souk, thread)
        if target is None:
            raise ValueError("unknown thread")
        if target.get("help"):
            raise PermissionError("programs do not act in help threads")
        if self.follow(thread):
            # From SQLite: follow just stored it.
            target = cast(ThreadRow, self.store.row("threads", self.souk, thread))
        # From SQLite: a program's decision names its revision; the host's help decisions
        # act only in their own thread, returned above.
        revision = cast(str, decision["program_sha"])
        if target["program_sha"] != revision and not self.decided(
            target["program_sha"], revision
        ):
            raise RevisionBlocked(
                f"thread {thread} runs another program revision, so this one can't act in it",
                thread,
            )
        return thread

    def decided(self, *revisions: str) -> bool:
        """Whether each revision is the Souk's own: its first program, or one its program
        scheduled. Between such revisions one may act in a thread another opened; each
        thread's own events still go to the revision it is pinned to."""
        for revision in revisions:
            if revision not in self._decided:
                row = self.store.row("souks", self.souk, revision) or {}
                self._decided[revision] = bool(row.get("decided"))
        return all(self._decided[r] for r in revisions)

    def question_event(self, q: QuestionRow, event: Event) -> None:
        self.put("questions", q["id"], q, q["thread"], event.at)
        self.receive(event, deliver=False)

    def advance(self, at: float, since: float | None = None) -> None:
        with self.delivery_lock:
            with self.store.transaction():
                self._activate_revision(at)
                if self.high_velocity():
                    for id in self.rows("threads"):
                        self.follow(id)
            dispatch(self, at, since)
            with self.store.transaction():
                for id, q in self.rows("questions").items():
                    if (
                        q["until"] is not None
                        and q["until"] <= at
                        and not q["expired"]
                        and not set(q["members"]) <= q["answers"].keys()
                    ):
                        q["expired"] = True
                        self.question_event(
                            q,
                            Answer(
                                id,
                                None,
                                "expired",
                                souk=self.souk,
                                thread=q["thread"],
                                at=at,
                            ),
                        )
                runs.expire_driven(self, at)
                for id, timer in sorted(
                    self.rows("timers").items(), key=lambda t: t[1]["at"]
                ):
                    if timer["at"] <= at and not timer["fired"]:
                        timer["fired"] = True
                        self.put("timers", id, timer, timer["thread"], timer["at"])
                        self.receive(
                            Timer(
                                timer["name"],
                                souk=self.souk,
                                thread=timer["thread"],
                                at=at,
                            ),
                            deliver=False,
                        )
        self.deliver()

    def next_wake(self, at: float) -> float | None:
        """When advance next has work here if the log doesn't grow first, or None: the host
        visits a Souk then and whenever its log grows. Everything advance checks is here."""
        with self.delivery_lock, self.lock:
            # An event still waits, as when program evaluation was unavailable.
            if self.delivered < self.head_seq():
                return at
            questions = self.rows("questions")
            for id, call in self.rows("pending_calls").items():
                if call["state"] == "authorized" or (
                    call["state"] == "pending"
                    and questions.get(id, {}).get("answers", {}).keys()
                    - set(call["approved"])
                    - set(call.get("rejected", ()))
                ):
                    return at
            times = [
                q["until"]
                for q in questions.values()
                if q["until"] is not None
                and not q["expired"]
                and not set(q["members"]) <= q["answers"].keys()
            ]
            times += [t["at"] for t in self.rows("timers").values() if not t["fired"]]
            times += [
                until
                for r in self.rows("runs").values()
                if r["state"] == "driven" and (until := r.get("until")) is not None
            ]
            # From SQLite: the empty row left once none is pending is falsy, as None is.
            pending = cast(
                "PendingRow | None", self.store.row("souks", self.souk, "pending")
            )
            if pending:
                times.append(pending["effective_at"])
            pending_keys = cast(
                "PendingKeysRow | None",
                self.store.row("souks", self.souk, "pending_keys"),
            )
            if pending_keys:
                times.append(pending_keys["effective_at"])
            if self.unscheduled != self.program()[0]:
                # The next minute slot, or now when this one's dispatch didn't finish.
                slot = int(at // 60) * 60
                times.append(slot + 60 if (self.checked_slot or 0) >= slot else at)
            return min(times, default=None)

    def program_error(
        self,
        function: str,
        revision: str | None,
        error: str,
        thread: str | None = None,
        **location: object,
    ) -> None:
        self.log(
            "ProgramError",
            dict(
                function=function,
                program_sha=revision,
                error=error[:PROGRAM_ERROR_LIMIT],
                **location,
            ),
            thread,
        )

    def logged(self, seq: object) -> EventRow | None:
        if type(seq) is not int:
            return None
        log = self.store.events(self.souk)
        i = bisect_left(log, seq, key=seq_of)
        return log[i] if i < len(log) and log[i]["seq"] == seq else None

    def replay(self) -> Snapshot:
        rebuilt = Store()
        try:
            for event in self.store.all_events(self.souk):
                if event["kind"] == "Evaluation":
                    p = event["payload"]
                    revision = cast(
                        "RevisionRow | None",
                        rebuilt.row("souks", self.souk, p["program_sha"]),
                    )
                    assert revision is not None
                    source = revision["bundle"]

                    # What it read then is in the log up to here.
                    def read(request: object) -> object:
                        return views.program_read(rebuilt, self.souk, request)

                    actual = self.sandbox.evaluate(
                        source,
                        p["function"],
                        p["argument"],
                        rebuilt.view(self.souk),
                        read=read,
                    )
                    if dumps(actual) != dumps(p["result"]):
                        raise AssertionError(f"decision differs at {event['seq']}")
                rebuilt.append(
                    self.souk,
                    event["thread"],
                    event["kind"],
                    event["payload"],
                    event["at"],
                    event["author"],
                )
            return rebuilt.view(self.souk)
        finally:
            rebuilt.db.close()
