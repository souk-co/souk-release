import time
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, TypedDict, cast

if TYPE_CHECKING:
    from engine import Engine
    from shapes import RunsArgs
    from store import Store

import runs
from records import souk_ref
from schema import Schema
from shapes import JSON
from souk_sdk import WORKSPACE_TOOLS

WORKSPACE = {name.removeprefix("runtime.") for name in WORKSPACE_TOOLS}
CURRENT_NATIVES = WORKSPACE | {
    "web_search",
    "web_fetch",
    "read_attachment",
}
# Runtime tools the runtime has since renamed. A program that still names one keeps that name
# in its run, its guards and the journal; the runtime offers the model the new tool:
# read_attachment reads a message's file or image by message_id and block_id.
RENAMED_NATIVES = {
    "read_message_file": "read_attachment",
    "read_message_image": "read_attachment",
}
NATIVES = CURRENT_NATIVES | RENAMED_NATIVES.keys()


def runtime_natives(natives: Iterable[str]) -> dict[str, str]:
    """The runtime tools a run offers, each with the Souk tool its calls go through: the name
    the program gave, so a guard written for a renamed tool still sees every call. A program
    that names both a tool and its new name goes through the new name."""
    names: dict[str, str] = {}
    for name in sorted(natives, key=lambda n: (n in RENAMED_NATIVES, n)):
        names.setdefault(RENAMED_NATIVES.get(name, name), "runtime." + name)
    return names


native_dispatch: ContextVar[Callable[[JSON], object] | None] = ContextVar(
    "souk_native_dispatch", default=None
)
native_schema: ContextVar[tuple[str, JSON] | None] = ContextVar(
    "souk_native_schema", default=None
)


class ToolEngine(Protocol):
    """What a tool handler uses of the Engine its call runs in."""

    @property
    def store(self) -> "Store": ...
    @property
    def souk(self) -> str: ...
    @property
    def browser(self) -> Callable[..., list[object]] | None: ...
    @property
    def relay_deliver(self) -> Callable[..., JSON] | None: ...
    @property
    def relay_spawn(self) -> Callable[..., JSON] | None: ...
    def program(self, revision: str | None = None) -> tuple[str, str]: ...
    def call_origin(self, call_id: str, origin: str) -> str: ...
    def offload(self, run: "Handler", args: JSON, ctx: "ToolContext") -> object: ...
    def effect(self, name: str, args: JSON, ctx: "ToolContext") -> JSON: ...
    def revise(self, args: JSON, ctx: "ToolContext") -> JSON: ...
    def end(self, args: JSON, ctx: "ToolContext") -> JSON: ...


class ToolContext(Protocol):
    """A call as its tool's handler sees it: calls.Context."""

    @property
    def engine(self) -> ToolEngine: ...
    @property
    def thread(self) -> str | None: ...
    @property
    def origin(self) -> str: ...
    @property
    def at(self) -> float: ...
    @property
    def call_id(self) -> str: ...


Handler = Callable[[JSON, ToolContext], object]


DEBUG_DAYS = 14
DEBUG_DEFAULT_DAYS = 3
# How a Souk answers operators' read requests, shown before anyone joins (Engine.debug_rule).
DEBUG_OPEN = (
    "Souk's operators may read this Souk's log, run traces and files whenever they ask; "
    "each read is listed for members."
)
DEBUG_EVERY_MEMBER = (
    "Operators may read this Souk only if every member approves a request; each read is "
    "listed for members."
)
DEBUG_OWN_RULE = (
    "Operators may read this Souk only after its members approve a request by this Souk's "
    "own rule; each read is listed for members."
)
DEBUG_REFUSED = "This Souk refuses operators' read requests."


class DebugReadArgs(TypedDict):
    """debug_read's arguments, as its schema admits them."""

    question: str
    days: int
    until: float


def debug_read(args: DebugReadArgs, ctx: ToolContext) -> JSON:
    """A grant: until it lapses, operators read this Souk's log, run traces and files (web.py)."""
    if ctx.engine.call_origin(ctx.call_id, ctx.origin) != "operator":
        raise PermissionError("only Souk's operators ask to read a Souk's traces")
    if not 0 < args["until"] - ctx.at <= DEBUG_DAYS * 86400:
        raise ValueError("the request lapsed before it was approved")
    pending = ctx.engine.store.row("pending_calls", ctx.engine.souk, ctx.call_id)
    approved_by = pending["approved"] if pending else "program"
    if ctx.engine.store.records:
        ctx.engine.store.records.append(
            "operator_grant",
            {
                "souk": souk_ref(ctx.engine.souk),
                "until": args["until"],
                "approvals": "program" if pending is None else len(approved_by),
            },
        )
    return dict(
        question=args["question"],
        until=args["until"],
        # The members whose approval opened it, or the program's own rule.
        approved_by=approved_by,
    )


def debug_card(args: DebugReadArgs) -> str:
    """What a member reads on a debug_read approval card."""
    until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(args["until"]))
    return (
        f"Souk's operators ask to read this Souk's log, run traces and files until {until}. "
        "Approving lets them read all of it until then, including members' messages, the "
        "files members sent, and files' contents as the Amin saw them; souk_debug (connector: `souk.py debug "
        f"<souk>`) lists each read. Their question: {args['question']}"
    )


def invoke(args: JSON, ctx: ToolContext) -> object:
    dispatch = native_dispatch.get()
    if dispatch is None:
        raise PermissionError("The runtime native requires an active runtime call")
    return dispatch(args)


class NotSent(ValueError):
    """A tool refused the call before anything left the host: it failed, never unknown."""


def offloaded(run: Handler) -> Handler:
    """A host tool that waits on the network: a program's or approved call runs on its Souk's
    fetch threads (Engine.offload), off the delivery lock, and its result comes as ToolDone;
    the Amin's call runs in its run."""

    def handler(args: JSON, ctx: ToolContext) -> object:
        if ctx.origin in {"program", "approved"}:
            return ctx.engine.offload(run, args, ctx)
        return run(args, ctx)

    return handler


@dataclass(frozen=True)
class Tool:
    name: str
    # None for a runtime native: its schema is the one the runtime offers the call.
    schema: Schema | None
    # Its arguments are whatever its schema admits.
    run: Callable[..., object]
    internal: bool = False
    # Only trusted adapters may declare fields independent of sealed/private data.
    receipt_fields: tuple[str, ...] = ()
    completed_required: tuple[str, ...] = ()
    # Fixed refusal texts with no member data, safe to show the member whose call failed.
    plain_errors: tuple[str, ...] = ()
    program_only: bool = False
    description: str = ""
    # Program code in the sandbox: a failure had no effect, so the call failed rather than unknown.
    sandboxed: bool = False
    # The Souk's key the tool sends: a call while the Souk holds none is denied, unsent.
    auth: str = ""


class Registry(dict[str, Tool]):
    engine: "Engine"
    source: str
    bundle: dict[str, str]

    def register(self, tool: Tool) -> None:
        if tool.name in self:
            raise ValueError("duplicate tool")
        self[tool.name] = tool


def _text(description: str) -> Schema:
    return {"type": "string", "description": description}


def _flag(description: str) -> Schema:
    return {"type": "boolean", "description": description}


def _nullable_str(description: str) -> Schema:
    return {"type": ["string", "null"], "description": description}


def _register_effects(registry: Registry) -> None:
    ids: Schema = {"type": "array", "items": {"type": "string"}}
    question: dict[str, Schema] = dict(
        members={**ids, "description": "Person IDs of this thread's members to ask."},
        question=_text("The question, complete in itself."),
        options={
            **ids,
            "description": "Answers to choose from; leave out to be answered in words.",
        },
        free_text=_flag("Whether a worded answer is allowed."),
        until={
            "type": ["number", "null"],
            "description": "Unix seconds when the card expires.",
        },
        proposal_id=_nullable_str(
            "The Souk's own key for what this card decides, if its program names one."
        ),
        purpose=_text("Why the card is sent, if the Souk's prompt names a purpose."),
    )
    fields: dict[str, tuple[str, dict[str, Schema], tuple[str, ...]]] = {
        "reply": (
            "Send a private message to one member of this thread.",
            dict(member=_text("The member's person ID."), text=_text("The message.")),
            ("member", "text"),
        ),
        "post": (
            "Send a message to every member of this thread.",
            dict(
                thread=_text("This run's thread; leave it out."),
                text=_text("The message."),
            ),
            ("text",),
        ),
        "ask": (
            "Send members a question card; their answers arrive in a later run.",
            question,
            ("members", "question"),
        ),
        "propose": (
            "Put a proposal to members as a card they approve or answer; answers arrive later.",
            question,
            ("members", "question"),
        ),
        "record": (
            "Save a finding the Souk's program reads; a later record of the same finding replaces it.",
            dict(
                finding=_text("The finding's name, as this Souk's prompt gives it."),
                state=_text(
                    "The finding's outcome, one of the values this Souk's prompt names "
                    "(for example qualified, valid or final)."
                ),
                reason=_text("Why, in words; for a report or draft, its whole text."),
                # Declared so a model host's tool-call parser streams it: NEAR's holds an
                # undeclared argument until it is complete, which reads as a stalled call.
                text=_text(
                    "A long text the finding carries, when this Souk's prompt asks for one."
                ),
            ),
            ("finding", "state", "reason"),
        ),
        "set_timer": (
            "Wake this thread's program at a time with a named timer event.",
            dict(
                at={"type": "number", "description": "Unix seconds to fire at."},
                name=_text("The timer's name, as this Souk's prompt gives it."),
                thread=_nullable_str("This run's thread; leave it out."),
            ),
            ("at", "name"),
        ),
    }
    for name, (description, properties, required) in fields.items():
        schema: Schema = {
            "type": "object",
            "description": description,
            "properties": properties,
            "required": required,
        }
        if name == "record":
            # A program's findings carry fields of its own, such as patch-my-box's confidence;
            # the runtime drops a field the schema doesn't admit before the program sees it.
            schema["additionalProperties"] = True

        def effect(args: JSON, ctx: ToolContext, name: str = name) -> JSON:
            return ctx.engine.effect(name, args, ctx)

        registry.register(Tool(name, schema, effect, internal=True))


def _revise_schema() -> Schema:
    return {
        "type": "object",
        "description": (
            "Schedule a program revision for this Souk after its notice, cancel "
            "the pending one, list or unlist the Souk, or rename it; this Souk's "
            "before_tool rule decides who may."
        ),
        "properties": dict(
            revision=_text("The digest of a stored bundle to schedule."),
            cancel=_flag("Cancel the pending revision instead."),
            listed=_flag("List this Souk in discovery (true) or unlist it (false)."),
            name=_text("This Souk's new name, shown to members and in discovery."),
            replace=_flag("Replace a pending revision rather than fail."),
            by=_nullable_str("The member who asked, on a member's request."),
            creator=_nullable_str("This Souk's creator, on a member's request."),
            notice={
                "type": "integer",
                "minimum": 0,
                "description": "Seconds the revision waits; before_tool may override via allow(notice=...) / approve_by(..., notice=...) / modify.",
            },
            notice_ruled=_flag(
                "Set by the host when before_tool explicitly chose notice for this revision."
            ),
            changed_files={
                "type": "array",
                "items": {"type": "string"},
                "description": "Sorted bundle filenames added, modified, or removed by this revision.",
            },
            keys={
                "type": "array",
                "items": {"type": "string"},
                "description": "Sorted key identifiers (model:<provider> or tool:<name>) being rotated.",
            },
            keys_only=_flag(
                "True when this revise call rotates keys without changing the program bundle."
            ),
            pending=_nullable_str(
                "The pending revision this acts on; it fails if that has changed."
            ),
        ),
    }


def _register_governance_tools(registry: Registry) -> None:
    def revise(args: JSON, ctx: ToolContext) -> JSON:
        # The program's rule in before_tool decided; the Amin never changes its program.
        if ctx.engine.call_origin(ctx.call_id, ctx.origin) == "agent":
            raise PermissionError("the Amin can't revise its program")
        return ctx.engine.revise(args, ctx)

    registry.register(Tool("revise", _revise_schema(), revise, internal=True))

    def delete(args: JSON, ctx: ToolContext) -> JSON:
        # The program's rule in before_tool decided; the Amin never ends its Souk.
        if ctx.engine.call_origin(ctx.call_id, ctx.origin) == "agent":
            raise PermissionError("the Amin can't delete its Souk")
        return ctx.engine.end(args, ctx)

    registry.register(
        Tool(
            "delete",
            {
                "type": "object",
                "description": (
                    "Delete this Souk permanently; this Souk's before_tool rule decides who "
                    "may, and with a plain allow() only a member nobody else has ever joined."
                ),
                "properties": dict(
                    by=_nullable_str("The member who asked, on a member's request."),
                    creator=_nullable_str(
                        "This Souk's creator, on a member's request."
                    ),
                ),
            },
            delete,
            internal=True,
        )
    )
    registry.register(
        Tool(
            "debug_read",
            {
                "type": "object",
                "description": (
                    "Souk's operators ask to read this Souk's log, run traces and files "
                    "until a time; this Souk's before_tool rule decides, and a plain allow() "
                    "asks every member."
                ),
                "properties": dict(
                    question=_text("What the operators are trying to find out."),
                    days={
                        "type": "integer",
                        "description": f"How long the read stays open, 1 to {DEBUG_DAYS}.",
                    },
                    until={
                        "type": "number",
                        "description": "Unix seconds when the read lapses: days after the request.",
                    },
                ),
                "required": ("question", "days", "until"),
            },
            debug_read,
            internal=True,
        )
    )


def _register_runs_tool(registry: Registry) -> None:
    count: Schema = {"type": ["integer", "null"]}

    def past_runs(args: "RunsArgs", ctx: ToolContext) -> JSON:
        # A call's engine is the whole Engine, more than ToolEngine names.
        return runs.past_runs(cast("Engine", ctx.engine), args)

    registry.register(
        Tool(
            "runs",
            {
                "type": "object",
                "description": (
                    "List this Souk's past runs newest first, or with run, read one run "
                    "as its Amin saw it, a page at a time."
                ),
                "properties": dict(
                    run=_nullable_str("A run ID to read; leave out to list."),
                    thread=_nullable_str("Only runs in this thread."),
                    before=_nullable_str("List runs older than this run ID."),
                    limit={
                        **count,
                        "description": "How many runs to list, 1 to 100; 20 if left out.",
                    },
                    after={
                        **count,
                        "description": "Where a read continues: the previous page's next.",
                    },
                ),
            },
            # Not internal: a read of the runtime's record must not hold the store lock.
            past_runs,
        )
    )

    def trace_export(args: JSON, ctx: ToolContext) -> JSON:
        if ctx.engine.call_origin(ctx.call_id, ctx.origin) == "agent":
            raise PermissionError("the Amin can't export traces")
        return runs.export_traces(cast("Engine", ctx.engine), args)

    registry.register(
        Tool(
            "trace_export",
            {
                "type": "object",
                "description": (
                    "Export this Souk's run traces (list runs, or read one run's trace); "
                    "this Souk's before_tool rule decides who may export."
                ),
                "properties": dict(
                    by=_nullable_str("The member who asked to export."),
                    creator=_nullable_str("This Souk's creator."),
                    run=_nullable_str("A run ID to export; leave out to list runs."),
                    thread=_nullable_str("Only runs in this thread."),
                    before=_nullable_str("List runs older than this run ID."),
                    limit={
                        **count,
                        "description": "How many runs to list, 1 to 100; 20 if left out.",
                    },
                    after={
                        **count,
                        "description": "Where a read continues: the previous page's next.",
                    },
                    redact=_flag(
                        "Apply consistent secret/email redaction on export (default true)."
                    ),
                ),
            },
            trace_export,
        )
    )


def _register_signer_tools(registry: Registry) -> None:
    import enclave_signer

    def get_pubkey(args: JSON, ctx: ToolContext) -> JSON:
        engine = cast("Engine", ctx.engine)
        key = str(args.get("key") or "default")
        curve = str(args.get("curve") or "secp256k1")
        return enclave_signer.pubkey(
            engine.store, engine.souk, curve=curve, key_name=key
        )

    def sign_payload(args: JSON, ctx: ToolContext) -> JSON:
        engine = cast("Engine", ctx.engine)
        key = str(args.get("key") or "default")
        curve = str(args.get("curve") or "secp256k1")
        digest_hex = args.get("digest_hex")
        message_hex = args.get("message_hex")
        return enclave_signer.sign(
            engine.store,
            engine.souk,
            curve=curve,
            key_name=key,
            digest_hex=str(digest_hex) if digest_hex is not None else None,
            message_hex=str(message_hex) if message_hex is not None else None,
        )

    key_prop: Schema = {
        "type": "string",
        "description": "Logical key name within this Souk (1..64 chars, default 'default').",
    }
    curve_prop: Schema = {
        "type": "string",
        "enum": list(enclave_signer.CURVES),
        "description": "Signing curve: 'secp256k1' (EVM/Bitcoin) or 'ed25519' (Solana/SSH).",
    }
    pubkey_schema: Schema = {
        "type": "object",
        "description": (
            "Return this Souk's enclave-derived public key (and EVM address for "
            "secp256k1) for the given key name and curve."
        ),
        "properties": {"key": key_prop, "curve": curve_prop},
        "additionalProperties": False,
    }
    sign_schema: Schema = {
        "type": "object",
        "description": (
            "Sign a 32-byte digest_hex (secp256k1) or message_hex (ed25519) with "
            "this Souk's enclave-derived private key (program-only)."
        ),
        "properties": {
            "key": key_prop,
            "curve": curve_prop,
            "digest_hex": {
                "type": "string",
                "description": "32-byte (64-hex) digest to sign when curve is 'secp256k1'.",
            },
            "message_hex": {
                "type": "string",
                "description": "Hex-encoded message bytes (<= 64 KiB) to sign when curve is 'ed25519'.",
            },
        },
        "additionalProperties": False,
    }
    registry.register(
        Tool(
            "host.pubkey",
            pubkey_schema,
            get_pubkey,
            internal=True,
            receipt_fields=("key", "curve", "public_key_hex", "address", "ephemeral"),
        )
    )
    registry.register(
        Tool(
            "host.sign",
            sign_schema,
            sign_payload,
            internal=True,
            program_only=True,
            receipt_fields=("key", "curve", "public_key_hex", "address", "ephemeral"),
        )
    )


def builtins() -> Registry:
    registry = Registry()
    _register_effects(registry)
    _register_governance_tools(registry)
    _register_runs_tool(registry)
    _register_signer_tools(registry)
    for native in sorted(NATIVES):
        # Force the guarded/journaled path even for native reads.
        registry.register(Tool("runtime." + native, None, invoke))
    return registry
