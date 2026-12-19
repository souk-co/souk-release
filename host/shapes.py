"""The shapes of the host's persisted records, as their writers build them."""

from collections.abc import Callable, Mapping
from typing import (
    TYPE_CHECKING,
    Literal,
    NotRequired,
    Protocol,
    ReadOnly,
    Required,
    TypedDict,
)

if TYPE_CHECKING:
    from engine import Engine
    from schema import Schema
    from tools import Registry

# Whatever members, programs or tools supply: message content, program data, tool args and results.
JSON = dict[str, object]


class MemberRow(TypedDict):
    """members: Engine.receive on Joined, Engine._apply_set_roles, Store.name_members."""

    person: str
    roles: list[str]
    referred_by: str | None
    joined_at: float
    name: str


class Carried(TypedDict):
    thread: str | None
    program_failed: bool


class ThreadRow(TypedDict):
    """threads: Engine.open_thread."""

    id: str
    souk: str
    key: str | None
    program_sha: str
    members: list[str]
    data: JSON
    flags: list[str]
    # By finding: the record tool's arguments (calls.effect).
    records: dict[str, JSON]
    opener: str | None
    created_at: float
    # The person a host-owned help thread answers (help.open_help).
    help: NotRequired[str]
    follow: NotRequired[bool]
    # Messages open_thread(event) copied in (Engine._apply_open_thread).
    carried_seqs: NotRequired[list[int]]


class ActionRow(TypedDict):
    kind: str
    args: JSON


class DecisionRow(TypedDict):
    """decisions, by event seq: Engine._decide_program and the help deciders."""

    event_seq: int
    actions: list[ActionRow]
    # None for the host's own help decisions.
    program_sha: str | None
    applied: int
    # The help thread a member's message went to (help.open_help).
    help: NotRequired[str]
    chain_root: NotRequired[int]
    notice_checked: NotRequired[bool]
    # What apply() returned for the open_thread action: always that thread's ID.
    new_thread: NotRequired[str | None]
    # The index of the failure notice appended to actions.
    notice: NotRequired[int]


class QuestionRow(TypedDict):
    """questions, the cards members answer: calls.effect for ask and propose."""

    id: str
    thread: str | None
    members: list[str]
    prompt: str
    options: list[str]
    free_text: bool
    until: float | None
    answers: dict[str, object]
    expired: bool
    proposal_id: str | None
    answered_at: NotRequired[float]
    # The program's data for members' clients, beside the prompt people read.
    data: NotRequired[JSON]


class PendingCallRow(TypedDict):
    """pending_calls, a call waiting for approvals: calls._request_approval."""

    call_id: str
    args_hash: str
    origin: str
    tool: str
    args: JSON
    thread: str | None
    approvers: list[str]
    approved: list[str]
    state: str
    needed: NotRequired[int]
    weights: NotRequired[dict[str, int]]
    rejected: NotRequired[list[str]]


class JournalRow(TypedDict):
    """tool_journal, one guarded call: calls.guarded, completed by calls._complete_tool."""

    call_id: str
    thread: str | None
    tool: str
    args: JSON
    origin: str
    state: str
    # None while started; a native runtime tool's result need not be an object.
    result: object
    at: float
    error_class: NotRequired[str]
    # An Amin's denied call: its arguments' digest, with args left empty.
    args_hash: NotRequired[str]


class TimerRow(TypedDict):
    """timers: calls.effect for set_timer."""

    id: str
    souk: str
    thread: str | None
    name: str
    at: float
    fired: bool


class FileRef(TypedDict):
    message_id: int
    file_index: int


class RunNetwork(TypedDict):
    deny_out: list[str]
    allow_out: NotRequired[list[str]]


class DrivenCall(TypedDict):
    """One call a driver made (runs.drive_call); state, reason and result once it returns."""

    call: str
    tool: str
    args: JSON
    state: NotRequired[object]
    reason: NotRequired[object]
    result: NotRequired[object]


class Driven(TypedDict, total=False):
    """A driven run's record: its calls (runs.drive_call), what its driver was shown
    (api souk_drive) and how it ended (runs.finish_driven)."""

    calls: list[DrivenCall]
    context: str
    at: float
    driver: str
    transcript: object
    receipt: object
    receipt_bundle: object


class RunRow(TypedDict):
    """runs: Engine._apply_run, from the program's run() arguments and the host's fields."""

    id: str
    thread: str
    prompt: str
    see: list[str]
    tools: list[str]
    files: NotRequired[dict[str, str | FileRef]]
    network: NotRequired[RunNetwork]
    driver: NotRequired[str | None]
    until: NotRequired[float | None]
    model: NotRequired[str]
    harness: NotRequired[str | None]
    effort: NotRequired[str]
    require_attested_e2ee: NotRequired[bool]
    state: str
    # The runtime's run, once one serves it (Engine.set_run_ref).
    runtime_ref: "RuntimeRef | None"
    sender: str | None
    member: str | None
    at: float
    charged: NotRequired[str]
    retried: NotRequired[int]
    not_before: NotRequired[float]
    failure: NotRequired[str | None]
    error_class: NotRequired[str]
    model_calls: NotRequired[list[JSON]]
    routing: NotRequired[JSON]
    driven: NotRequired[Driven]


class ToolSpec(TypedDict):
    """A program tool souk.py defines with @tool (Engine.declared_tools)."""

    name: str
    description: str
    # A schema schema_problem() accepted, with "type": "object".
    parameters: "Schema"
    network: NotRequired[list[str]]
    auth: NotRequired[str]
    auth_header: NotRequired[str]
    limits: NotRequired[dict[str, int]]


class RevisionRow(TypedDict):
    """souks, by program digest: Engine.install, Engine.stage and Engine.schedule."""

    program_sha: str
    bundle: dict[str, str]
    created_by: str | None
    tools: NotRequired[list[ToolSpec]]
    ruled: NotRequired[bool]
    named: NotRequired[bool]
    decided: NotRequired[bool]
    candidate: NotRequired[bool]
    effective_at: NotRequired[float]
    staged_at: NotRequired[float]
    staged_by: NotRequired[str | None]


class CurrentRow(TypedDict):
    """souks "current": Engine._activate_revision."""

    program_sha: str
    created_by: str | None


class PendingRow(TypedDict):
    """souks "pending": Engine.schedule, and an empty row once none is pending."""

    program_sha: str
    effective_at: float
    created_by: str | None


class PendingKeysRow(TypedDict):
    """souks "pending_keys": timelocked key rotation scheduled by before_tool notice."""

    effective_at: float
    tool_keys: list[str]
    model_keys: list[str]
    by: str | None


class LaunchRow(TypedDict):
    """souks "launch": the creator's choices at creation (api) and Engine.engage_notice."""

    notice_engaged: bool
    revision_notice: NotRequired[int]
    parent_souk: NotRequired[str]
    spawn_depth: NotRequired[int]


class EndingRow(TypedDict):
    """souks "ending": Engine.end; written empty when the host refuses a fallback delete (api)."""

    by: object
    fallback: bool
    at: float


class SlotRow(TypedDict):
    """souks "schedule_slot": schedules.dispatch."""

    slot: int


class Cleared(TypedDict):
    """A souks row written empty: no pending revision, or no delete waiting."""


SoukRow = (
    RevisionRow | CurrentRow | PendingRow | LaunchRow | EndingRow | SlotRow | Cleared
)
Row = (
    SoukRow
    | MemberRow
    | ThreadRow
    | DecisionRow
    | QuestionRow
    | PendingCallRow
    | JournalRow
    | TimerRow
    | RunRow
)


class SoukState(TypedDict):
    table: Literal["souks"]
    id: str
    body: SoukRow


class MemberState(TypedDict):
    table: Literal["members"]
    id: str
    # None: the member left.
    body: MemberRow | None


class ThreadState(TypedDict):
    table: Literal["threads"]
    id: str
    body: ThreadRow


class DecisionState(TypedDict):
    table: Literal["decisions"]
    id: str
    body: DecisionRow


class QuestionState(TypedDict):
    table: Literal["questions"]
    id: str
    body: QuestionRow


class PendingCallState(TypedDict):
    table: Literal["pending_calls"]
    id: str
    body: PendingCallRow


class JournalState(TypedDict):
    table: Literal["tool_journal"]
    id: str
    body: JournalRow


class TimerState(TypedDict):
    table: Literal["timers"]
    id: str
    body: TimerRow


class RunState(TypedDict):
    table: Literal["runs"]
    id: str
    body: RunRow


StatePayload = (
    SoukState
    | MemberState
    | ThreadState
    | DecisionState
    | QuestionState
    | PendingCallState
    | JournalState
    | TimerState
    | RunState
)


class EventPayload(TypedDict):
    """What every program event's payload holds: souk_sdk.event_dict of an Event."""

    souk: str
    thread: str | None
    at: float
    id: int


class MessagePayload(EventPayload):
    sender: MemberRow
    text: str
    files: list[JSON]
    kind: str
    # A copy in its sender's help thread (help.open_help).
    carried: NotRequired[Carried]


class InvitePayload(EventPayload):
    sender: MemberRow
    invitee: str
    roles: list[str]


class JoinRequestPayload(EventPayload):
    requester: str
    note: str
    roles: list[str]


class JoinedPayload(EventPayload):
    member: MemberRow


class NamedPayload(EventPayload):
    """Tick and Timer."""

    name: str


class AnswerPayload(EventPayload):
    question: str
    member: str | None
    value: object


class InputPayload(EventPayload):
    kind: str
    data: JSON
    files: NotRequired[list[JSON]]


class ToolDonePayload(EventPayload):
    tool: str
    args: JSON
    result: object
    origin: str
    state: str
    cause: NotRequired[int]


class RunFinishedPayload(EventPayload):
    run_id: str
    prompt: str
    driven: NotRequired[JSON]
    text: NotRequired[str]


class RunInterruptedPayload(EventPayload):
    run_id: str
    runtime_ref: object
    reason: str


class EvaluationPayload(TypedDict):
    """A program evaluation and its result, for replay: Engine._decide_program, calls.guard."""

    function: str
    view_version: int
    argument: JSON
    program_sha: str
    result: object


class StoredRecord(TypedDict, total=False):
    """What a program's store() keeps: any object, often a stored Message (souk_sdk.store). The
    host reads these fields where present, assuming this shape (Store.view, views.agent_context)."""

    kind: str
    sender: MemberRow
    files: list[JSON]


class StoredPayload(TypedDict):
    """A program's store() action: Engine._apply_store."""

    event: StoredRecord
    resident: bool
    sealed: list[str]
    key: NotRequired[str]


class OutputPayload(TypedDict):
    """Text the host, the program or the Amin sends members: calls.effect and host notices."""

    text: str
    recipients: list[str]
    origin: NotRequired[str]
    kind: NotRequired[str]
    files: NotRequired[list[JSON]]
    # A failure notice's call (calls.effect).
    call_id: NotRequired[str]
    # The message a run budget refusal answers (Engine.refuse_run).
    run_budget: NotRequired[int]
    driven_run: NotRequired[str]


class RevisionNoticePayload(TypedDict):
    """Engine.schedule, Engine.stage, Engine.cancel_revision, Engine.engage_notice, api."""

    text: str
    recipients: list[str]
    revision: NotRequired[str]
    effective_at: NotRequired[float]
    widens: NotRequired[list[str]]


class ProgramErrorPayload(TypedDict):
    """Engine.program_error, with where it happened."""

    function: str
    program_sha: str | None
    error: str
    event_seq: NotRequired[int]
    index: NotRequired[int]
    action: NotRequired[str]
    blocked_thread: NotRequired[str]
    call_id: NotRequired[str]
    tool: NotRequired[str]
    run_id: NotRequired[str]


class ThreadRepinnedPayload(TypedDict):
    """Engine.follow and Engine.repin."""

    from_revision: str
    to_revision: str
    follow: NotRequired[bool]


class ActionErrorPayload(TypedDict):
    """Engine._apply_decision."""

    event_seq: int
    index: int
    error: str


class FetchedPayload(TypedDict):
    """A program or kit tool's request, never its body: Engine.run_program_tool, Engine.kit_fetch."""

    call_id: str
    tool: str
    method: str | None
    url: str | None
    body_bytes: int
    status: NotRequired[int]
    error: NotRequired[str]


class LogRow(TypedDict):
    """A row of the events table."""

    souk: str
    seq: int
    thread: str | None
    author: str | None
    at: float


class CountedError(ProgramErrorPayload):
    """A ProgramError as its Souk's creator reads it: how many times it happened (views.program_errors)."""

    count: int


class CountedErrorEvent(LogRow):
    kind: Literal["ProgramError"]
    payload: CountedError


class StateEvent(LogRow):
    kind: Literal["State"]
    payload: StatePayload


class MessageEvent(LogRow):
    kind: Literal["Message"]
    payload: MessagePayload


class InviteEvent(LogRow):
    kind: Literal["Invite"]
    payload: InvitePayload


class JoinRequestEvent(LogRow):
    kind: Literal["JoinRequest"]
    payload: JoinRequestPayload


class JoinedEvent(LogRow):
    kind: Literal["Joined", "Left"]
    payload: JoinedPayload


class NamedEvent(LogRow):
    kind: Literal["Tick", "Timer"]
    payload: NamedPayload


class AnswerEvent(LogRow):
    kind: Literal["Answer"]
    payload: AnswerPayload


class InputEvent(LogRow):
    kind: Literal["Input"]
    payload: InputPayload


class ToolDoneEvent(LogRow):
    kind: Literal["ToolDone"]
    payload: ToolDonePayload


class RunFinishedEvent(LogRow):
    kind: Literal["RunFinished"]
    payload: RunFinishedPayload


class RunInterruptedEvent(LogRow):
    kind: Literal["RunInterrupted"]
    payload: RunInterruptedPayload


class EvaluationEvent(LogRow):
    kind: Literal["Evaluation"]
    payload: EvaluationPayload


class StoredEvent(LogRow):
    kind: Literal["Stored"]
    payload: StoredPayload


class OutputEvent(LogRow):
    kind: Literal["Output"]
    payload: OutputPayload


class RevisionNoticeEvent(LogRow):
    kind: Literal["RevisionNotice"]
    payload: RevisionNoticePayload


class ProgramErrorEvent(LogRow):
    kind: Literal["ProgramError"]
    payload: ProgramErrorPayload


class ThreadRepinnedEvent(LogRow):
    kind: Literal["ThreadRepinned"]
    payload: ThreadRepinnedPayload


class ActionErrorEvent(LogRow):
    kind: Literal["ActionError"]
    payload: ActionErrorPayload


class FetchedEvent(LogRow):
    kind: Literal["Fetched"]
    payload: FetchedPayload


class KitPayload(TypedDict):
    """A kit's own fields, which only that kit reads."""


class KitEvent(LogRow):
    """What the chain kit logs (souk_chain)."""

    kind: Literal[
        "ChainTransaction",
        "ChainPending",
        "ChainDeployed",
        "ChainThreadBinding",
        "ChainCommitment",
    ]
    payload: KitPayload


ProgramEvent = (
    MessageEvent
    | InviteEvent
    | JoinRequestEvent
    | JoinedEvent
    | NamedEvent
    | AnswerEvent
    | InputEvent
    | ToolDoneEvent
    | RunFinishedEvent
    | RunInterruptedEvent
)
EventRow = (
    ProgramEvent
    | StateEvent
    | EvaluationEvent
    | StoredEvent
    | OutputEvent
    | RevisionNoticeEvent
    | ProgramErrorEvent
    | ThreadRepinnedEvent
    | ActionErrorEvent
    | FetchedEvent
    | KitEvent
)


class Bond(TypedDict):
    """A credits kit bond as its journal results' deltas fold it (Store.view)."""

    owner: str
    amount: int
    vouch_for: NotRequired[str]


class CreditsDelta(TypedDict, total=False):
    accounts: dict[str, int]
    bonds: dict[str, Bond]


class CreditsResult(TypedDict, total=False):
    """A credits kit tool's journal result, as far as the snapshot reads it."""

    delta: CreditsDelta


class SnapshotThread(TypedDict):
    """A thread as a program's snapshot shows it: members whole, and its done tools' results."""

    id: str
    souk: str
    key: str | None
    program_sha: str
    members: list[MemberRow]
    data: JSON
    flags: list[str]
    records: dict[str, JSON]
    opener: str | None
    created_at: float
    help: NotRequired[str]
    follow: NotRequired[bool]
    carried_seqs: NotRequired[list[int]]
    facts: dict[str, object]
    results: dict[str, list[object]]


class Snapshot(TypedDict):
    """What Store.view gives a program."""

    members: dict[str, MemberRow]
    threads: dict[str, SnapshotThread]
    messages: dict[str, MessagePayload]
    questions: dict[str, QuestionRow]
    resident: list[StoredRecord]
    resident_keys: dict[str, int]
    bonds: dict[str, Bond]
    accounts: dict[str, int]


class Instance(TypedDict):
    """A row of the instances table."""

    id: str
    template: str | None
    name: str
    created_by: str
    created_at: float
    listed: int
    template_version: int | None
    template_sha256: str | None


class Grant(TypedDict):
    """The caller a token names: Auth.authorize."""

    person: str
    id: str
    souks: list[str] | None
    access: str
    session: bool
    expires: float


class OAuthCode(TypedDict):
    """What an authorization code holds until it is spent: oauth.approve, Auth.oauth_code."""

    client_id: str
    client_name: str
    redirect_uri: str
    code_challenge: str
    person: str
    expires: float


class Cron(TypedDict):
    """A SCHEDULES entry as the sandbox returns cron(expr, name)."""

    expr: str
    name: str


class InboxRow(TypedDict):
    """A row of a member's inbox or thread read (views.inbox, views.read): a log row, a
    Thread, a card, a Receipt or a kit's view."""

    # Read-only, so a log row of any kind is one.
    kind: ReadOnly[str]
    thread: ReadOnly[str | None]
    payload: ReadOnly[Mapping[str, object]]
    souk: ReadOnly[NotRequired[str]]
    seq: ReadOnly[NotRequired[int]]
    author: ReadOnly[NotRequired[str | None]]
    at: ReadOnly[NotRequired[float]]
    # Names for the person IDs the row shows (Store.member_names); a log row has none.
    member_names: ReadOnly[NotRequired[object]]


class KitModule(TypedDict, total=False):
    """The entry points a kit's module may define, as Engine._register_kits reads them."""

    # Every kit registers its tools.
    register: "Required[Callable[[Registry], None]]"
    member_view: "Callable[[Engine, str], list[InboxRow]]"
    # What the kit set up for a new Souk, with a notice for its creator where it has one.
    on_create: "Callable[[Engine, dict[str, str]], JSON | None]"
    check: Callable[[str], None]


# engine.py


class FetchOutcome(TypedDict, total=False):
    """How a program or kit tool's request went, before it is logged as Fetched."""

    status: int
    error: str
    # Absent unless a kit's request was refused before it left the host.
    sent: bool


class FetchResponse(TypedDict):
    """What tool_fetch.fetch returns, and a kit's loopback stand-in in its place."""

    status: int
    text: str
    content_type: NotRequired[str]


class AdmitArgs(TypedDict):
    """An admit action's arguments as souk_sdk.admit builds them; others fail as an ActionError."""

    invitee: str
    roles: list[str]
    referred_by: str | None


class SetRolesArgs(TypedDict):
    """souk_sdk.set_roles."""

    member: str
    roles: list[str]


class RunArgs(TypedDict):
    """souk_sdk.run; Engine._valid_run_scope checks all but thread before the run row takes them."""

    prompt: str
    see: list[str]
    tools: list[str]
    thread: NotRequired[str | None]
    files: NotRequired[dict[str, str | FileRef]]
    network: NotRequired[RunNetwork]
    driver: NotRequired[str | None]
    until: NotRequired[float | None]
    model: NotRequired[str]
    harness: NotRequired[str | None]
    effort: NotRequired[str]
    require_attested_e2ee: NotRequired[bool]


class OpenThreadArgs(TypedDict):
    """souk_sdk.open_thread."""

    event: JSON | None
    event_kind: str | None
    members: list[str]
    data: JSON
    key: str | None
    follow: NotRequired[bool]


class PostArgs(TypedDict):
    """souk_sdk.post."""

    thread: str
    text: str
    files: NotRequired[list[FileRef]]
    data: NotRequired[JSON]


class CallArgs(TypedDict):
    """souk_sdk.call."""

    tool: str
    args: JSON
    thread: str | None


class FlagArgs(TypedDict):
    """Thread.set_flag and Thread.clear_flag."""

    thread: str
    name: str


class ClearArgs(TypedDict):
    """Thread.clear."""

    thread: str
    findings: list[str]


class SetTimerArgs(TypedDict):
    """souk_sdk.set_timer."""

    at: float
    name: str
    thread: str | None


class ReviseToolArgs(TypedDict, total=False):
    """The revise tool's arguments, as its schema admits them (tools.builtins)."""

    revision: str
    cancel: bool
    listed: bool
    name: str
    replace: bool
    by: str
    creator: str
    notice: int
    notice_ruled: bool
    changed_files: list[str]
    keys: list[str]
    keys_only: bool
    pending: str


# api.py


class Caller(TypedDict):
    """Who makes a member tool call (Host.call): a Grant, or a person ID the host or a test
    passes, which no token names. Read-only, so a Grant is one."""

    person: ReadOnly[str]
    id: ReadOnly[str | None]
    souks: ReadOnly[list[str] | None]
    access: ReadOnly[str]
    session: ReadOnly[bool]
    expires: ReadOnly[float | None]


class Inviter(Caller):
    """A caller of souk_invite_link or souk_network_invite: where its links point (Host.call)."""

    origin: str


class LeftOut(TypedDict):
    """A workspace file a driver isn't shown, and why (api driven_files)."""

    path: str
    bytes: int
    reason: str


class DrivenTool(TypedDict):
    name: str
    description: str
    parameters: object


class DriveBrief(TypedDict):
    """What souk_drive shows a run's driver."""

    run_id: str
    thread: str
    prompt: str
    until: float | None
    instructions: object
    context: str
    files: dict[str, str]
    left_out: list[LeftOut]
    tools: list[DrivenTool]
    refused_tools: list[str]
    next: str


class DrivenListing(TypedDict):
    """A run waiting for its driver (souk_drive_list)."""

    run_id: str
    thread: str
    prompt: str
    driver: str | None
    until: float | None


class RunEnded(TypedDict):
    run_id: str
    state: str


class Disclosed(TypedDict, total=False):
    """The host's statement of a revision's models and outside hosts (api disclosed)."""

    models: list[str]
    network: list[str]


class Widens(TypedDict, total=False):
    widens: list[str]


class SignedOut(TypedDict):
    signed_out: bool


class TemplateEntry(TypedDict):
    template: str
    summary: str
    roles: list[str]


class Reference(TypedDict):
    module: str
    source: str


class Deleted(TypedDict):
    souk_id: str
    deleted: bool
    note: str


class DeletePending(TypedDict):
    souk_id: str
    approval: str
    note: str


class PublishedTemplate(TypedDict):
    """A published template's record (api publish_template)."""

    name: str
    sha256: str | None
    version: int
    at: float


class LinkPreview(TypedDict):
    """What an invite link shows before it is used (api invite_preview)."""

    souk_id: str | None
    name: str
    roles: list[str]
    expires: float
    guide: str
    operators_reads: str
    companions: NotRequired[list["LinkPreview"]]


class LinkUsed(TypedDict):
    """souk_invite_accept's result (api accept_link)."""

    souk_id: str | None
    name: str
    joined: bool
    roles: list[str]
    answer: str
    companions: NotRequired[list["LinkUsed"]]


class JoinAnswer(TypedDict):
    """souk_join's result."""

    event_id: NotRequired[int]
    admitted: bool
    roles: list[str]
    answer: str


class MySouk(TypedDict):
    """A Souk I'm in, as souk_list shows it."""

    souk_id: str
    name: str
    # The name, with the start of souk_id where another Souk in the list has the same name.
    label: str
    template: str | None
    roles: list[str]
    person: str
    member_name: str


class Invitation(TypedDict):
    """An invitation waiting for my answer, as souk_list shows it."""

    souk_id: str
    name: str
    label: str
    template: str | None
    roles: object
    invited: bool


class EventId(TypedDict):
    event_id: int


class InboxPage(TypedDict):
    rows: list[InboxRow]
    seq: int


class Delivered(TypedDict):
    delivered: bool
    event_id: NotRequired[int]


class DebugGrant(TypedDict):
    """A debug_read grant as its Souk's members read it (souk_debug)."""

    question: object
    approved_by: object
    granted_at: float
    until: object
    live: bool


class DebugGrantResult(TypedDict):
    """What a done debug_read call returned (tools.debug_read)."""

    question: str
    until: float
    # The members whose approval opened it, or "program".
    approved_by: list[str] | str


class DebugRead(TypedDict):
    at: object
    route: object
    query: object


class DebugGrants(TypedDict):
    routing: NotRequired[list[JSON]]
    grants: list[DebugGrant]
    reads: list[DebugRead]
    member_names: NotRequired[object]


class RunOutline(TypedDict):
    """One run's outline for operators, with no member content (api runs_outline)."""

    souk: str
    thread: str
    run: str
    started_at: float
    seconds: float | None
    state: str
    error: str | None
    model: str | None
    steps: list[JSON]


class InviteSent(TypedDict):
    received: bool
    next: str


class OAuthGrant(TypedDict):
    """A tool key given as an OAuth 2.0 grant (api.GRANT), which tool_keys refreshes."""

    token_url: str
    client_id: str
    client_secret: str
    refresh_token: str
    access_token: NotRequired[str]
    expires_at: NotRequired[float]


class MessageFile(TypedDict, total=False):
    """An attachment a member sends (api souk_send's schema): inline base64 or committed upload_id."""

    filename: str
    mime_type: str
    data_base64: str
    upload_id: str
    sha256: str
    size: int


# A member tool's arguments, as Host.call checked them against its schema in api.TOOLS.


class SoukArgs(TypedDict):
    souk_id: str


class TraceExportArgs(SoukArgs, total=False):
    run: str | None
    thread: str | None
    before: str | None
    limit: int | None
    after: int | None
    redact: bool


class RenameArgs(SoukArgs):
    name: str


class AcceptArgs(SoukArgs):
    name: NotRequired[str]


class NotifyArgs(TypedDict):
    email: bool


class KeyRevokeArgs(TypedDict):
    key_id: str


class KeyCreateArgs(TypedDict):
    name: str
    souks: NotRequired[list[str]]
    access: NotRequired[str]
    days: NotRequired[int]


class CreateArgs(TypedDict, total=False):
    template: str
    bundle: dict[str, str]
    name: str
    listed: bool
    revision_notice: int
    manifest: JSON
    config: JSON
    model_keys: dict[str, str]
    tool_keys: dict[str, str | OAuthGrant]


class ReviseArgs(SoukArgs, total=False):
    bundle: dict[str, str]
    config: JSON
    removes: list[str]
    cancel: bool
    listed: bool
    name: str
    engage_notice: bool
    model_keys: dict[str, str]
    tool_keys: dict[str, str | OAuthGrant]


class DiscoverArgs(TypedDict, total=False):
    template: str
    window: str


class JoinArgs(SoukArgs, total=False):
    note: str
    roles: list[str]


class ThreadArgs(SoukArgs):
    thread_id: str


class ProgramArgs(SoukArgs, total=False):
    revision: str
    client: bool


class InboxArgs(SoukArgs, total=False):
    since: int


class SendArgs(SoukArgs):
    text: str
    thread_id: NotRequired[str]
    kind: NotRequired[str]
    files: NotRequired[list[MessageFile]]


class AnswerArgs(SoukArgs):
    question_id: str
    value: object


class FileArgs(SoukArgs):
    message_id: int
    file_index: int


class FileChunkArgs(SoukArgs):
    message_id: int
    file_index: int
    chunk_index: int


class UploadCheckArgs(SoukArgs):
    chunk_hashes: list[str]


class UploadChunkArgs(SoukArgs):
    sha256: str
    data_base64: str


class UploadCommitArgs(SoukArgs):
    filename: str
    mime_type: str
    chunk_hashes: list[str]
    total_size: int
    sha256: str


class InviteArgs(SoukArgs):
    email_or_person: str
    roles: list[str]


class CompanionInvite(TypedDict):
    souk_id: str
    roles: list[str]


class InviteLinkArgs(SoukArgs):
    roles: list[str]
    email: NotRequired[str]
    uses: NotRequired[int]
    days: NotRequired[int]
    also: NotRequired[list[CompanionInvite]]


class LinkRevokeArgs(SoukArgs):
    link_id: str


class InviteAcceptArgs(TypedDict):
    link: str
    only_primary: NotRequired[bool]
    name: NotRequired[str]


class NetworkInviteArgs(TypedDict, total=False):
    email: str
    days: int


class DriveArgs(SoukArgs):
    run_id: str


class DriveCallArgs(DriveArgs):
    tool: str
    args: NotRequired[JSON]


class DriveFinishArgs(DriveArgs):
    transcript: str
    receipt: NotRequired[object]


# calls.py and runs.py


class Ruling(TypedDict):
    """A program's before_tool allow, deny or modify, once the sandbox checked its kind."""

    kind: Literal["allow", "deny", "modify"]
    args: JSON


class ApprovalArgs(TypedDict):
    """approve_by's arguments as souk_sdk.approve_by builds them; calls._request_approval
    checks the members and numbers again."""

    members: list[str]
    options: list[str]
    needed: NotRequired[int]
    weights: NotRequired[dict[str, int]]
    wait: NotRequired[float]
    notice: NotRequired[int]


class Approval(TypedDict):
    kind: Literal["approve_by"]
    args: ApprovalArgs


# What calls.guard decides on a call.
GuardDecision = Ruling | Approval


class CallResult(TypedDict):
    """What a guarded call tells its caller (calls.guarded)."""

    state: str
    call_id: str
    result: NotRequired[object]
    # The program's deny reason, or the host's {"code": ...} for a call it refused.
    reason: NotRequired[object]


class RunRequest(RunRow):
    """A run with the context its Amin reads (views.agent_context): what runs._claim_run gives
    its runner and api's runtime_session takes."""

    context: list[JSON]


class Runner(Protocol):
    """What runs.run_next gives a claimed run to: runtime_runner.RuntimeRunner."""

    def run(
        self,
        request: RunRequest,
        execute: Callable[[object, str, JSON], CallResult],
        /,
    ) -> str | None: ...


class DrivenCalls(TypedDict):
    calls: list[DrivenCall]


class DrivingRow(TypedDict):
    """A driven run's row once one of its calls has taken its place (runs.drive_call)."""

    thread: str
    driven: DrivenCalls


class RuntimeRef(TypedDict):
    """The runtime's run serving a Souk run, as its runner records it (runs.set_run_ref)."""

    run_id: str
    agent_id: str


class RunsArgs(TypedDict, total=False):
    """The runs tool's arguments, as its schema checked them (runs.past_runs)."""

    run: str | None
    thread: str | None
    before: str | None
    limit: int | None
    after: int | None


# auth.py, sandbox.py, host.py, web.py


class MailSender(Protocol):
    """What the host mails through: mail.Sender, mail.FileSender or a test's sender."""

    def send_code(self, to: str, code: str, expires_in_seconds: int) -> None: ...
    def send_notice(self, to: str, text: str) -> None: ...


class SearchQuery(TypedDict, total=False):
    """An operator's search of saved runs or logs, converted from its query string (web)."""

    words: str
    regex: str
    souk: str
    since: float
    until: float
    limit: int


# What json.loads can give: a request body before the code checks it is an object.
JSONValue = JSON | list[object] | str | int | float | bool | None


class SealedRequest(TypedDict):
    """A request sealed to the host, as the connector builds it; sealing.open checks the path
    and authorization are text, and a missing or mistyped field fails that request."""

    path: str
    authorization: NotRequired[str | None]
    body: JSONValue
    sent_at: float


class PrepareRequest(TypedDict):
    """What the host sends a sandbox child to compile a bundle: Sandbox.compiled."""

    bundle: dict[str, str]
    function: str


class EvaluationRequest(PrepareRequest):
    """What the host sends a sandbox child to evaluate a program: Sandbox.evaluate_result."""

    argument: Mapping[str, object]
    snapshot: Mapping[str, object]
    fetched: list[object]
    # Each read the program asked for, with what the host read.
    read: list[list[object]]
    # The prepare child's output for this bundle, which only the child reads.
    compiled: NotRequired[object]
