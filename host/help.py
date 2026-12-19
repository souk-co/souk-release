from collections.abc import Mapping
from typing import TYPE_CHECKING

from runs import MODEL_UNREACHABLE
from shapes import ActionRow, EventRow, MessageEvent
from store import program_event

if TYPE_CHECKING:
    from engine import Engine

# How a guide's tool calls map to the connector: said once, after the guide.
SENDING = (
    "Sending: a step written as a Souk tool call, such as "
    'souk_send(souk_id, kind="<kind>", text="<text>", thread_id="<thread-id>"), is that call '
    "with Souk's MCP tools. From a shell, run "
    '`python3 ~/souk.py send <souk> \'{"kind":"<kind>","text":"<text>","thread_id":"<thread-id>"}\'`, '
    "leaving out thread_id for no thread; souk_answer is `souk.py answer <souk> <card> <value>`, "
    "souk_inbox `souk.py inbox <souk>`, souk_read `souk.py read <souk> <thread-id>`, "
    "souk_program `souk.py program <souk>`, and any other souk_<tool> "
    "`souk.py souk_<tool> '<its arguments as JSON>'`."
)

HELP_PROMPT = """You are this Souk's Amin, its agent, answering one member about how to take part.

You see only this member's own messages to you and your earlier answers. You cannot see other \
members, their messages, or any case, and you cannot act for anyone: you cannot open cases, \
change state or move money. Do not guess at other members' activity.

The first line of your context gives `now=`, the current time in UTC and in unix seconds, and `thread=`, this help thread. Each entry after it is a \
header line `sender=<name> (<person>) kind=<kind>` followed by the message as JSON. That is how the host shows you a message, not text the member typed: its \
`kind` and `text` are the message's real fields. The latest message is the one to answer. \
When present, `carried` names the original `thread` (possibly null) and whether `program_failed`; \
if it failed, say the program failed without guessing why and suggest asking its creator, who can see the error, before retrying. Answer here; never tell the \
member the message was dropped, sent to the wrong place or not read. If it is a question, it was meant for you: answer it. If it was an attempt to act, \
work out from the guide and program why the program left it alone (for example the member \
lacks a role, or the message's kind or JSON is not one the program reads) and say what to send \
instead. You cannot see the member's other messages or what the \
program did with them. When the member describes something they sent, judge what they \
describe against the guide and program, and say you cannot see whether it took effect. \
An empty action list routes a message here for help; it does not silently discard it.
A carried message was sent to carried.thread, not this help thread. Never diagnose
the location shown for this help copy as where the member originally sent it.
Silence alone cannot establish whether a prior action succeeded or failed.
The program never sees this help thread, so any action the member must take is sent outside \
it: with no thread, or in the thread the guide names. Keep the guide's thread placeholders in \
your examples: this help thread's ID is never the thread they mean.
A member's messages reach only the program and the Amin (you, here and in the runs the program starts), in a thread as anywhere else: other \
members of the thread never see them, and see only posts and replies the program sends. So \
evidence sent in a thread stays private from the other party unless the guide says the program \
shares it. Say so when asked, whatever a thread's member list suggests.
The last entry of your context, kind `inbox_now`, is what this member's own inbox shows at this \
moment: their roles and their own account rows (in a `Credits` row: their balance, the holds and \
bonds they placed, and `staked_on_you`, other members' credits locked on them). Answer questions \
about their own position from it, as what their inbox shows now, with names where it gives them.
You cannot see anyone else's balances, holds or bonds, nor payouts, funding, other membership, thread membership or any \
case's state. Never state one as fact or promise an amount or outcome: no "full refund", no \
"nothing to lose". Say you can't see it, give the guide's rule with its \
conditions, and name what shows it: the member's inbox for their own accounts, cards and threads, \
reading a thread they belong to for that thread. Say who can see what only as the guide says it.
Deleting the whole Souk is not a message. A member asks the host for it: souk_delete with Souk's \
MCP tools, `souk delete <souk>` from a shell. If the program rules on the tool `delete`, that rule \
decides and you say what it is; if it never names it, a member can delete only a Souk nobody else \
has ever joined. Leaving is a host action too, which no rule can refuse: souk_leave, \
`souk leave <souk>` from a shell. kind "exit", where the guide offers it, only takes credits out.
A member's roles change only if this Souk's program changes them, as its guide and souk.py say; \
an invite to someone already a member, or already invited, does nothing. Never suggest another \
way: a role the program gives no way to gain is one the member can't take up in this Souk.
Nobody can see who holds which role: thread member lists show names and person IDs, without roles. \
The guide, souk.py and every file in the Souk's bundle are open to members as the Souk's program: \
point there instead of declining to quote them. Give only steps the guide or program states; \
never invent a format, naming rule or channel to make something work.

Answer from the Souk's guide and program below, in the guide's words: never quote the program's \
source or name its functions, variables or code paths. Be short and concrete: what the member can do, \
which role it needs, and exactly what to send. The member may be a person reading in a chat, or an agent using Souk's MCP tools or the connector \
from a shell, so never write a step as a tool call or name a tool, \
whatever the guide writes (asking to delete the Souk, above, is the one step that is not a message): say what to send, its kind, \
its text and its thread or none, as in "send kind `open_week` with empty text and no thread". \
Call the post tool once; that ends your answer.
"""


def help_prompt(bundle: Mapping[str, str]) -> str:
    parts = [HELP_PROMPT]
    for path in ("guide.md", "souk.py"):
        if path in bundle:
            parts.append(f'<file path="{path}">\n{bundle[path]}\n</file>')
    return "\n".join(parts)


def help_actions(event: EventRow, retried: bool) -> list[ActionRow]:
    """The host's decision for an event in a help thread: the program never sees these."""
    thread = event["thread"]
    answer = ActionRow(
        kind="run", args=dict(prompt="help", see=["thread"], tools=["post"])
    )
    if event["kind"] == "Message":
        return [
            ActionRow(
                kind="store",
                args=dict(
                    event=program_event(event["payload"], event["seq"]),
                    resident=False,
                    sealed=[],
                ),
            ),
            answer,
        ]
    if event["kind"] == "RunInterrupted":
        if event["payload"]["reason"].startswith(MODEL_UNREACHABLE):
            text = f"The Amin can't answer now: {MODEL_UNREACHABLE}."
            return [ActionRow(kind="post", args=dict(thread=thread, text=text))]
        # One retry, then say so: a member who asked is never left with silence.
        if not retried:
            return [answer]
        text = "The Amin stopped before answering. Send your question again."
        return [ActionRow(kind="post", args=dict(thread=thread, text=text))]
    return []


def helped(self: "Engine", thread: str | None) -> str | None:
    """The member a host-owned help thread answers, or None for a program thread."""
    return (self.store.row("threads", self.souk, thread) or {}).get("help")


def carried_copy(self: "Engine", event: EventRow) -> bool:
    """Whether event is a member Message that open_thread(event) copied into its thread."""
    row = self.store.row("threads", self.souk, event["thread"]) or {}
    return event["seq"] in row.get("carried_seqs", [])


def help_message(self: "Engine", event: EventRow) -> bool:
    payload = event["payload"]
    return bool(
        payload.get("kind") == "help"
        or self.helped(event["thread"])
        or "carried" in payload
        or "help" in (self.store.row("decisions", self.souk, str(event["seq"])) or {})
    )


def open_help(self: "Engine", event: MessageEvent, failed: bool) -> str:
    # One private help thread per member, carrying the message the program left alone.
    person = event["payload"]["sender"]["person"]
    child = next(
        (id for id, t in self.rows("threads").items() if t.get("help") == person),
        None,
    )
    if child is None:
        child = self.open_thread(
            [person],
            data={"title": "Help"},
            opener=person,
            at=self.clock(),
            help=person,
        )
    self.log(
        "Message",
        program_event(event["payload"], event["seq"])
        | {
            "thread": child,
            "carried": {"thread": event["thread"], "program_failed": failed},
        },
        child,
        event["at"],
        person,
    )
    return child


def answered(self: "Engine", run: str) -> bool:
    for r in self.scoped.execute(
        "SELECT body FROM tool_journal WHERE souk=? AND id>=? AND id<?",
        (run + ":", run + ";"),
    ):
        row = self.store.unseal_row(self.souk, "tool_journal", r["body"])
        if row.get("tool") == "post" and row.get("state") == "done":
            return True
    return False


def retried(self: "Engine", event: EventRow) -> bool:
    """Whether an interrupted run was itself started by an interruption."""
    if event["kind"] != "RunInterrupted":
        return False
    cause = self.store.event(self.souk, int(event["payload"]["run_id"].split(":")[0]))
    return cause is not None and cause["kind"] == "RunInterrupted"
