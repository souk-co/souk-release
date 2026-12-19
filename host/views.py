import base64
from typing import TYPE_CHECKING, cast

from shapes import (
    JSON,
    CountedErrorEvent,
    InboxRow,
    JSONValue,
    RunRow,
)
from store import Store, program_event

if TYPE_CHECKING:
    from engine import Engine

NOT_THREAD_MEMBER = (
    "you aren't in a thread with this ID. The Thread rows in souk_inbox list yours; answer a "
    "card with souk_answer, whatever thread it names"
)


def _attach_member_names(engine: "Engine", rows: list[InboxRow]) -> list[InboxRow]:
    members = engine.store.rows("members", engine.souk)
    return [
        {**row, "member_names": names}
        if (names := engine.store.member_names(engine.souk, row["payload"], members))
        else row
        for row in rows
    ]


def read(self: "Engine", thread: str, member: str) -> list[InboxRow]:
    rows = [e for e in self.inbox(member) if e["thread"] == thread]
    # A card stays readable after its recipient answers it, with only their own answer.
    listed = {r["payload"]["id"] for r in rows if r["kind"] == "Question"}
    rows += [
        InboxRow(
            kind="Question",
            thread=thread,
            payload={k: v for k, v in q.items() if k != "answered_at"}
            | {"answers": {k: v for k, v in q["answers"].items() if k == member}},
        )
        for q in self.rows("questions").values()
        if q["thread"] == thread and member in q["members"] and q["id"] not in listed
    ]
    if member not in (self.store.row("threads", self.souk, thread) or {}).get(
        "members", []
    ):
        # A card or reply can name a thread its reader isn't in. They get what they have.
        if not rows:
            raise PermissionError(NOT_THREAD_MEMBER)
    else:
        revision = self.program(thread)[0]
        for entry in self.rows_with("tool_journal", "thread", thread).values():
            # A denied call shows no result, and its tool may have left the revision.
            fields = (
                ()
                if entry["state"] == "denied"
                else self.definition(revision, entry["tool"]).receipt_fields
            )
            result = entry.get("result")
            if not isinstance(result, dict):
                result = {}
            # A tool's result object, decoded from JSON.
            result = cast(JSON, result)
            rows.append(
                InboxRow(
                    kind="Receipt",
                    thread=thread,
                    payload={
                        "tool": entry["tool"],
                        "state": entry["state"],
                        "origin": entry["origin"],
                        "result": {k: result[k] for k in fields if k in result},
                    },
                )
            )
    return _attach_member_names(self, rows)


def inbox(self: "Engine", member: str, since: int | None = None) -> list[InboxRow]:
    """Since a sequence number, only the events after it; threads, kit views and open cards
    are state and come every time."""
    # A message carried into its sender's help thread is listed once, in that thread.
    carried = {
        id for id, d in self.rows_with("decisions", "help").items() if d.get("help")
    }
    messages: list[InboxRow] = [
        # A file's bytes would otherwise come back on every later read and wait.
        {**e, "payload": program_event(e["payload"], e["seq"])}
        if e["kind"] == "Message"
        # A notice goes to every member; its reader sees only themselves, so it lists nobody.
        else {**e, "payload": {**e["payload"], "recipients": [member]}}
        if e["kind"] == "RevisionNotice"
        else e
        for e in self.store.events(self.souk)
        if (since is None or e["seq"] > since)
        and (
            (
                e["kind"] == "Message"
                and e["payload"]["sender"]["person"] == member
                and not (e["thread"] is None and str(e["seq"]) in carried)
            )
            or (
                (e["kind"] == "Output" or e["kind"] == "RevisionNotice")
                and member in e["payload"]["recipients"]
            )
        )
    ]

    # When the Amin's oldest unfinished run in each thread was started: queued or working.
    working: dict[str, float] = {}
    for run in self.rows("runs").values():
        if run.get("state") in ("queued", "active"):
            tid = run["thread"]
            at_val = run["at"]
            if tid not in working or at_val < working[tid]:
                working[tid] = at_val
    threads = [
        InboxRow(
            kind="Thread",
            thread=t["id"],
            payload={
                "id": t["id"],
                "key": t["key"],
                "members": t["members"],
                "revision": t["program_sha"],
                **({"title": t["data"]["title"]} if "title" in t["data"] else {}),
                **(
                    {"amin_working_since": working[t["id"]]}
                    if t["id"] in working
                    else {}
                ),
            },
        )
        for t in self.rows("threads").values()
        if member in t["members"]
    ]
    kit_views = self.kit_views(member)
    rows = (
        messages
        + [e for e in self.program_errors(member) if since is None or e["seq"] > since]
        + threads
        + kit_views
        + [
            # Co-recipients' answers stay private; only the program sees them all.
            InboxRow(
                kind="Question",
                thread=q["thread"],
                payload={k: v for k, v in q.items() if k != "answered_at"}
                | {"answers": cast(JSON, {})},
            )
            for q in self.rows("questions").values()
            if member in q["members"]
            and member not in q["answers"]
            and not q["expired"]
        ]
    )
    return _attach_member_names(self, rows)


def kit_views(self: "Engine", member: str) -> list[InboxRow]:
    """A member's own rows from the Souk's kits (their credits, say), naming the members
    those rows mention."""
    rows: list[InboxRow] = []
    self.load_kits()
    for module in self.kit_modules[self.program()[0]].values():
        view = module.get("member_view")
        if view:
            rows.extend(view(self, member))
    return _attach_member_names(self, rows)


def program_errors(self: "Engine", member: str) -> list[CountedErrorEvent]:
    owner = self.store.instances().get(self.souk, {}).get("created_by")
    if owner is None:
        owner = next(
            (r.get("created_by") for r in self.rows("souks").values() if "bundle" in r),
            None,
        )
    if member != owner:
        return []
    errors: dict[tuple[str | None, str, str | None, str], CountedErrorEvent] = {}
    for event in self.store.events(self.souk):
        if event["kind"] != "ProgramError":
            continue
        p = event["payload"]
        key = (p["program_sha"], p["function"], p.get("action"), p["error"])
        count = errors.get(key, {}).get("payload", {}).get("count", 0) + 1
        errors[key] = {**event, "payload": {**p, "count": count}}
    return list(errors.values())


def agent_context(self: "Engine", request: RunRow) -> list[JSON]:
    result: list[JSON] = []
    help_members: dict[str | None, str | None] = {
        id: t.get("help") for id, t in self.rows("threads").items()
    }
    members = self.store.rows("members", self.souk)
    log = self.store.events(self.souk)
    # A keyed resident record is replaced by a later one under its key.
    latest: dict[object, int] = {
        e["payload"]["key"]: e["seq"]
        for e in log
        if e["kind"] == "Stored" and "key" in e["payload"]
    }
    for e in log:
        p = e["payload"]
        if e["kind"] == "Stored" and latest.get(p.get("key"), e["seq"]) != e["seq"]:
            continue
        help_member = help_members.get(e["thread"])
        if (
            help_member
            or (e["kind"] == "Stored" and e["payload"]["event"].get("kind") == "help")
        ) and not (
            help_member
            and help_member == request.get("sender")
            and e["thread"] == request["thread"]
        ):
            continue
        if e["kind"] == "Stored" and (
            ("thread" in request["see"] and e["thread"] == request["thread"])
            or ("resident" in request["see"] and e["payload"].get("resident"))
            or (
                "sender" in request["see"]
                and request["sender"]
                # A program's own record may hold any sender; only a member's matches.
                and isinstance(sender := e["payload"]["event"].get("sender"), dict)
                and sender.get("person") == request["sender"]
            )
        ):
            stored = e["payload"]["event"]
            visible = {
                k: v for k, v in stored.items() if k not in e["payload"]["sealed"]
            }
            names = self.store.member_names(self.souk, visible, members)
            if names:
                visible = visible | {"member_names": names}
            result.append(self.resolve_files(visible, request))
        elif (
            e["kind"] == "Output"
            and e["thread"] == request["thread"]
            and self.helped(request["thread"])
            # The host's own refusals are not the Amin's answers.
            and "run_budget" not in e["payload"]
        ):
            result.append(dict(kind="souk_answer", text=e["payload"]["text"]))
    asker = self.helped(request["thread"])
    if asker:
        # The asker's own rows, as their inbox shows them now: nobody else's.
        result.append(
            dict(
                kind="inbox_now",
                member=asker,
                roles=list(members.get(asker, {}).get("roles", ())),
                rows=[
                    {k: v for k, v in row.items() if k != "thread"}
                    for row in self.kit_views(asker)
                ],
            )
        )
    return result


def resolve_files(self: "Engine", event: JSON, request: RunRow) -> JSON:
    if not event.get("files"):
        return event

    def readable(id: object) -> bool:
        e = self.logged(id)
        if e is None:
            return False
        if e["kind"] == "Input":
            return e["payload"].get("kind") == "relay"
        if e["kind"] == "Message":
            return not self.help_message(e) or (
                self.helped(request["thread"])
                == request.get("sender")
                == e["payload"]["sender"]["person"]
            )
        return False

    files: list[JSON] = []
    listed = event["files"]
    # A file entry is a JSON object, whose keys are text.
    for f in cast("list[JSONValue]", listed) if isinstance(listed, list) else ():
        # A copy's entry points at the row that holds the bytes, read only here.
        while isinstance(f, dict) and "message_id" in f and readable(f["message_id"]):
            # readable() found this seq a logged Message or relay Input.
            row = cast(JSON, self.store.event(self.souk, f["message_id"]))
            held = cast("list[JSON]", cast(JSON, row["payload"]).get("files") or [])
            i = f.get("file_index")
            f = held[i] if type(i) is int and 0 <= i < len(held) else None
        if isinstance(f, dict) and "message_id" not in f:
            files.append(f)
    return event | {"files": files}


def attachment(store: Store, souk: str, message_id: object, file_index: object) -> JSON:
    """The attachment a program may read or release, as the message or relay Input holding
    its bytes has it: a carried copy points at the original. Help messages are never the program's."""
    helps = {id for id, t in store.rows("threads", souk).items() if t.get("help")}
    for _ in range(2):
        e = store.event(souk, message_id) if type(message_id) is int else None
        is_relay_input = (
            e is not None
            and e["kind"] == "Input"
            and e["payload"].get("kind") == "relay"
        )
        files = (e or {}).get("payload", {}).get("files") or []
        if (
            e is None
            or not (e["kind"] == "Message" or is_relay_input)
            or e["thread"] in helps
            or e["payload"].get("kind") == "help"
            or type(file_index) is not int
            or not 0 <= file_index < len(files)
        ):
            break
        file = files[file_index]
        if "data_base64" in file or "upload_id" in file:
            return file
        message_id, file_index = file.get("message_id"), file.get("file_index")
    raise ValueError("no attachment of a member's message there")


def attachment_bytes(store: Store, file: JSON, souk: str = "") -> bytes:
    """Decode bytes from either an inline base64 attachment or a committed chunked upload."""
    if "upload_id" in file:
        ram_key = store.ram_key(souk) if souk else None
        return store.blobs.read_bytes(str(file["upload_id"]), ram_key=ram_key)
    if "data_base64" in file and isinstance(file["data_base64"], str):
        return base64.b64decode(file["data_base64"], validate=True)
    raise ValueError("attachment carries neither data_base64 nor upload_id")


def program_read(store: Store, souk: str, request: object) -> object:
    """What a program's s.attachment or s.posts reads: an attachment's bytes as base64, or
    the replies and posts in one thread."""
    # Decoded from the program's output, which the SDK's attachment() and posts() build.
    request = cast("JSONValue", request)
    if isinstance(request, list) and len(request) == 3 and request[0] == "file":
        file = attachment(store, souk, request[1], request[2])
        if "data_base64" in file:
            return file["data_base64"]
        return base64.b64encode(attachment_bytes(store, file, souk)).decode("ascii")
    if not (isinstance(request, list) and len(request) == 2 and request[0] == "posts"):
        raise ValueError("a program reads an attachment or a thread's posts")
    # posts() sends a thread ID or None.
    thread = cast("str | None", request[1])
    if thread is not None and store.rows("threads", souk).get(thread, {}).get("help"):
        raise ValueError("programs do not read help threads")
    by: dict[str | None, str] = {"program": "program", "agent": "amin"}
    return [
        dict(
            id=e["seq"],
            thread=thread,
            at=e["at"],
            text=p["text"],
            to=p["recipients"],
            by=by.get(p.get("origin"), "host"),
            kind=p.get("kind"),
            files=p.get("files", []),
        )
        for e in store.events(souk)
        if e["kind"] == "Output" and e["thread"] == thread
        for p in (e["payload"],)
    ]
