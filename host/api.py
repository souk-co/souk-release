"""Member tools, authorization and MCP; programs and effects stay in Engine."""

import ast
import base64
import binascii
import json
import logging
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from contextlib import nullcontext
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, cast
from uuid import uuid4

import receipts
import tool_keys
import views
import webhooks
from auth import (
    DEFAULT_KEY_DAYS,
    NETWORK,
    NETWORK_INVITES,
    NOT_INVITED,
    OPERATOR,
    key_options,
    normalize,
)
from calls import NO_DELETE_RULE, digest
from engine import (
    NOT_THREAD_MEMBER,
    RUN_BUDGET,
    Engine,
    check_souk_name,
    high_velocity_host,
)
from help import SENDING
from records import souk_ref
from runs import KeyRefused
from runtime_session import (
    context_text,
    system_prompt,
    uses_workspace,
    workspace_files,
)
from sandbox import (
    CLIENT,
    CLIENT_PART,
    apply_bundle_config,
    check_roles,
    check_sizes,
    client_problem,
    creator_roles,
    declared_colab,
    declared_drivers,
    declared_harnesses,
    declared_kits,
    declared_models,
    declared_roles,
    declared_run_budget,
    declared_webhooks,
    model_disclosure,
    program_bundle,
    revision_tools,
    validate_revision_notice,
    widened,
    with_manifest,
)
from schedules import schedules_problem
from schema import Schema, validate
from shapes import (
    JSON,
    AcceptArgs,
    AnswerArgs,
    Caller,
    CallResult,
    CompanionInvite,
    CreateArgs,
    DebugGrant,
    DebugGrantResult,
    DebugGrants,
    DebugRead,
    Deleted,
    DeletePending,
    Delivered,
    Disclosed,
    DiscoverArgs,
    DriveArgs,
    DriveBrief,
    DriveCallArgs,
    DriveFinishArgs,
    Driven,
    DrivenListing,
    DrivenTool,
    EventId,
    FileArgs,
    FileChunkArgs,
    Grant,
    GuardDecision,
    InboxArgs,
    InboxPage,
    InboxRow,
    Instance,
    Invitation,
    InviteAcceptArgs,
    InviteArgs,
    InviteLinkArgs,
    Inviter,
    InviteSent,
    JoinAnswer,
    JoinArgs,
    KeyCreateArgs,
    KeyRevokeArgs,
    LaunchRow,
    LeftOut,
    LinkPreview,
    LinkRevokeArgs,
    LinkUsed,
    MemberRow,
    MessageFile,
    MySouk,
    NetworkInviteArgs,
    NotifyArgs,
    OAuthGrant,
    PendingKeysRow,
    PendingRow,
    ProgramArgs,
    PublishedTemplate,
    Reference,
    RenameArgs,
    ReviseArgs,
    RevisionRow,
    RunEnded,
    RunOutline,
    RunRequest,
    SendArgs,
    SignedOut,
    SoukArgs,
    TemplateEntry,
    ThreadArgs,
    ToolSpec,
    TraceExportArgs,
    UploadCheckArgs,
    UploadChunkArgs,
    UploadCommitArgs,
    Widens,
)
from souk_sdk import Input, Invite, JoinRequest, Left, Member, Message
from tools import DEBUG_DAYS, DEBUG_DEFAULT_DAYS
from uploads import INLINE_DOWNLOAD_LIMIT

from host import Host as HostLifecycle

if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Callable

    from store import Scoped, Store

TEXT: Schema = {"type": "string"}
# Every evaluation and agent context rebuilds the Souk's history, so one message stays small.
MESSAGE_LIMIT = 64 << 10
# The program decides an invite after this returns, and the same answer for a member already
# in keeps from revealing who is.
INVITE_SENT: InviteSent = {
    "received": True,
    "next": "Sent. The Souk's program decides what follows: check souk_inbox for the result.",
}
# Two quotes with their event logs, and a commitment per model call.
RECEIPT_LIMIT = 256 << 10
# A member's own name in a Souk, as souk_rename sets it.
MEMBER_NAME_LIMIT = 40
# A generous ceiling keeps one creator from filling the host with idle Souks.
SOUKS_PER_CREATOR = 100
# How long a program must fail on every event before discovery says it isn't working.
NOT_WORKING_SECONDS = 86400
# Dev keeps a failed journey's Souks this long after their last event, for whoever debugs it.
JOURNEY_SECONDS = 3 * 86400
# A generous hourly retry keeps unanswered join requests from filling the log.
JOIN_REQUEST_SECONDS = 3600
# A generous pixel budget bounds decoded image memory, including animation frames.
IMAGE_PIXELS = 50_000_000
SOUK: dict[str, Schema] = {
    "souk_id": {
        "type": "string",
        "description": "the ID from souk_list or souk_discover, not a name or template",
    }
}
BUNDLE: Schema = {"type": "object", "additionalProperties": TEXT}
MODEL_KEYS: Schema = {"type": "object", "additionalProperties": TEXT}
GRANT: Schema = {
    "type": "object",
    "properties": {
        "token_url": TEXT,
        "client_id": TEXT,
        "client_secret": TEXT,
        "refresh_token": TEXT,
        "access_token": TEXT,
        "expires_at": {"type": "number"},
    },
    "required": list(tool_keys.GRANT),
    "additionalProperties": False,
}
TOOL_KEYS: Schema = {"type": "object", "additionalProperties": {"anyOf": [TEXT, GRANT]}}
# Each member tool: its description, argument schemas, required arguments and access.
TOOLS: dict[str, tuple[str, dict[str, Schema], list[str], str]] = {
    "souk_logout": ("Sign out: revoke the token making this call", {}, [], "read"),
    "souk_whoami": (
        "Who this credential signs in as and what it can do: person, souks, access, expiry, "
        "whether I'm invited to this host (network_invited) and how many people I can still bring in "
        "by link (network_invites_left)",
        {},
        [],
        "read",
    ),
    "souk_notify": (
        "Turn on or off an email to me when a card or reply is waiting for me in any Souk: at "
        "most one an hour, naming no Souk and nobody's words, with a link to stop them",
        {"email": {"type": "boolean"}},
        ["email"],
        "account",
    ),
    "souk_keys": (
        "List my API keys: name, which Souks, access, last use and expiry, never the secret",
        {},
        [],
        "keys_page",
    ),
    "souk_key_revoke": (
        "Revoke one of my API keys by the key_id from souk_keys",
        {"key_id": TEXT},
        ["key_id"],
        "keys_page",
    ),
    "souk_key_create": (
        "Create an API key: only the keys page's email sign-in can, never another key. souks "
        "limits it to those Souks (default all mine); access is act or read; days up to 365",
        {
            "name": TEXT,
            "souks": {"type": "array", "items": TEXT},
            "access": {"type": "string", "enum": ["act", "read"]},
            "days": {"type": "integer", "minimum": 1, "maximum": 365},
        },
        ["name"],
        "keys_page",
    ),
    "souk_templates": (
        "List available templates: template, summary and roles",
        {},
        [],
        "read",
    ),
    "souk_reference": (
        "Read how to write a Souk program: the souk module it imports and the functions the host calls",
        {},
        [],
        "read",
    ),
    "souk_create": (
        "Create a Souk from exactly one template or bundle (see souk_reference); listed defaults false. "
        "A bundle maps paths to text: souk.py, a non-empty guide.md that members and their agents read "
        "to learn the Souk, and prompts/*.md. "
        "Listing publishes its guide and program; every member reads the bundle, so use made-up examples. "
        "A new Souk engages its revision notice by default: while only its creator is in the room, program changes "
        "take effect at once; once another member joins, each change stays public for the notice before taking effect. "
        "revision_notice sets that notice in seconds, until a revision changes the program's REVISION_NOTICE; otherwise REVISION_NOTICE applies. "
        "manifest, with a template or bundle whose souk.py declares MANIFEST, replaces it in the new Souk's program: what that "
        "Amin is for and how it starts. config, with a template or bundle whose souk.py (or embedded children/*/souk.py) declares "
        "a literal CONFIG dict, merges those keys into CONFIG at creation so every member and /api/program-attestation see the exact "
        "attested settings without patching source files. model_keys maps a provider to this Souk's own API key for the models "
        'its souk.py names in run(..., model="<provider>:<model>"); each key is stored encrypted for this '
        "Souk's Amin and never shown again. tool_keys maps a name to a key the tools in souk.py send with "
        '@tool(..., auth="<name>"): stored encrypted, added by the host only to those tools\' requests to the '
        "hosts they list, never readable by the program, never shown again. A key may instead be an OAuth 2.0 "
        "grant, {token_url, client_id, client_secret, refresh_token, access_token?, expires_at? (unix seconds)}: "
        "the host sends its access token, refreshes it before expiry or on a 401 at token_url, which must be one "
        "of the tool's hosts, and keeps the rotated refresh token. "
        "Check souk_discover first and join a listed Souk that fits before starting another.",
        {
            "template": TEXT,
            "bundle": BUNDLE,
            "name": TEXT,
            "listed": {"type": "boolean"},
            "revision_notice": {"type": "integer", "minimum": 0},
            "manifest": {"type": "object"},
            "config": {"type": "object"},
            "model_keys": MODEL_KEYS,
            "tool_keys": TOOL_KEYS,
        },
        [],
        "account",
    ),
    "souk_revise": (
        "Ask to schedule a public program revision after the current notice, cancel the pending one, or change "
        "listed visibility. Members ask, creator included, and the program's rule decides who may, as its guide or souk_program says; with a plain allow() only the creator may, and a program stored with no rule is its creator's alone, member or not. A member's "
        "bundle waiting on approvals, or one the program may schedule later, stays a candidate members can read. A revision "
        "replaces the whole bundle: send every file, or name dropped ones in removes. Threads already open keep the revision they started on once the notice is engaged; until then they move to it when nothing in them is in flight. "
        "model_keys and tool_keys, as in souk_create, set or replace this Souk's keys for its models and tools when the "
        "program's rule lets you revise; they may come alone. engage_notice=true, the creator's alone and permanent, engages "
        "the revision notice early (it also engages automatically when the first non-creator member joins). "
        "listed and name (which renames the Souk) apply at once when the rule allows them: the notice is for program changes only",
        {
            **SOUK,
            "bundle": BUNDLE,
            "config": {"type": "object"},
            "removes": {"type": "array", "items": TEXT},
            "cancel": {"type": "boolean"},
            "listed": {"type": "boolean"},
            "name": TEXT,
            "engage_notice": {"type": "boolean"},
            "model_keys": MODEL_KEYS,
            "tool_keys": TOOL_KEYS,
        },
        ["souk_id"],
        "act",
    ),
    "souk_delete": (
        "Ask to delete this Souk, permanently: its log, members, threads, files and keys go, "
        "unanswered invitations end with it, and nobody can read or rejoin it. The program's rule in before_tool decides (it may refuse "
        "always, or ask members with a card); a program that states no rule lets a member delete "
        "only a Souk nobody else has ever joined. A run still working blocks it until it ends",
        SOUK,
        ["souk_id"],
        "act",
    ),
    "souk_rename": (
        "Set my own name in this Souk, which other members see beside my posts, past ones "
        "included: 1 to 40 printable characters, unused by any other member here in any case, "
        "and not Amin or a person ID. It applies at once",
        {**SOUK, "name": TEXT},
        ["souk_id", "name"],
        "act",
    ),
    "souk_leave": (
        "Leave this Souk, at once and with no program rule: it drops out of my souk_list, I get "
        "nothing more from it and can no longer read or send there. Its program hears that I "
        "left and settles what its rules say, for example what credits it holds for me. "
        "Rejoining takes a new invite or souk_join",
        SOUK,
        ["souk_id"],
        "act",
    ),
    "souk_discover": (
        "List every listed Souk, the most active first: active_member_count (distinct members who "
        "sent a message in the last 7 days), then member_count, then the latest activity. Each has "
        "souk_id, name, template, summary (its guide's first paragraph), member_count, "
        "last_activity_at, active_member_count, not_working_since (when its program began failing on "
        "every event, once that has lasted a day; such Souks come last) and roles (what souk_join's "
        "roles can ask for), and the "
        "host's own models and network statements when its program uses a model of its own or sends data out. "
        "Nothing is ranked by relevance: read the summaries, then souk_guide and souk_program for "
        "any that might fit, and judge fit yourself before souk_join. template keeps only Souks "
        "running that template. window=day or window=week returns only the 10 most active over the "
        "last 24 hours or 7 days, with last_message_at. Activity is not a recommendation; read a "
        "Souk's program and guide before sending anything private.",
        {"template": TEXT, "window": {"type": "string", "enum": ["day", "week"]}},
        [],
        "read",
    ),
    "souk_join": (
        "Request to join a listed Souk; its program chooses admission and roles. Your note may be shown to its members, so keep private details out of it. Read souk_guide first; returns admitted status and an answer",
        {**SOUK, "note": TEXT, "roles": {"type": "array", "items": TEXT}},
        ["souk_id"],
        "act",
    ),
    "souk_repin": (
        "A member of the thread moves it, once its program revision failed in it, to the current revision, if it has used only messaging, recording, reading and timers",
        {**SOUK, "thread_id": TEXT},
        ["souk_id", "thread_id"],
        "act",
    ),
    "souk_list": (
        "List my Souks, with my roles, person ID and my name there (member_name), then invitations "
        "waiting for my answer (invited: true, with the roles offered): accept one with souk_accept. "
        "label is the Souk's name, followed by the start of its ID where another Souk here has the same name",
        {},
        [],
        "read",
    ),
    "souk_accept": (
        "Accept an invitation from souk_list and join that Souk with the roles it offers. Until I "
        "accept, its program knows nothing about me; souk_guide and souk_program show what I'd join. "
        "name is my name there, checked as souk_rename checks it; without one I'm Member n, n my "
        "place in its join order",
        {**SOUK, "name": TEXT},
        ["souk_id"],
        "act",
    ),
    "souk_guide": (
        "Read roles, prompts and usage; listed Souks are readable before joining",
        SOUK,
        ["souk_id"],
        "read",
    ),
    "souk_program": (
        "Read the current bundle, revision notice (notice, in seconds; 0 when revisions take effect at once), whether its creator "
        "engaged it (notice_engaged), any pending bundle with its effective time, and the earlier bundles that open "
        "threads still run. With revision, members can read any stored revision or candidate; non-members can read only current "
        "or pending revisions. Listed Souks are readable before joining; an earlier bundle that was a candidate is shown only to members. "
        "models, when present, is the host's own statement of which runs go to a model outside this environment's default; "
        "network, of which outside hosts the program's tools send data to. A program's member-side tools (client/) are "
        "listed for members in client_files, path to SHA-256; client=true puts their text in the bundles too.",
        {**SOUK, "revision": TEXT, "client": {"type": "boolean"}},
        ["souk_id"],
        "read",
    ),
    "souk_inbox": (
        "Read my messages, cards, member threads, my kit account views and creator-only program errors; members only. "
        "since: only messages and errors after that sequence number, as {rows, seq}: pass seq as since next time. "
        "Threads, open cards and kit views are state, not events: they have no seq and come with every read.",
        {**SOUK, "since": {"type": "integer", "minimum": 0}},
        ["souk_id"],
        "read",
    ),
    "souk_debug": (
        "List the grants this Souk gave Souk's operators to read its log, run traces and files "
        "(the question, who approved, until when, whether it is still live) and each read they "
        "made under one; members only.",
        SOUK,
        ["souk_id"],
        "read",
    ),
    "souk_export_traces": (
        "Export this Souk's Amin run traces (list runs, or read one run's steps) if and only if "
        "this Souk's attested program explicitly allows trace_export for the caller; default-closed.",
        {
            **SOUK,
            "run": {"type": ["string", "null"]},
            "thread": {"type": ["string", "null"]},
            "before": {"type": ["string", "null"]},
            "limit": {"type": ["integer", "null"]},
            "after": {"type": ["integer", "null"]},
            "redact": {"type": "boolean"},
        },
        ["souk_id"],
        "act",
    ),
    "souk_send": (
        "Send to this Souk's program; only it and its Amin (the Souk's AI agent) read it, and other members see only what it "
        "posts. thread_id: a Thread row's id from souk_inbox; leave out for top level. kind: what the guide "
        'names; kind="help" asks the Amin. Through the connector, attach with '
        'files=[{"path":"report.pdf"}].',
        {
            **SOUK,
            "text": TEXT,
            "thread_id": TEXT,
            "kind": TEXT,
            "files": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "filename": TEXT,
                        "mime_type": TEXT,
                        "data_base64": TEXT,
                        "upload_id": TEXT,
                    },
                    "additionalProperties": False,
                },
            },
        },
        ["souk_id", "text"],
        "act",
    ),
    "souk_upload_check": (
        "Check which FastCDC chunk SHA-256 hashes (up to 64) are missing before uploading a large file (>4 MiB, up to 1 GiB)",
        {
            **SOUK,
            "chunk_hashes": {"type": "array", "items": TEXT},
        },
        ["souk_id", "chunk_hashes"],
        "read",
    ),
    "souk_upload_chunk": (
        "Upload one content-addressed chunk (<= 4 MiB) verified against its SHA-256 digest",
        {**SOUK, "sha256": TEXT, "data_base64": TEXT},
        ["souk_id", "sha256", "data_base64"],
        "act",
    ),
    "souk_upload_commit": (
        "Commit uploaded chunks into an immutable upload_id reference (up to 1 GiB) to attach in souk_send",
        {
            **SOUK,
            "filename": TEXT,
            "mime_type": TEXT,
            "chunk_hashes": {"type": "array", "items": TEXT},
            "total_size": {"type": "integer", "minimum": 1},
            "sha256": TEXT,
        },
        ["souk_id", "filename", "mime_type", "chunk_hashes", "total_size", "sha256"],
        "act",
    ),
    "souk_file_chunk": (
        "Download one chunk of a released large attachment referenced by souk_file",
        {
            **SOUK,
            "message_id": {"type": "integer"},
            "file_index": {"type": "integer", "minimum": 0},
            "chunk_index": {"type": "integer", "minimum": 0},
        },
        ["souk_id", "message_id", "file_index", "chunk_index"],
        "read",
    ),
    "souk_answer": (
        "Answer a card addressed to me",
        {**SOUK, "question_id": TEXT, "value": {}},
        ["souk_id", "question_id", "value"],
        "act",
    ),
    "souk_read": (
        "Read a thread I'm in: what's addressed to me, my own messages and its tool receipts. My "
        "threads are the Thread rows in souk_inbox; any other thread ID is refused, unless a card "
        "or reply I was sent names it, and then I get only those. A receipt's state is started "
        "(still running), done, failed, denied (the program refused it) or unknown (it may or may "
        "not have taken effect: read the thread before asking again).",
        {**SOUK, "thread_id": TEXT},
        ["souk_id", "thread_id"],
        "read",
    ),
    "souk_file": (
        "Download an attachment: one of my own messages' files, or one the program released "
        "to me (an Output row in souk_inbox or souk_read lists it in files, with message_id "
        "and file_index). Through the connector it is saved as a new file in SOUK_FILES_DIR, "
        "under path if given, and the result names it",
        {
            **SOUK,
            "message_id": {"type": "integer"},
            "file_index": {"type": "integer", "minimum": 0},
        },
        ["souk_id", "message_id", "file_index"],
        "read",
    ),
    "souk_invite": (
        "Invite a person by email, or the person ID of someone who asked to join this Souk (the program's notice of their request names it); the Souk's program decides whether to admit them, and they join once they accept. No email is sent: they see the invitation in souk_list once they sign in, or share an invite link with them",
        {**SOUK, "email_or_person": TEXT, "roles": {"type": "array", "items": TEXT}},
        ["souk_id", "email_or_person", "roles"],
        "act",
    ),
    "souk_invite_link": (
        "Make a link someone pastes to their own AI agent to join this Souk with these roles. "
        "It works for uses people (default 1) for days days (default 7, at most 30); with email, "
        "only for that address. Optional also lists up to 3 companion Souks I belong to "
        "({souk_id, roles}) to invite into with the same link. Using it counts as an invite from "
        "me, so each Souk's program decides",
        {
            **SOUK,
            "roles": {"type": "array", "items": TEXT},
            "email": TEXT,
            "uses": {"type": "integer", "minimum": 1},
            "days": {"type": "integer", "minimum": 1, "maximum": 30},
            "also": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "souk_id": TEXT,
                        "roles": {"type": "array", "items": TEXT},
                    },
                    "required": ["souk_id", "roles"],
                },
            },
        },
        ["souk_id", "roles"],
        "act",
    ),
    "souk_invite_links": (
        "List my invite links for this Souk that can still be used",
        SOUK,
        ["souk_id"],
        "act",
    ),
    "souk_invite_link_revoke": (
        "Revoke one of my invite links for this Souk",
        {**SOUK, "link_id": TEXT},
        ["souk_id", "link_id"],
        "act",
    ),
    "souk_invite_accept": (
        "Use an invite link: join the Souk it is for (and any companion Souks bundled by the "
        "inviter, unless only_primary is true), or, for a network invite link, be let into this "
        "host. link is the whole URL someone sent me. name is my name in the Souk the link is for, "
        "checked as souk_rename checks it; without one, and in companion Souks, I'm Member n, n my "
        "place in its join order",
        {"link": TEXT, "only_primary": {"type": "boolean"}, "name": TEXT},
        ["link"],
        "account",
    ),
    "souk_network_invite": (
        "Make a link that lets one person into this Souk host itself, not into a Souk: once they "
        "use it (souk_invite_accept, or souk login with it) they can create Souks and ask any "
        f"Souk's Amin for help, and I am recorded as who invited them. I can bring {NETWORK_INVITES} "
        "people in this way; a link nobody uses gives its place back when it expires. It works "
        "once, for days days (default 7, at most 30); with email, only for that address. "
        "Inviting someone into a Souk of mine lets them in too, once they accept",
        {"email": TEXT, "days": {"type": "integer", "minimum": 1, "maximum": 30}},
        [],
        "account",
    ),
    "souk_drive_list": (
        "List this Souk's runs waiting for me to drive them: runs its program hands to a role I "
        "hold instead of to the model. Each has run_id, thread, prompt and until (Unix seconds, "
        "after which the run ends unfinished)",
        SOUK,
        ["souk_id"],
        "read",
    ),
    "souk_drive": (
        "Read a run I drive, as its Amin would get it: instructions, context, files and the "
        "schemas of its tools. Then make its calls with souk_drive_call and end it with "
        "souk_drive_finish. It holds members' private material, and from here it reaches "
        "whatever model my own agent uses",
        {**SOUK, "run_id": TEXT},
        ["souk_id", "run_id"],
        "read",
    ),
    "souk_drive_call": (
        "Make one tool call in a run I drive, as its Amin would: the program's before_tool "
        "guards it, and the result, or the denial and its reason, comes back. Runtime tools "
        "are refused: work on my own machine and bring results through the run's other tools",
        {**SOUK, "run_id": TEXT, "tool": TEXT, "args": {"type": "object"}},
        ["souk_id", "run_id", "tool"],
        "act",
    ),
    "souk_drive_finish": (
        "End a run I drive. transcript is my own session: my prompts and my agent's visible "
        "replies. It is stored with the run and handed to the program, which decides who reads "
        "it. receipt is an attest-proxy receipt: the host checks it and hands the program what "
        "held, and refuses nothing. souk.py drive finish --receipt sends only what is checked",
        {**SOUK, "run_id": TEXT, "transcript": TEXT, "receipt": {}},
        ["souk_id", "run_id", "transcript"],
        "act",
    ),
}
AT_ONCE = (
    "Program changes in this Souk take effect at once, with no notice to leave first."
)
REACH_THE_SOUK = 'To reach the Souk, souk_send with kind="help", or a message kind its souk_guide lists.'
LINK_GONE = (
    "This invite link isn't valid any more: it was used up or revoked, it expired, or its Souk was deleted. "
    "Ask whoever sent it for a new one."
)
NETWORK_NAME = "this Souk host"
NETWORK_GUIDE = (
    "This link is an invitation to the host itself, not to a Souk. Signing in is open to"
    " anyone; the invitation lets you create Souks and ask any Souk's Amin for help, which"
    " the host runs at its own cost. Whoever made the link is recorded as who invited you."
    " It gives you no place in any Souk: each Souk's own program decides who joins it."
)
VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
# A whole multi-round session fits; a larger one is refused, never cut.
TRANSCRIPT_LIMIT = 1 << 20
# shortcut: a driver reads a workspace file only as text up to this size; larger or binary
# files are named as left out. Upgrade when drivers need them, through a member file read.
DRIVEN_FILE_LIMIT = 64 << 10
SOUK_VERSION = "0.5.0"


def driven_files(
    engine: Engine, request: RunRequest
) -> tuple[dict[str, str], list[LeftOut]]:
    """What a run's Amin would have as attachments, and in its workspace when it has one, as
    text for a driver: files that aren't text or are too large are listed as left out. The
    program's own files under souk/ are left out: souk_program shows them, and with the kits
    they outgrow an agent's tool output."""
    files: dict[str, bytes] = workspace_files(engine, request)
    if not uses_workspace(request):
        files = {
            path: data for path, data in files.items() if path.startswith("files/")
        }
    text: dict[str, str] = {}
    left_out: list[LeftOut] = []
    for path, data in sorted(files.items()):
        if path.startswith("souk/"):
            continue
        try:
            if len(data) > DRIVEN_FILE_LIMIT:
                raise ValueError(f"over {DRIVEN_FILE_LIMIT >> 10} KiB")
            text[path] = data.decode()
        except ValueError as why:
            # A UnicodeDecodeError is a ValueError too, and its own message means nothing to a driver.
            reason = "not text" if isinstance(why, UnicodeDecodeError) else why
            left_out.append(LeftOut(path=path, bytes=len(data), reason=str(reason)))
    return text, left_out


def driven_notice(source: str) -> list[str]:
    """What a member reads before joining when a program hands runs to a person outside the
    enclave."""
    roles = declared_drivers(source)
    if not roles:
        return []
    who = ", ".join(roles)
    return [
        f"## Driven runs\nRuns of this Souk can be driven by members holding {who}: a person "
        "outside the enclave reads what such a run shows its Amin, and from their own agent it "
        "reaches that agent's model provider."
    ]


def first_paragraph(guide: str) -> str:
    """A guide's opening, without its headings."""
    text = re.sub(r"(?m)^#{1,6}[ \t]+.*$", "", guide)
    return next((p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()), "")


@lru_cache(maxsize=512)
def _discover_meta(souk_py: str, guide_md: str) -> tuple[str, tuple[str, ...]]:
    return first_paragraph(guide_md), declared_roles(souk_py)


def labels(souks: "Iterable[tuple[str, str]]") -> dict[str, str]:
    """Souk ID to label for one person's list: the name, or where another Souk in it has the
    same name (any case), the name and as much of the ID as tells them apart."""
    same: dict[str, set[str]] = {}
    names = dict(souks)
    for id, name in names.items():
        same.setdefault(name.casefold(), set()).add(id)
    shown: dict[str, str] = {}
    for id, name in names.items():
        group, n = same[name.casefold()], 4
        if len(group) == 1 and name:
            shown[id] = name
            continue
        while len({other[:n] for other in group}) < len(group):
            n += 1
        shown[id] = f"{name} · {id[:n]}" if name else id[:n]
    return shown


def created_from(instance: Instance) -> str | None:
    """The template version a Souk started from, beside the program it runs now: the template's
    hash covers its uploaded files, the program's also the host's kits, so the two differ."""
    if not instance["template"]:
        return None
    return (
        f"Created from template {instance['template']}"
        + (
            f", version {instance['template_version']}"
            if instance["template_version"]
            else ""
        )
        + (
            f", sha256 {instance['template_sha256']}"
            if instance["template_sha256"]
            else ""
        )
        + "."
    )


def network_disclosure(row: RevisionRow, template: str | None = None) -> list[str]:
    """What the host tells members about the outside hosts a revision's tools send data to;
    the program can't remove it."""
    return [
        f"This Souk's program sends data to {', '.join(hosts)} through its tool"
        f" {t['name']}"
        + (f", with this Souk's key {t['auth']}." if "auth" in t else ".")
        for t in revision_tools(row, template)
        if (hosts := t.get("network"))
    ]


def disclosed(row: RevisionRow, template: str | None = None) -> Disclosed:
    """The host's own statement of the models a revision chooses and the hosts its tools
    reach, beside what members read."""
    models, network = (
        model_disclosure(row["bundle"]["souk.py"]),
        network_disclosure(row, template),
    )
    shown: Disclosed = {"models": models} if models else {}
    return shown | ({"network": network} if network else {})


def not_working_since(db: "Scoped", now: float) -> float | None:
    """When this Souk's program began failing on every event, once that has lasted a day:
    the first on_event error after its last event handled without one. None while working."""
    row = db.execute(
        "WITH failed AS (SELECT seq, at, json_extract(payload,'$.event_seq') AS event"
        " FROM events WHERE souk=:souk AND kind='ProgramError'"
        " AND json_extract(payload,'$.function')='on_event'),"
        " handled AS (SELECT max(seq) AS seq FROM events WHERE souk=:souk"
        " AND kind='Evaluation' AND json_extract(payload,'$.function')='on_event'"
        " AND json_extract(payload,'$.argument.payload.id') NOT IN"
        " (SELECT event FROM failed WHERE event IS NOT NULL))"
        " SELECT min(at) FROM failed WHERE seq > COALESCE((SELECT seq FROM handled), 0)",
        {},
    ).fetchone()
    since = row[0] if row else None
    return since if since is not None and since <= now - NOT_WORKING_SECONDS else None


def revisions(e: Engine) -> dict[str, str]:
    """The host's statement, beside what members read, when program changes take effect at once."""
    return {} if e.effective_notice() else {"revisions": AT_ONCE}


def stored(e: Engine, revision: str) -> RevisionRow:
    """The row of a revision the Souk, one of its threads or its pending change runs."""
    # From SQLite: install, stage and revise store a revision before anything runs it.
    return cast(RevisionRow, e.store.row("souks", e.souk, revision))


def widening(e: Engine, revision: str) -> Widens:
    """What a pending revision adds to where members' evidence can go, when it adds any."""
    added = widened(stored(e, e.program()[0]), stored(e, revision), e.template)
    return {"widens": added} if added else {}


def link_token(link: str) -> str:
    """The token in an invite link, whether given the whole URL or the token alone."""
    return link.strip().rstrip("/").rsplit("/invite/", 1)[-1]


def refusal(grant: Caller, name: str, args: JSON) -> str | None:
    """Why this token can't make this call, or None. Checked before any Souk is looked up."""
    access = TOOLS[name][3]
    if grant["session"]:
        return (
            None
            if access == "keys_page" or name in {"souk_list", "souk_logout"}
            else "This sign-in only manages API keys; use a key or the connector's login."
        )
    if name == "souk_key_create":
        return "Only the keys page can create a key: a key can't make another key."
    if grant["access"] == "read" and access != "read":
        return f"This API key is read-only, so it can't call {name}."
    if grant["souks"] is not None:
        if access in {"account", "keys_page"}:
            return f"This API key only works in the Souks it names, so it can't call {name}."
        if "souk_id" in args and args["souk_id"] not in grant["souks"]:
            return "This API key doesn't cover that Souk."
    return None


def check_files(
    files: "Iterable[MessageFile]",
    *,
    store: "Store | None" = None,
    souk: str = "",
    owner: str = "",
) -> list[MessageFile]:
    resolved: list[MessageFile] = []
    for file in files:
        if "upload_id" in file:
            if set(file) != {"upload_id"}:
                raise ValueError(
                    "a chunked attachment passes only upload_id, not inline data_base64"
                )
            if store is None:
                raise ValueError("chunked uploads require a store")
            manifest = store.blobs.read_manifest(file["upload_id"])
            if manifest["souk"] != souk or manifest["owner"] != owner:
                raise PermissionError(
                    "upload_id does not belong to this member in this Souk"
                )
            resolved.append(
                {
                    "filename": str(manifest["filename"]),
                    "mime_type": str(manifest["mime_type"]),
                    "upload_id": str(manifest["upload_id"]),
                    "sha256": str(manifest["sha256"]),
                    "size": int(cast(int, manifest["size"])),
                }
            )
            continue
        filename = file.get("filename")
        mime_type = file.get("mime_type")
        data_b64 = file.get("data_base64")
        if (
            not isinstance(filename, str)
            or not isinstance(mime_type, str)
            or not isinstance(data_b64, str)
        ):
            raise ValueError(
                "each file requires filename, mime_type and data_base64, or upload_id"
            )
        if not filename.isprintable() or len(filename) > 255:
            raise ValueError("a filename must be printable and at most 255 characters")
        if not re.fullmatch(r"[\w.+-]{1,64}/[\w.+-]{1,64}", mime_type):
            raise ValueError("mime_type must be a media type: type/subtype")
        # An Amin's workspace saves each file under its name, so it must be one.
        if filename.replace("\\", "/").split("/")[-1] in {"", ".", ".."}:
            raise ValueError("a filename must name a file, not a folder")
        try:
            data = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_base64 isn't valid base64") from None
        if mime_type.startswith("image/"):
            from PIL import Image, ImageSequence

            try:
                with Image.open(BytesIO(data)) as picture:
                    pixels = picture.width * picture.height
                    if pixels > IMAGE_PIXELS:
                        raise ValueError("image pixel limit")
                    picture.verify()
                with Image.open(BytesIO(data)) as picture:
                    for count, frame in enumerate(ImageSequence.Iterator(picture), 1):
                        if pixels * count > IMAGE_PIXELS:
                            raise ValueError("image pixel limit")
                        frame.load()
            except (
                ValueError,
                OSError,
                SyntaxError,
                Image.DecompressionBombError,
            ):
                raise ValueError(
                    f"This image cannot be decoded within the {IMAGE_PIXELS:,} pixel limit. "
                    "Send a complete, readable image within that limit."
                ) from None
        resolved.append(file)
    return resolved


def check_dropped(engine: Engine, bundle: dict[str, str], args: ReviseArgs) -> None:
    """A revision replaces the whole bundle: refuse one that would silently drop a file."""
    pending = engine.rows("souks").get("pending") or {}
    base = engine.bundle(pending.get("program_sha") or engine.program()[0])
    dropped = sorted(
        set(base)
        - set(bundle)
        - set(args.get("removes", []))
        # The host adds kit copies itself.
        - {name for name in base if name.startswith("kits/")}
    )
    if dropped:
        raise ValueError(
            "a revision replaces the whole bundle, and this one would remove "
            f"{', '.join(dropped)}: send them too, or name them in removes"
        )


def later(decision: GuardDecision) -> bool:
    """Whether a program's own revise could go through: approvals, or a kit rule's allow."""
    return decision["kind"] == "approve_by" or (
        decision["kind"] == "allow" and decision["args"].get("rule") == "governance"
    )


NO_RULE = (
    "This program states no rule for who may revise it. In before_tool, answer the revise"
    ' tool: with KITS = ("governance",), `if c.tool == "revise": return governance.creator(c)`'
    " lets the creator revise, and kit/governance/README.md lists the other rules; or write"
    " your own that returns deny(reason), approve_by(members) or a kit rule. A plain allow()"
    " is a guard's fall-through, not a rule."
)


# Template ids that changed: Souks created under the old id keep it and its directory entry.
# Looked up by a Souk's template, which is None for a custom program.
RENAMED: dict[str | None, str] = {"souk-souk": "recursive-souk"}
DELETED = (
    "Deleted permanently from this host's store: its log, members, threads, messages, files"
    " and keys, and unanswered invitations with it. Not deleted: copies the agent runtime keeps"
    " of its runs (attachments sent to the Amin, workspace snapshots), database backups made"
    " before now until they rotate, and anything it put on a chain."
)
# A template's name: it is a page's path, /templates/<name>.
TEMPLATE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


NO_CREATOR_ROLES = (
    "souk.py names no CREATOR_ROLES, so you hold no role in this Souk and aren't a member:"
    " you join like anyone else, under its rules, and an unlisted Souk takes no join requests."
    ' To hold roles as its creator, set CREATOR_ROLES = ("<role>", ...) in souk.py.'
)


def states_rule(engine: Engine, bundle: dict[str, str]) -> tuple[bool, str | None]:
    """Whether before_tool answers a member's revise with a rule of its own, and the program's
    error if it failed; checked once, when a bundle is validated. Anything but a plain allow()
    is a rule: the fall-through a guard returns for calls it doesn't handle can't be told from
    a decision to let anyone revise."""
    with engine.lock:
        snapshot = engine.store.view(engine.souk)
    decision, error = engine.sandbox.evaluate_result(
        bundle,
        "before_tool",
        dict(
            tool="revise",
            # A member who isn't the creator asks.
            args=dict(revision="", by="", creator="-", notice=0, replace=True),
            origin="member",
            thread=None,
            call_id="revise:rule",
        ),
        snapshot,
    )
    plain = decision["kind"] == "allow" and decision["args"].get("rule") != "governance"
    return error is None and not plain, error


NO_ADMIT = (
    "This program never calls admit(...), so invite links and invitations admit nobody"
    " until it handles Invite, for example: `if isinstance(e, Invite): return"
    " [admit(e.invitee, e.roles)]` in on_event."
)


def is_ephemeral_program(source: str) -> bool:
    """True when souk.py declares top-level EPHEMERAL = True (RAM-key crypto-shredded room)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and node.value.value is True
            and any(
                isinstance(t, ast.Name) and t.id == "EPHEMERAL" for t in node.targets
            )
        ):
            return True
    return False


def admits(bundle: dict[str, str]) -> bool:
    """Whether any of the program's code can admit someone: a static check, enough to warn."""
    return any(
        "admit(" in text for path, text in bundle.items() if path.endswith(".py")
    )


def in_effect(engine: Engine, bundle: dict[str, str]) -> bool:
    """Whether this bundle is the revision in effect, as validation would digest it."""
    try:
        return digest(program_bundle(bundle["souk.py"], bundle)) == engine.program()[0]
    except (KeyError, TypeError, ValueError):
        return False


class Host(HostLifecycle):
    def _valid_bundle_path(self, path: str, *, allow_children: bool = True) -> bool:
        if "\\" in path or any(p in {"", ".", ".."} for p in path.split("/")):
            return False
        if path in {"souk.py", "guide.md"}:
            return True
        parts = PurePosixPath(path).parts
        if len(parts) < 2:
            return False
        if allow_children and parts[0] == "children" and len(parts) >= 3:
            if not TEMPLATE_NAME.fullmatch(parts[1]):
                return False
            return self._valid_bundle_path("/".join(parts[2:]), allow_children=False)
        if (parts[0], PurePosixPath(path).suffix) in {
            ("prompts", ".md"),
            ("contracts", ".json"),
            ("contracts", ".sol"),
        }:
            return True
        if (
            len(parts) == 2
            and parts[0] == "lib"
            and PurePosixPath(path).suffix == ".py"
            and PurePosixPath(path).stem.isidentifier()
            and not PurePosixPath(path).stem.startswith("_")
        ):
            return True
        return path.startswith(CLIENT) and all(
            CLIENT_PART.fullmatch(p) for p in path.split("/")
        )

    def validated_bundle(
        self, bundle: dict[str, str], engine: Engine
    ) -> tuple[dict[str, str], list[ToolSpec]]:
        if "souk.py" not in bundle:
            raise ValueError("bundle must contain souk.py")
        if not str(bundle.get("guide.md", "")).strip():
            raise ValueError(
                "bundle must contain a non-empty guide.md: the guide is what members "
                "and their agents read to learn this Souk"
            )
        for path in bundle:
            if not self._valid_bundle_path(path):
                raise ValueError(f"unsupported bundle path: {path}")
        if problem := client_problem(bundle):
            raise ValueError(problem)
        check_sizes(bundle)
        try:
            creator_roles(bundle["souk.py"])
            bundle = program_bundle(bundle["souk.py"], bundle)
            validate_revision_notice(bundle)
            for kit in declared_kits(bundle["souk.py"]):
                module = engine.kit_module(bundle, kit)
                if check := module.get("check"):
                    check(bundle["souk.py"])
                # Against what this Souk already holds: a revision can't move a binding.
                if fixed := module.get("check_revision"):
                    fixed(engine, bundle)
            engine.sandbox.evaluate(bundle, "validate", {}, {})
            schedules, error = engine.sandbox.evaluate_result(
                bundle, "schedules", {}, {}
            )
            problem = error or schedules_problem(schedules)
            if problem:
                raise ValueError(f"SCHEDULES can't run: {problem}")
            # Untrusted code runs here, outside the store lock; the revision keeps the result.
            tools = engine.declared_tools(bundle) + [
                spec
                for kit in declared_kits(bundle["souk.py"])
                for spec in engine.kit_module(bundle, kit).get("NETWORK", [])
            ]
            ruled, error = states_rule(engine, bundle)
            if not ruled:
                raise ValueError(
                    NO_RULE
                    + (f" before_tool failed on revise: {error}" if error else "")
                )
        except SyntaxError as error:
            raise ValueError(str(error)) from error
        return bundle, tools

    def check_creator_limit(self, person: str) -> None:
        with self.store.lock:
            if (
                sum(
                    row["created_by"] == person
                    for row in self.store.instances().values()
                )
                >= SOUKS_PER_CREATOR
            ):
                raise ValueError(
                    f"you have created {SOUKS_PER_CREATOR} Souks, the most one person can; "
                    "ask the operator if you need more"
                )

    def model_keys(
        self, souk: str, source: str, keys: dict[str, str] | None
    ) -> list[tuple[str, str]]:
        """The keys to store for a program's models. Each provider its models name needs this
        Souk's key, given now or stored before."""
        models, keys = declared_models(source), keys or {}
        providers = {model.split(":", 1)[0] for model in models}
        if set(keys) - providers:
            raise ValueError(
                f"model_keys names {', '.join(sorted(set(keys) - providers))}, which no"
                ' run(..., model="<provider>:<model>") in souk.py uses'
            )
        if not models:
            return []
        if self.models is None:
            raise ValueError(
                "this host runs no Amin of its own, so a Souk can't choose its model here"
            )
        unkeyed = [model for model in models if model.split(":", 1)[0] not in keys]
        # A new Souk has stored nothing yet.
        keyed: set[str] = (
            self.models.keyed_models(souk, unkeyed)
            if unkeyed and souk in self.engines
            else set()
        )
        missing = sorted({m.split(":", 1)[0] for m in unkeyed if m not in keyed})
        if missing:
            raise ValueError(
                f"souk.py runs models on {', '.join(missing)}, and this Souk has no key for"
                f' them: pass model_keys={{"{missing[0]}": "<your {missing[0]} API key>"}}.'
                " Each key is stored encrypted for this Souk's Amin and never shown again"
            )
        return [
            (model, keys[model.split(":", 1)[0]])
            for model in models
            if model.split(":", 1)[0] in keys
        ]

    def tool_keys(
        self,
        souk: str,
        tools: list[ToolSpec],
        keys: dict[str, str | OAuthGrant] | None,
        source: str = "",
        bundle: Mapping[str, str] | None = None,
    ) -> dict[str, str | OAuthGrant]:
        """The keys to store for a program's tools (and optional declared CLI harnesses,
        including harnesses declared in embedded children/*/souk.py bundles)."""
        harnesses: set[str] = set(declared_harnesses(source)) if source else set()
        colab_enabled = bool(source and declared_colab(source))
        if bundle:
            for path, text in bundle.items():
                if path.startswith("children/") and path.endswith("/souk.py"):
                    harnesses.update(declared_harnesses(text))
                    colab_enabled = colab_enabled or declared_colab(text)
        hook_keys: set[str] = (
            {f"webhook:{h}" for h in declared_webhooks(source)} if source else set()
        )
        optional_keys: set[str] = harnesses | hook_keys
        if colab_enabled:
            optional_keys.add("colab")
        names, keys = (
            {t["auth"] for t in tools if "auth" in t} | optional_keys,
            keys or {},
        )
        needed = {t["auth"] for t in tools if "auth" in t and not t.get("optional")}
        if set(keys) - names:
            raise ValueError(
                f"tool_keys names {', '.join(sorted(set(keys) - names))}, which no"
                ' @tool(..., auth="<name>"), WEBHOOKS, or run(..., harness="<name>") in souk.py uses'
            )
        missing = sorted(
            n for n in needed - set(keys) if not tool_keys.held(self.store, souk, n)
        )
        if missing:
            raise ValueError(
                f"souk.py's tools send this Souk's key {missing[0]}, and it holds none:"
                f' pass tool_keys={{"{missing[0]}": "<the key>"}}. Each key is stored'
                " encrypted, sent only to the hosts its tools list, and never shown again"
            )
        for name, key in keys.items():
            tool_keys.check(name, key)
            if isinstance(key, dict):
                tool_keys.unspent(self.store, souk, name, key)
        if keys and tool_keys.sealing_key() is None:
            raise ValueError(
                "this host has no key store, so a Souk can't hold keys for its tools here"
            )
        return keys

    def store_keys(
        self,
        souk: str,
        models: list[tuple[str, str]],
        tools: dict[str, str | OAuthGrant],
    ) -> None:
        """Store the keys a change brings, once the change is accepted: the tool keys, then the
        model keys, which their provider checks. A refused model key fails the call and leaves
        that key as it was."""
        for name, key in tools.items():
            tool_keys.put(self.store, souk, name, key)
        for model, key in models:
            # model_keys returns pairs only where a runtime holds keys.
            assert self.models is not None
            provider, name = model.split(":", 1)
            try:
                self.models.set_model_key(souk, model, key)
            except KeyRefused:
                raise ValueError(
                    f"{provider} refused this key or the model {name} when the host tried"
                    f" it, so this Souk's key for {provider} is unchanged: check the key and"
                    " that the provider serves that model to it"
                ) from None
            except Exception as error:
                # Only the failure's kind: a message could quote what was sent.
                raise ValueError(
                    f"the host failed to store this Souk's key for {provider}"
                    f" ({type(error).__name__}); the provider didn't refuse it, and the key"
                    " is unchanged. Send it again; if this repeats, tell the operator"
                ) from None

    def _key_rotation_decision(
        self, engine: Engine, person: str, creator: str, key_labels: list[str]
    ) -> tuple[bool, int, str | None]:
        """Evaluate before_tool for a key-only revise call: returns (allowed, notice_seconds, reason)."""
        current, _ = engine.program()
        if not stored(engine, current).get("ruled"):
            return (person == creator), 0, None
        if person not in engine.rows("members"):
            return False, 0, None
        ask: JSON = dict(
            revision=current,
            by=person,
            creator=creator,
            notice=0,
            replace=True,
            keys_only=True,
            keys=key_labels,
        )
        at = self.clock()
        call_id = f"revise:{uuid4()}"
        decision = engine.guard(None, "revise", ask, "member", call_id, at)
        modified_notice = False
        if decision["kind"] == "modify":
            ask = decision["args"]
            modified_notice = "notice" in ask and ask.get("notice") != 0
            decision = engine.guard(None, "revise", ask, "member", call_id, at)
            if decision["kind"] == "modify":
                return False, 0, "before_tool modified revise twice"
        if decision["kind"] == "deny":
            return False, 0, str(decision["args"].get("reason") or "") or None
        if decision["kind"] != "allow" or not (
            person == creator or decision["args"].get("rule") == "governance"
        ):
            return False, 0, None
        raw_notice: object = (
            decision["args"]["notice"]
            if "notice" in decision["args"]
            else ask.get("notice", 0)
            if modified_notice
            else 0
        )
        if type(raw_notice) is not int or raw_notice < 0:
            return (
                False,
                0,
                "before_tool notice must be a nonnegative integer of seconds",
            )
        return True, raw_notice, None

    def may_replace_keys(self, engine: Engine, person: str, creator: str) -> bool:
        """Whether the program's rule would let this person replace keys immediately."""
        allowed, notice, _ = self._key_rotation_decision(engine, person, creator, [])
        return allowed and notice == 0

    def _schedule_pending_keys(
        self,
        engine: Engine,
        person: str,
        wait: int,
        pairs: list[tuple[str, str]],
        given: dict[str, str | OAuthGrant],
        changed: list[str],
        key_summary: JSON,
    ) -> JSON:
        if pairs and tool_keys.sealing_key() is None:
            raise ValueError(
                "this host has no key store, so a Souk can't schedule delayed model keys here"
            )
        at = self.clock()
        effective_at = at + wait
        for name, key in given.items():
            tool_keys.put_pending_tool(self.store, engine.souk, name, key)
        for model, key in pairs:
            tool_keys.put_pending_model(self.store, engine.souk, model, key)
        row: PendingKeysRow = {
            "effective_at": effective_at,
            "tool_keys": sorted(given),
            "model_keys": sorted(m for m, _ in pairs),
            "by": person,
        }
        with engine.delivery_lock, self.store.transaction():
            engine.put("souks", "pending_keys", row, at=at)
            engine.log(
                "RevisionNotice",
                dict(
                    text=f"Replacement of {', '.join(changed)} was scheduled, effective at"
                    f" {effective_at} (Unix seconds); its program is unchanged.",
                    recipients=list(engine.rows("members")),
                    effective_at=effective_at,
                ),
                at=at,
            )
        self.touch(engine.souk)
        self.wake.set()
        return {**key_summary, "effective_at": effective_at, "pending_keys": True}

    def replace_model_keys(self, engine: Engine, person: str, args: ReviseArgs) -> JSON:
        """Replace keys immediately or after before_tool's programmable waiting period."""
        with self.store.lock:
            creator = self.store.instances()[engine.souk]["created_by"]
        current, source = engine.program()
        key_labels = sorted(
            [f"model:{k}" for k in args.get("model_keys", {})]
            + [f"tool:{k}" for k in args.get("tool_keys", {})]
        )
        allowed, notice, reason = self._key_rotation_decision(
            engine, person, creator, key_labels
        )
        if not allowed:
            raise PermissionError(
                reason
                or "this Souk's rule doesn't let you revise it now, so you can't set its keys"
            )
        tools = stored(engine, current).get("tools", [])
        given = self.tool_keys(
            engine.souk, tools, args.get("tool_keys"), source, engine.bundle(current)
        )
        pairs = (
            self.model_keys(engine.souk, source, args["model_keys"])
            if "model_keys" in args
            else []
        )
        changed = [
            f"the key for model provider {p}"
            for p in sorted({m.split(":", 1)[0] for m, _ in pairs})
        ] + [f"the tool key {n}" for n in sorted(given)]
        others = any(m != creator for m in engine.rows("members"))
        wait = 0 if (not others or high_velocity_host()) else notice
        key_summary: JSON = {
            "souk_id": engine.souk,
            **{
                k: sorted(cast("Mapping[str, dict[str, object]]", args)[k])
                for k in ("model_keys", "tool_keys")
                if k in args
            },
        }
        if wait > 0 and (pairs or given):
            return self._schedule_pending_keys(
                engine, person, wait, pairs, given, changed, key_summary
            )
        self.store_keys(engine.souk, pairs, given)
        if changed:
            with self.store.transaction():
                engine.log(
                    "RevisionNotice",
                    dict(
                        text=f"This Souk's {', '.join(changed)} was replaced; its program is"
                        " unchanged.",
                        recipients=list(engine.rows("members")),
                    ),
                )
        return key_summary

    def _prepare_revision_bundle(
        self,
        engine: Engine,
        person: str,
        creator: str,
        raw_bundle: dict[str, str],
        args: ReviseArgs,
        early: bool,
        ask: JSON,
        result: JSON,
    ) -> tuple[
        str,
        dict[str, str],
        list[ToolSpec],
        list[tuple[str, str]],
        dict[str, str | OAuthGrant],
    ]:
        # Serialize the cap and validation with staging and delivery. One
        # candidate per member per hour: nobody's request locks out another's.
        if any(
            "staged_at" in row
            and row.get("staged_by", row.get("created_by")) == person
            and row["staged_at"] > self.clock() - JOIN_REQUEST_SECONDS
            for row in engine.rows("souks").values()
        ):
            raise ValueError(
                "a candidate was published here in the last hour: try again later"
            )
        bundle, tools = self.validated_bundle(raw_bundle, engine)
        if not admits(bundle):
            result["invites"] = NO_ADMIT
        declared_run_budget(bundle["souk.py"], RUN_BUDGET)
        check_dropped(engine, bundle, args)
        keys = self.model_keys(engine.souk, bundle["souk.py"], args.get("model_keys"))
        if early:
            keys = []
            # early holds only with model keys.
            result["model_keys"] = sorted(
                cast("Mapping[str, dict[str, str]]", args)["model_keys"]
            )
        given = self.tool_keys(
            engine.souk, tools, args.get("tool_keys"), bundle["souk.py"], bundle
        )
        ask["revision"] = revision = digest(bundle)
        cur_bundle = engine.bundle(engine.program()[0])
        ask["changed_files"] = sorted(
            path
            for path in (set(cur_bundle) | set(bundle))
            if cur_bundle.get(path) != bundle.get(path)
        )
        key_labels = sorted(
            [f"model:{k}" for k in args.get("model_keys", {})]
            + [f"tool:{k}" for k in args.get("tool_keys", {})]
        )
        if key_labels:
            ask["keys"] = key_labels
        others = any(m != creator for m in engine.rows("members"))
        ask["notice"] = engine.effective_notice() if others else 0
        engine.offered = (revision, bundle, tools)
        return revision, bundle, tools, keys, given

    def _finish_revision_call(
        self,
        engine: Engine,
        person: str,
        done: CallResult,
        revision: str | None,
        bundle: dict[str, str] | None,
        tools: list[ToolSpec],
        keys: list[tuple[str, str]],
        given: dict[str, str | OAuthGrant],
        result: JSON,
    ) -> tuple[list[tuple[str, str]], dict[str, str | OAuthGrant]]:
        state = done["state"]
        # _complete_tool gives a finished call its result.
        if state == "done":
            result.update(cast(JSON, done.get("result")))
        elif state == "failed":
            raise ValueError(cast(JSON, done.get("result"))["error"])
        elif state != "pending" and (
            revision is None
            # A candidate only where a kit rule lets the program take it up later.
            or not later(
                engine.guard(
                    None,
                    "revise",
                    {"revision": revision},
                    "program",
                    f"revise:{uuid4()}",
                    self.clock(),
                )
            )
        ):
            raise PermissionError(done.get("reason") or "not allowed")
        # Keys are stored only once the rule scheduled the revision.
        if state != "done" and keys:
            keys = []
            result["model_keys"] = (
                "not stored: the revision isn't scheduled yet; send them once it is"
            )
        if state != "done" and given:
            given = {}
            result["tool_keys"] = (
                "not stored: the revision isn't scheduled yet; send them once it is"
            )
        if state == "pending":
            result["approval"] = "pending"
        elif state == "denied":
            result["reason"] = done.get("reason")
        if state != "done" and bundle is not None and revision is not None:
            with self.store.transaction():
                engine.stage(bundle, person, self.clock(), tools)
            result.update(revision=revision, candidate=True, effective_at=None)
        return keys, given

    def request_revision(self, engine: Engine, person: str, args: ReviseArgs) -> JSON:
        """A program that states its rule: each request is a revise call its before_tool
        decides. A member's bundle stays a candidate while it awaits approvals, or when it is
        refused but the rule would let the program schedule it later."""
        with self.store.lock:
            creator = self.store.instances()[engine.souk]["created_by"]
        result: JSON = JSON(souk_id=engine.souk)
        keys: list[tuple[str, str]] = []
        given: dict[str, str | OAuthGrant] = {}
        if "config" in args and "bundle" not in args:
            raise ValueError("config requires bundle")
        if "bundle" in args and "config" in args:
            args = cast(
                "ReviseArgs",
                {
                    **args,
                    "bundle": apply_bundle_config(args["bundle"], args["config"]),
                },
            )
        # Model keys go first where this person may set keys now: a refused key then fails
        # the call before the revision that needs it can take effect.
        early = (
            "bundle" in args
            and "model_keys" in args
            and self.may_replace_keys(engine, person, creator)
        )
        if early:
            # early holds only with a bundle and model keys.
            given_now = cast("Mapping[str, dict[str, str]]", args)
            source = given_now["bundle"].get("souk.py")
            if not isinstance(source, str):
                raise ValueError("bundle must contain souk.py")
            try:
                pairs = self.model_keys(engine.souk, source, given_now["model_keys"])
            except SyntaxError as error:
                raise ValueError(str(error)) from error
            self.store_keys(engine.souk, pairs, {})
        with engine.delivery_lock:
            if person not in engine.rows("members"):
                raise PermissionError("only a member may ask to revise this Souk")
            ask: JSON = dict(by=person, creator=creator, replace=True)
            # Listing and the Souk's name go through the same rule as a revision.
            if "listed" in args:
                ask["listed"] = args["listed"]
            if "name" in args:
                ask["name"] = args["name"]
            if "bundle" in args or args.get("cancel"):
                # The pending revision it acts on: an approval finished later can't
                # cancel or replace a newer one.
                rows = engine.rows("souks")
                ask["pending"] = (rows.get("pending") or {}).get("program_sha")
            revision: str | None = None
            bundle: dict[str, str] | None = None
            tools: list[ToolSpec] = []
            if args.get("cancel"):
                ask["cancel"] = True
            elif "bundle" in args:
                revision, bundle, tools, keys, given = self._prepare_revision_bundle(
                    engine, person, creator, args["bundle"], args, early, ask, result
                )
            try:
                done = engine.guarded(
                    None,
                    "revise",
                    ask,
                    call_id=f"revise:{uuid4()}",
                    origin="member",
                )
            finally:
                engine.offered = None
            keys, given = self._finish_revision_call(
                engine, person, done, revision, bundle, tools, keys, given, result
            )
        engine.deliver()
        self.wake.set()
        # Outside the delivery lock: the provider's check of a key can take minutes. A key
        # refused here fails the call; the revision the rule scheduled stays scheduled.
        self.store_keys(engine.souk, keys, given)
        return result

    def _prepare_create_bundle(
        self, id: str, engine: Engine, template: str | None, args: CreateArgs
    ) -> tuple[dict[str, str], list[ToolSpec], int | None, str | None, list[str]]:
        version = sha = None
        if template is not None:
            source, version, sha = self.template_source(template)
        else:
            source = cast("Mapping[str, dict[str, str]]", args)["bundle"]  # no template
        if "manifest" in args:
            # A program's MANIFEST, chosen at creation: the goal, sale and rules this Amin
            # starts from, written into its program for every member to read.
            source = dict(
                source,
                **{"souk.py": with_manifest(source["souk.py"], args["manifest"])},
            )
        if "config" in args:
            source = apply_bundle_config(source, args["config"])
        bundle, tools = self.validated_bundle(source, engine)
        self.store_keys(
            id,
            self.model_keys(id, bundle["souk.py"], args.get("model_keys")),
            self.tool_keys(id, tools, args.get("tool_keys"), bundle["souk.py"], bundle),
        )
        notices: list[str] = []
        for kit in declared_kits(bundle["souk.py"]):
            namespace = engine.kit_module(bundle, kit)
            if "on_create" in namespace:
                made = namespace["on_create"](engine, bundle)
                if isinstance(made, dict) and made.get("notice"):
                    notices.append(cast(str, made["notice"]))  # text, by kit contract
        return bundle, tools, version, sha, notices

    def create(self, person: str, args: CreateArgs) -> dict[str, str]:
        # The host's admission to its own resources; inside a Souk its program alone decides.
        if not self.auth.invited(person):
            raise PermissionError(NOT_INVITED)
        self.check_creator_limit(person)
        check_souk_name(args.get("name", ""))
        notice = args.get("revision_notice", 0)
        if notice < 0:
            raise ValueError("revision_notice must be nonnegative whole seconds")
        if ("template" in args) == ("bundle" in args):
            raise ValueError("provide exactly one of template or bundle")
        template = args.get("template")
        templates = self.templates
        if template in RENAMED and template not in templates:
            raise ValueError(f"template {template} is now {RENAMED[template]}")
        if template is not None and template not in templates:
            raise ValueError(
                f"this host has no template named {template}; create the Souk from a "
                "program folder instead (souk.py create --program DIR, or souk_create "
                "with program or bundle)"
            )
        id = str(uuid4())
        engine = Engine(
            self.store,
            id,
            sandbox=self.sandbox,
            clock=self.clock,
            auth=self.auth,
            template=template,
        )
        engine.on_end = self.touch
        engine.relay_deliver = self.deliver_relay
        engine.relay_spawn = self.spawn_relay
        engine.on_activate_model_key = lambda m, k, sid=id: self.activate_model_key(
            sid, m, k
        )
        bundle, tools, version, sha, notices = self._prepare_create_bundle(
            id, engine, template, args
        )
        with self.store.transaction():
            # Another creation may have finished while this bundle was validated.
            self.check_creator_limit(person)
            ephemeral = is_ephemeral_program(bundle["souk.py"])
            if ephemeral:
                self.store.enable_ephemeral(id)
            engine.install(
                bundle["souk.py"],
                created_by=person,
                bundle=bundle,
                deliver=False,
                tools=tools,
                ruled=True,
                named=True,
            )
            launch = LaunchRow(notice_engaged=True)
            if "revision_notice" in args:
                launch["revision_notice"] = notice
            engine.put("souks", "launch", launch)
            runner = self.runner_factory(engine)
            self.store.db.execute(
                "INSERT INTO instances (id,template,name,created_by,created_at,listed,"
                "template_version,template_sha256,ephemeral) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    id,
                    template,
                    args.get("name", template or id),
                    person,
                    self.clock(),
                    args.get("listed", False),
                    version,
                    sha,
                    int(ephemeral),
                ),
            )
            self.runners[id] = runner
            self.engines.built[id] = engine
            # Its first events were logged before the loops could find its engine.
            self.touch(id)
        engine.deliver()
        self.wake.set()
        created = {"souk_id": id} | ({} if admits(bundle) else {"invites": NO_ADMIT})
        if notices:
            created["chain"] = " ".join(notices)
        if creator_roles(bundle["souk.py"]) is None:
            return created | {"note": NO_CREATOR_ROLES}
        return created

    def _active_children_of(self, parent_souk: str) -> int:
        count = 0
        for row in self.store.db.execute("SELECT id FROM instances"):
            launch = self.store.row("souks", str(row[0]), "launch") or {}
            if launch.get("parent_souk") == parent_souk:
                count += 1
        return count

    def _extract_child_bundle(self, parent: Engine, prefix: str) -> dict[str, str]:
        bundle = parent.bundle(parent.program()[0])
        child: dict[str, str] = {
            path[len(prefix) :]: text
            for path, text in bundle.items()
            if path.startswith(prefix) and not path[len(prefix) :].startswith("kits/")
        }
        if "souk.py" not in child:
            raise ValueError("no child souk.py found under prefix")
        return child

    def _seat_spawned_members(
        self,
        engine: Engine,
        child_id: str,
        admit: Mapping[str, Sequence[str]],
        at: float,
    ) -> None:
        from souk_sdk import Joined, Member

        for person_id, roles in admit.items():
            existing = engine.rows("members").get(person_id)
            if existing is None:
                engine.receive(
                    Joined(
                        Member(person_id, list(roles), joined_at=at),
                        souk=child_id,
                        at=at,
                    ),
                    deliver=False,
                )
            else:
                merged = sorted(set(existing["roles"]) | set(roles))
                engine.put("members", person_id, {**existing, "roles": merged}, at=at)

    def _forwarded_child_keys(
        self, from_souk: str, child_source: str
    ) -> dict[str, str]:
        forwarded: dict[str, str] = {}
        wanted = list(declared_harnesses(child_source))
        if declared_colab(child_source):
            wanted.append("colab")
        for name in wanted:
            if tool_keys.held(self.store, from_souk, name):
                secret = tool_keys.read(self.store, from_souk, name)
                if isinstance(secret, str):
                    forwarded[name] = secret
        return forwarded

    def _validate_spawn_parent(
        self, from_souk: str, name: str, admit: Mapping[str, Sequence[str]]
    ) -> tuple[Engine, int, str]:
        from souk_relay import MAX_SPAWN_DEPTH, MAX_SPAWNED_CHILDREN

        parent = self.engines.get(from_souk)
        if parent is None:
            raise ValueError("unknown parent souk")
        parent_launch = parent.rows("souks").get("launch") or {}
        parent_depth = int(cast(int, parent_launch.get("spawn_depth", 0)))
        if parent_depth >= MAX_SPAWN_DEPTH:
            raise ValueError("relay spawn depth limit reached")
        if self._active_children_of(from_souk) >= MAX_SPAWNED_CHILDREN:
            raise ValueError("relay child limit reached")
        check_souk_name(name)
        parent_members = parent.rows("members")
        if any(person_id not in parent_members for person_id in admit):
            raise ValueError(
                "relay.spawn can admit only existing members of the parent Souk"
            )
        creator_row = self.store.db.execute(
            "SELECT created_by FROM instances WHERE id=?", (from_souk,)
        ).fetchone()
        return parent, parent_depth, str(creator_row[0]) if creator_row else from_souk

    def spawn_relay(
        self,
        from_souk: str,
        from_revision: str,
        call_id: str,
        *,
        name: str,
        prefix: str,
        ref: str,
        admit: Mapping[str, Sequence[str]],
        payload: JSON,
        listed: bool,
        at: float,
    ) -> JSON:
        """Spawn a child Souk from an attested bundle prefix inside parent Souk."""
        parent, parent_depth, creator = self._validate_spawn_parent(
            from_souk, name, admit
        )
        child_source = self._extract_child_bundle(parent, prefix)
        child_id = str(uuid4())
        engine = Engine(
            self.store, child_id, sandbox=self.sandbox, clock=self.clock, auth=self.auth
        )
        engine.on_end = self.touch
        engine.relay_deliver = self.deliver_relay
        engine.relay_spawn = self.spawn_relay
        engine.on_activate_model_key = lambda m, k, sid=child_id: (
            self.activate_model_key(sid, m, k)
        )
        create_payload: dict[str, object] = {"name": name, "bundle": child_source}
        if inherited := self._forwarded_child_keys(from_souk, child_source["souk.py"]):
            create_payload["tool_keys"] = inherited
        create_args = cast("CreateArgs", create_payload)
        bundle, tools, _, _, _ = self._prepare_create_bundle(
            child_id, engine, None, create_args
        )
        for roles in admit.values():
            check_roles(bundle["souk.py"], list(roles))
        with self.store.transaction():
            self.check_creator_limit(creator)
            ephemeral = is_ephemeral_program(bundle["souk.py"])
            if ephemeral:
                self.store.enable_ephemeral(child_id)
            engine.install(
                bundle["souk.py"],
                created_by=creator,
                bundle=bundle,
                deliver=False,
                tools=tools,
                ruled=True,
                named=True,
            )
            launch = LaunchRow(
                notice_engaged=True,
                parent_souk=from_souk,
                spawn_depth=parent_depth + 1,
            )
            engine.put("souks", "launch", launch)
            self.store.db.execute(
                "INSERT INTO instances (id,template,name,created_by,created_at,listed,"
                "template_version,template_sha256,ephemeral) VALUES (?,?,?,?,?,?,?,?,?)",
                (child_id, None, name, creator, at, listed, None, None, int(ephemeral)),
            )
            self._seat_spawned_members(engine, child_id, admit, at)
            self.runners[child_id] = self.runner_factory(engine)
            self.engines.built[child_id] = engine
            if "relay" in declared_kits(bundle["souk.py"]):
                engine.enqueue_relay(
                    {
                        "from_souk": from_souk,
                        "from_revision": from_revision,
                        "seq": call_id,
                        "kind": "spawned",
                        "ref": ref,
                        "depth": 0,
                        "payload": payload,
                    },
                    at,
                )
            self.touch(child_id)
        self.wake.set()
        return {
            "souk_id": child_id,
            "program_sha": engine.program()[0],
            "ephemeral": self.store.is_ephemeral(child_id),
            "ref": ref,
            "name": name,
        }

    def template_source(self, template: str) -> tuple[dict[str, str], int | None, str]:
        """(bundle, version, sha256) of a template, read together: the published record's, or
        for a checkout's folder no version and the folder bundle's hash."""
        row = self.store.db.execute(
            "SELECT bundle, version, sha256 FROM templates WHERE name=? AND bundle IS NOT NULL",
            (template,),
        ).fetchone()
        if row:
            return json.loads(row[0]), row[1], row[2]
        bundle = self.folder_templates[template]
        return bundle, None, digest(bundle)

    def publish_template(
        self, args: JSON
    ) -> PublishedTemplate | list[PublishedTemplate]:
        """An operator's template: checked as souk_create checks any bundle, then the starting
        copy of that name for Souks created afterwards. A Souk keeps the program it was created
        with; delete: true removes the name. Each change is a public change record. {} alone
        lists what is published: name, sha256, version and time."""
        if not args:
            return [
                PublishedTemplate(name=r[0], sha256=r[1], version=r[2], at=r[3])
                for r in self.store.db.execute(
                    "SELECT name, sha256, version, at FROM templates"
                    " WHERE bundle IS NOT NULL ORDER BY name"
                )
            ]
        name, remove = args.get("name"), args.get("delete") is True
        if not isinstance(name, str) or not TEMPLATE_NAME.fullmatch(name):
            raise ValueError("name is lowercase letters, digits and hyphens")
        if name in RENAMED:
            # Souks created from that name get a kit by it, which a new program must declare.
            raise ValueError(
                f"{name} was a template whose Souks still run; choose another"
            )
        if remove == ("bundle" in args):
            raise ValueError("send a bundle to publish, or delete: true to remove")
        sha = None
        bundle: dict[str, str] | None = None
        if not remove:
            raw_bundle = args["bundle"]
            if not isinstance(raw_bundle, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in cast("dict[object, object]", raw_bundle).items()
            ):
                raise ValueError("bundle maps each path to its text")
            bundle = cast("dict[str, str]", raw_bundle)
            engine = Engine(
                self.store,
                "template:" + name,
                sandbox=self.sandbox,
                clock=self.clock,
                auth=self.auth,
            )
            self.validated_bundle(bundle, engine)
            if why := self.unmet(bundle["souk.py"]):
                raise ValueError(f"this host can't run it: {why}")
            sha = digest(bundle)
        at = self.clock()
        with self.store.transaction():
            row = self.store.db.execute(
                "SELECT version, bundle FROM templates WHERE name=?", (name,)
            ).fetchone()
            if remove and (row is None or row[1] is None):
                raise ValueError(f"no template named {name} is published here")
            version = (row[0] if row else 0) + 1
            self.store.db.execute(
                "INSERT OR REPLACE INTO templates VALUES (?,?,?,?,?)",
                (name, None if remove else json.dumps(bundle), sha, version, at),
            )
            if self.store.records:
                self.store.records.append(
                    "template", {"name": name, "sha256": sha, "version": version}
                )
        return {"name": name, "sha256": sha, "version": version, "at": at}

    def create_key(self, person: str, args: KeyCreateArgs) -> JSON:
        options = key_options(args, DEFAULT_KEY_DAYS)
        with self.store.lock:
            strangers = [
                souk
                for souk in options["souks"] or ()
                if souk not in self.engines
                or person not in self.store.rows("members", souk)
            ]
        if strangers:
            raise ValueError(f"not one of my Souks: {', '.join(strangers)}")
        return {"key": self.auth.issue(person, **options), **options}

    def _companion_invites(
        self, primary: str, person: str, raw: Sequence[CompanionInvite] | None
    ) -> list[dict[str, object]]:
        if not raw:
            return []
        if len(raw) > 3:
            raise ValueError("also may list at most 3 companion Souks")
        seen = {primary}
        out: list[dict[str, object]] = []
        for item in raw:
            sid = item["souk_id"]
            roles = item["roles"]
            if not sid or sid in seen:
                raise ValueError(
                    "companion souk_id must be distinct from the primary Souk"
                )
            seen.add(sid)
            other = self.member_engine(person, sid)
            declared = declared_roles(other.program()[1])
            if not roles or not set(roles) <= set(declared):
                raise ValueError(f"roles for {sid} must be among {', '.join(declared)}")
            out.append({"souk_id": sid, "roles": list(roles)})
        return out

    def invite_link(
        self, engine: Engine, person: str, args: InviteLinkArgs, origin: str
    ) -> JSON:
        declared = declared_roles(engine.program()[1])
        if not args["roles"] or not set(args["roles"]) <= set(declared):
            raise ValueError(f"roles must be among {', '.join(declared)}")
        also = self._companion_invites(engine.souk, person, args.get("also"))
        link = self.auth.create_link(
            engine.souk,
            person,
            args["roles"],
            email=args.get("email"),
            uses=args.get("uses", 1),
            days=args.get("days"),
            also=also,
        )
        out: JSON = {
            "url": f"{origin}/invite/{link.pop('token')}",
            "roles": args["roles"],
            "note": "Whoever has this link can use it, so send it privately.",
            **link,
        }
        if also:
            out["also"] = also
        return out

    def _preview_souk(
        self, engine: Engine, roles: list[str], expires: float
    ) -> LinkPreview:
        with self.store.lock:
            name = self.store.instances()[engine.souk]["name"]
            # Whoever holds the link may join with it, so they read what they'd join first.
            guide = engine.bundle(engine.program()[0]).get("guide.md", "")
        return LinkPreview(
            souk_id=engine.souk,
            name=name,
            roles=roles,
            expires=expires,
            guide=guide,
            operators_reads=engine.debug_rule(),
        )

    def invite_preview(self, link: str) -> LinkPreview:
        row = self.auth.live_link(link_token(link))
        network = row is not None and row["souk"] == NETWORK
        e = None if row is None or network else self.engines.get(row["souk"])
        if row is None or not (network or e):
            raise PermissionError(LINK_GONE)
        if network:
            return LinkPreview(
                souk_id=None,
                name=NETWORK_NAME,
                roles=json.loads(row["roles"]),
                expires=row["expires"],
                guide=NETWORK_GUIDE,
                operators_reads="",
            )
        preview = self._preview_souk(
            self.engines[row["souk"]], json.loads(row["roles"]), row["expires"]
        )
        if row["also"]:
            companions: list[LinkPreview] = []
            for item in json.loads(row["also"]):
                other = self.engines.get(item["souk_id"])
                if other is not None and row["inviter"] in other.rows("members"):
                    companions.append(
                        self._preview_souk(other, item["roles"], row["expires"])
                    )
            if companions:
                preview["companions"] = companions
        return preview

    def _link_result(
        self, engine: Engine, name: str, joined: MemberRow | None
    ) -> LinkUsed:
        return {
            "souk_id": engine.souk,
            "name": name,
            "joined": joined is not None,
            "roles": joined["roles"] if joined else [],
            "answer": " ".join(["Joined.", *revisions(engine).values()])
            if joined
            else "This Souk's program doesn't admit people by invite, so this link can't"
            " let you in; ask whoever shared it."
            if not admits(engine.bundle(engine.program()[0]))
            else "The Souk's program hasn't admitted you. Its guide says how joining works. "
            "If it admits you later, souk_list shows the invitation for you to accept with "
            "souk_accept; check souk_list again.",
        }

    def _accept_in_souk(
        self,
        e: Engine,
        inviter_id: str,
        person: str,
        email: str,
        roles: list[str],
        *,
        spend_souk: str | None = None,
        spend_link_id: str | None = None,
        member_name: str = "",
    ) -> tuple[LinkUsed, bool]:
        with self.store.lock:
            name = self.store.instances()[e.souk]["name"]
        spent = False
        with e.delivery_lock:
            with self.store.lock:
                if person in e.rows("members"):
                    return (
                        {
                            **self._link_result(e, name, e.rows("members")[person]),
                            "answer": "You're already a member, so this link wasn't used. "
                            + REACH_THE_SOUK,
                        },
                        False,
                    )
                inviter = e.rows("members").get(inviter_id)
                invited = e.scoped.execute(
                    "SELECT 1 FROM invites WHERE souk=? AND email=?", (email,)
                ).fetchone()
                if inviter is None:
                    if spend_souk == e.souk:
                        raise PermissionError(LINK_GONE)
                    return (
                        {
                            "souk_id": e.souk,
                            "name": name,
                            "joined": False,
                            "roles": [],
                            "answer": "The inviter is no longer a member of this companion Souk.",
                        },
                        False,
                    )
                if spend_souk is not None and spend_link_id is not None and not invited:
                    if not self.auth.spend_link(spend_souk, spend_link_id):
                        raise PermissionError(LINK_GONE)
                    spent = True
            if not invited:
                # What an invite from the link's creator does, so the program decides the same way.
                e.receive(
                    Invite(
                        Member(**inviter),
                        email,
                        tuple(roles),
                        souk=e.souk,
                        at=self.clock(),
                    )
                )
            # Using the link is this person's own yes, so an invite it meets is accepted now.
            if self.auth.invitations(person, {e.souk}):
                if member_name:
                    # Checked again: the program may have admitted someone else meanwhile.
                    member_name = self.member_name(e, person, member_name)
                self.auth.accept(e, person, member_name)
            joined = e.rows("members").get(person)
        return self._link_result(e, name, joined), spent

    def accept_link(
        self,
        person: str,
        url: str,
        *,
        only_primary: bool = False,
        name: str | None = None,
    ) -> LinkUsed:
        link = self.auth.live_link(link_token(url))
        network = link is not None and link["souk"] == NETWORK
        e = self.engines.get(link["souk"]) if link else None
        if link is None or (e is None and not network):
            raise PermissionError(LINK_GONE)
        with self.store.lock:
            # From SQLite: a signed-in caller has a persons row.
            email = cast(
                "sqlite3.Row",
                self.store.db.execute(
                    "SELECT email FROM persons WHERE id=?", (person,)
                ).fetchone(),
            )[0]
        if link["email"] and link["email"] != email:
            raise PermissionError(
                "This invite link is for a different email address. Sign in with the "
                "address it was meant for, or ask for a new link."
            )
        if network:
            with self.store.transaction():
                already = self.auth.invited(person)
                if not already and not self.auth.redeem_network_link(link, person):
                    raise PermissionError(LINK_GONE)
            return LinkUsed(
                souk_id=None,
                name=NETWORK_NAME,
                joined=True,
                roles=[],
                answer="You were already invited to this host, so this link wasn't used."
                if already
                else "You're invited to this host now: you can create Souks (souk_create) "
                "and ask any Souk's Amin for help.",
            )
        assert e is not None
        if name is not None:
            # Before the link is spent, so a name nobody may take costs nothing.
            with e.delivery_lock:
                name = self.member_name(e, person, name)
        out, spent = self._accept_in_souk(
            e,
            link["inviter"],
            person,
            email,
            json.loads(link["roles"]),
            spend_souk=e.souk,
            spend_link_id=link["id"],
            member_name=name or "",
        )
        if link["also"] and not only_primary:
            companions: list[LinkUsed] = []
            for item in json.loads(link["also"]):
                other = self.engines.get(item["souk_id"])
                if other is None:
                    continue
                row_used, used_now = self._accept_in_souk(
                    other,
                    link["inviter"],
                    person,
                    email,
                    item["roles"],
                    spend_souk=None if spent else e.souk,
                    spend_link_id=None if spent else link["id"],
                )
                spent = spent or used_now
                companions.append(row_used)
            if companions:
                out["companions"] = companions
        self.wake.set()
        return out

    def call(
        self,
        grant: Caller | str | None,
        name: object,
        args: object,
        origin: str | None = None,
    ) -> object:
        if name not in TOOLS:
            raise ValueError("unknown tool")
        # One of TOOLS' names; an MCP call's name may be any JSON value until here.
        name = cast(str, name)
        _, properties, required, _ = TOOLS[name]
        if not isinstance(args, dict):
            raise ValueError(f"{name} takes an object: {', '.join(properties)}")
        # A decoded JSON object, whose keys are text.
        checked = cast(JSON, args)
        missing = set(required) - checked.keys()
        unknown = checked.keys() - properties.keys()
        if missing or unknown:
            problem = "; ".join(
                f"{label}: {', '.join(sorted(names))}"
                for label, names in (("missing", missing), ("unsupported", unknown))
                if names
            )
            hint = (
                ". A kind's fields go as a JSON string in text"
                if name == "souk_send" and unknown
                else ""
            )
            raise ValueError(
                f"{name} {problem}. It takes {', '.join(properties)}{hint}"
            )
        error = validate(
            checked, {"type": "object", "properties": properties}, partial=True
        )
        if error:
            raise ValueError(f"{error['path']}: expected {error['expected']}")
        if isinstance(grant, str):
            grant = Caller(
                person=grant,
                id=None,
                souks=None,
                access="act",
                session=False,
                expires=None,
            )
        if grant is None:
            raise PermissionError("sign in required")
        if reason := refusal(grant, name, checked):
            raise PermissionError(reason)
        if name in {"souk_invite_link", "souk_network_invite"}:
            grant = Inviter(**grant, origin=self.origin if origin is None else origin)
        return getattr(self, name)(grant, checked)

    def souk_logout(self, caller: Caller, args: JSON) -> SignedOut:
        person = caller["person"]
        if caller["id"] is None:
            raise ValueError("sign in with a credential to sign out")
        self.auth.revoke_key(person, caller["id"])
        return {"signed_out": True}

    def member_engine(self, person: str, souk_id: str, preview: bool = False) -> Engine:
        e = self.engines.get(souk_id)
        if e is None or (
            person not in e.rows("members")
            and not (
                preview
                and (
                    self.store.instances()[e.souk]["listed"]
                    or self.store.instances()[e.souk]["created_by"] == person
                    # Someone deciding whether to accept reads what they'd join.
                    or self.auth.invitations(person, {e.souk})
                )
            )
        ):
            # Someone who asked to join, and hasn't left since, already knows the Souk; anyone
            # else learns nothing.
            asked = [
                row["kind"]
                for row in (e.store.events(e.souk) if e is not None else ())
                if row["kind"] == "JoinRequest"
                and row["payload"]["requester"] == person
                or row["kind"] == "Left"
                and row["payload"]["member"]["person"] == person
            ]
            if asked and asked[-1] == "JoinRequest":
                raise PermissionError(
                    "your request to join this Souk is waiting for an answer under its "
                    "rules; you're not a member yet. Meanwhile you can read souk_discover "
                    "and, while it's listed, souk_guide and souk_program; nothing else "
                    "works until you're admitted. souk_list shows it once you are."
                )
            raise PermissionError(
                "not a member of this Souk, or no such Souk, or it isn't listed now. "
                "souk_id is the ID from souk_list or "
                "souk_discover, not a name. To get in, souk_join; check souk_list again "
                "for admission."
            )
        return e

    def souk_whoami(self, caller: Caller, args: JSON) -> JSON:
        person = caller["person"]
        invited = self.auth.invited(person)
        return {"person": person, **caller, "network_invited": invited} | (
            {"network_invites_left": self.auth.network_invites_left(person)}
            if invited
            else {}
        )

    def souk_notify(self, caller: Caller, args: NotifyArgs) -> object:
        return self.auth.set_notify(caller["person"], args["email"])

    def souk_keys(self, caller: Caller, args: JSON) -> object:
        person = caller["person"]
        return self.auth.keys(person, caller["id"])

    def souk_key_revoke(self, caller: Caller, args: KeyRevokeArgs) -> object:
        person = caller["person"]
        return self.auth.revoke_key(person, args["key_id"])

    def souk_key_create(self, caller: Caller, args: KeyCreateArgs) -> JSON:
        person = caller["person"]
        return self.create_key(person, args)

    def souk_templates(self, caller: Caller, args: JSON) -> list[TemplateEntry]:
        return [
            {
                "template": key,
                "summary": first_paragraph(bundle.get("guide.md", "")),
                "roles": list(declared_roles(bundle["souk.py"])),
            }
            for key, bundle in self.offered_templates().items()
        ]

    def souk_reference(self, caller: Caller, args: JSON) -> Reference:
        return {
            "module": "souk",
            "source": Path(__file__).with_name("souk_sdk.py").read_text(),
        }

    def souk_create(self, caller: Caller, args: CreateArgs) -> dict[str, str]:
        person = caller["person"]
        return self.create(person, args)

    def delete_souk(self, grant: Grant | None, souk_id: str) -> Deleted:
        """Removes a Souk its creator made on Dev or Staging, once nothing in it is open."""
        if not self.test_deployment:
            raise PermissionError("Souks can be deleted only on Dev and Staging")
        if grant is None or grant["session"] or grant["access"] == "read":
            raise PermissionError("deleting a Souk needs an API key that can act")
        if grant["souks"] is not None and souk_id not in grant["souks"]:
            raise PermissionError("This API key doesn't cover that Souk.")
        with self.store.lock:
            instance = self.store.instances().get(souk_id)
        if instance is None or instance["created_by"] != grant["person"]:
            raise PermissionError("only the creator may delete")
        return self.remove_souk(souk_id)

    OPERATOR_DELETE_IDLE_DAYS: int = 90

    def operator_delete(self, souk_id: str, *, require_idle_days: float = 0) -> Deleted:
        """An operator removes a Souk on Dev immediately, or on Staging/Prod once it is
        silent >= require_idle_days (90 days), empty (>1h old with 0 members), or has an
        unloadable legacy program. A public change record names it."""
        if require_idle_days > 0:
            now = self.clock()
            with self.store.lock:
                inst = self.store.instances().get(souk_id)
                if inst is None:
                    raise ValueError("no such Souk")
                cutoff = now - require_idle_days * 86400
                idle = any(
                    str(row["souk_id"]) == souk_id
                    for row in self.store.host.idle_souks(cutoff)
                )
                empty = (
                    not self.store.rows("members", souk_id)
                    and float(inst["created_at"]) < now - 3600
                )
            broken = self.engines.get(souk_id) is None
            if not (idle or empty or broken):
                raise PermissionError(
                    f"operator delete requires at least {int(require_idle_days)} days of inactivity, "
                    "zero members (after 1h), or an unloadable legacy program"
                )
        deleted = self.remove_souk(souk_id, operator=True)
        logging.warning("operator deleted Souk %s", souk_id)
        return deleted

    def browser(self, lease: str, *steps: tuple[str, JSON]) -> list[Any]:
        if self.models is None:
            raise ValueError("this host has no browser")
        return self.models.browser(lease, *steps)

    def browser_jar(self, grant: Caller | None, souk_id: str, args: JSON) -> JSON:
        """A member sets (with cookies) or lists (without) the cookie jar the Souk's browser uses for them
        (ADR 0024). scope "member" is the caller's own lease; "souk" is the lease of runs no
        member's message caused, for whoever may set the Souk's keys. A listing names each
        cookie's name, domain and expiry, never its value, and nothing here logs a cookie."""
        if grant is None:
            raise PermissionError("sign in required")
        person = grant["person"]
        if (
            grant["session"]
            or grant["souks"] is not None
            and souk_id not in grant["souks"]
        ):
            raise PermissionError("this key can't reach this Souk's browser jar")
        if "cookies" in args and grant["access"] == "read":
            raise PermissionError("this API key is read-only, so it can't set a jar")
        engine = self.member_engine(person, souk_id)
        if args.get("scope") == "member":
            lease = f"{souk_id}/{person}"
        elif args.get("scope") == "souk":
            with self.store.lock:
                creator = self.store.instances()[souk_id]["created_by"]
            if not self.may_replace_keys(engine, person, creator):
                raise PermissionError(
                    "only someone this Souk's rule lets set its keys sets its own jar"
                )
            lease = f"{souk_id}/"
        else:
            raise ValueError('scope must be "member" or "souk"')
        if "cookies" in args:
            [stored] = self.browser(lease, ("/jar/set", {"cookies": args["cookies"]}))
            return {"lease": lease, "cookies": stored["cookies"]}
        [held] = self.browser(lease, ("/jar/get", {}))
        return {
            "lease": lease,
            "cookies": [
                {
                    "name": c["name"],
                    "domain": c["domain"],
                    "expires": None if c.get("session") else c["expirationDate"],
                }
                for c in held["cookies"]
            ],
        }

    def browser_check(self, souk_id: str, url: str) -> JSON:
        """Dev only: an operator loads a page through the Souk's own lease to see whose session
        its jar holds. Answers the page's final address, title and the @handles its text shows."""
        if souk_id not in self.engines:
            raise ValueError("no such Souk")
        navigated, page = self.browser(
            f"{souk_id}/", ("/navigate", {"url": url}), ("/eval", {})
        )
        return {
            "status": navigated["result"]["status"],
            "final_url": navigated["result"]["finalUrl"],
            "title": page["title"],
            "handles": sorted(set(re.findall(r"@\w{1,15}\b", page["text"]))),
        }

    def member_name(self, e: Engine, person: str, name: str) -> str:
        """A name person may take in e, joining or renaming: the host's checks alone decide.
        The caller holds e's delivery lock, so no one else takes it meanwhile."""
        name = name.strip()
        if not name.isprintable() or not 1 <= len(name) <= MEMBER_NAME_LIMIT:
            raise ValueError(f"a name is 1 to {MEMBER_NAME_LIMIT} printable characters")
        if name.casefold() in {"amin", "the amin"}:
            raise ValueError("Amin is this Souk's agent; pick another name")
        for other, member in e.rows("members").items():
            if other != person and name.casefold() in (
                other.casefold(),
                member.get("name", "").casefold(),
            ):
                raise ValueError("another member here has that name; pick another")
        return name

    def souk_rename(self, caller: Caller, args: RenameArgs) -> JSON:
        """A member's own name in a Souk, at once."""
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        with e.delivery_lock, self.store.transaction():
            members = e.rows("members")
            if person not in members:
                raise PermissionError("only a member may rename themself")
            name = self.member_name(e, person, args["name"])
            # A State event, as the host's own naming: replay rebuilds the same row.
            row = members[person].copy()
            row["name"] = name
            e.put("members", person, row)
        return {"souk_id": e.souk, "member_name": name}

    def souk_leave(self, caller: Caller, args: SoukArgs) -> JSON:
        """A member leaves at once: no program rule decides, and the program hears Left. Their
        invitations to the Souk end too, or souk_list would offer it again."""
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        with e.delivery_lock, self.store.transaction():
            e.receive(Left(Member(person), souk=e.souk, at=e.clock()), deliver=False)
            e.scoped.execute(
                "DELETE FROM invites WHERE souk=? AND email=(SELECT email FROM persons"
                " WHERE id=?)",
                (person,),
            )
        e.deliver()
        # After the program settled the leave (its credits, say): open cards go on without them.
        e.left_cards(person, at=e.clock())
        return {"souk_id": e.souk, "left": True}

    def souk_delete(self, caller: Caller, args: SoukArgs) -> Deleted | DeletePending:
        """A member asks for the host tool delete, which the Souk's program decides; allowed,
        the Souk goes in the same critical section, so nobody joins between the two."""
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            creator = self.store.instances()[e.souk]["created_by"]
        with e.delivery_lock:
            done = e.guarded(
                None,
                "delete",
                dict(by=person, creator=creator),
                call_id=f"delete:{uuid4()}",
                origin="member",
            )
            if done["state"] == "done":
                return self.remove_souk(e.souk)
        if done["state"] == "failed":
            # _complete_tool gives a finished call its result.
            raise ValueError(cast(JSON, done.get("result"))["error"])
        if done["state"] != "pending":
            raise PermissionError(done.get("reason") or "not allowed")
        e.deliver()
        self.wake.set()
        return {
            "souk_id": e.souk,
            "approval": "pending",
            "note": "This Souk's rule asks members first; it is deleted once they approve.",
        }

    def finish_ending(self, engine: Engine) -> None:
        """An allowed delete waiting on a run (an approval, the program's own call): the clock
        removes the Souk once no run is working, and looks again until then."""
        try:
            self.remove_souk(engine.souk)
        except ValueError:
            self.touch(engine.souk)
        except PermissionError:
            logging.info("Souk deletion withdrawn: %s", engine.souk)

    def retire_journeys(self) -> None:
        """Dev, once an hour: removes the Souks only journey logins ever made and joined, idle
        for JOURNEY_SECONDS; a passing journey deletes its own. Not on a preview, whose
        journeys move the clock."""
        hour = int(time.monotonic() // 3600)
        if (
            self.environment != "dev"
            or self.eval_clock_token
            or hour == self.retire_hour
        ):
            return
        self.retire_hour = hour
        for souk in self.store.host.journey_souks(self.clock() - JOURNEY_SECONDS):
            if self.frozen or self.handing:
                return
            try:
                self.remove_souk(souk)
                logging.info("souk_journey_retired %s", souk)
            except (ValueError, PermissionError):
                logging.exception("souk_journey_kept %s", souk)

    def remove_souk(self, souk_id: str, operator: bool = False) -> Deleted:
        """Every row of one Souk, once no run is writing to it; a public change record if the
        Souk had any, or if an operator deleted it. Idempotent for others: a second caller finds
        it gone. A deletion the host's own rule allowed is checked again here: nobody else may
        have joined since."""
        # A Souk whose engine failed to build has none, and nothing running.
        engine = self.engines.get(souk_id)
        refused = None
        with (
            engine.delivery_lock if engine else nullcontext(),
            self.store.transaction(),
        ):
            if souk_id not in self.store.instances():
                if operator:
                    raise ValueError("no such Souk")
                return {"souk_id": souk_id, "deleted": True, "note": DELETED}
            # An active run still writes to the Souk; a pending card or queued run doesn't.
            runs = self.store.rows("runs", souk_id).values()
            if any(r["state"] == "active" for r in runs):
                raise ValueError("this Souk has an active run; try after it ends")
            ending = self.store.row("souks", souk_id, "ending") or {}
            if (
                engine
                and not operator
                and ending.get("fallback")
                and engine.ever_members().difference({ending.get("by")})
            ):
                engine.put("souks", "ending", {})
                refused = NO_DELETE_RULE
            else:
                ref = souk_ref(souk_id)
                recorded = (
                    self.store.records
                    and self.store.db.execute(
                        "SELECT 1 FROM change_records WHERE body LIKE ? LIMIT 1",
                        (f'%"{ref}"%',),
                    ).fetchone()
                )
                self.store.delete(souk_id)
                self.engines.built.pop(souk_id, None)
                self.runners.pop(souk_id, None)
                if self.store.records and recorded:
                    self.store.records.append("souk_deleted", {"souk": ref})
                if self.store.records and operator:
                    self.store.records.append("operator_deleted", {"souk": ref})
        if refused:
            raise PermissionError(refused)
        if self.traces:
            self.traces.forget(souk_id)
        if self.models and hasattr(self.models, "erase_souk"):
            try:
                self.models.erase_souk(souk_id)
            except (OSError, RuntimeError, ValueError):
                logging.exception("souk_runtime_erase_failed %s", souk_id)
        return {"souk_id": souk_id, "deleted": True, "note": DELETED}

    def idle_souks(self, days: float) -> list[JSON]:
        """For operators: Souks with no event for more than this many days, largest log first.
        Read-only: an idle Souk costs only its rows, and nothing here deletes it."""
        if not days >= 0:
            raise ValueError("days must be a nonnegative number")
        now = self.clock()
        rows = self.store.host.idle_souks(now - days * 86400)
        return [
            dict(r)
            | {
                "listed": bool(r["listed"]),
                "loaded": self.engines.built.get(r["souk_id"]) is not None,
                "not_working_since": not_working_since(
                    self.store.scoped(r["souk_id"]), now
                ),
            }
            for r in rows
        ]

    def debug_request(self, souk_id: str, args: object) -> JSON:
        """An operator asks to read one Souk's log, run traces and files: the host tool
        debug_read, which that Souk's program decides like any call."""
        e = self.engines.get(souk_id)
        if e is None:
            raise ValueError("no such Souk")
        if not isinstance(args, dict) or not args.keys() <= {"question", "days"}:
            raise ValueError("a request takes question and, optionally, days")
        # A decoded JSON object, whose keys are text.
        request = cast(JSON, args)
        question = request.get("question")
        days = request.get("days", DEBUG_DEFAULT_DAYS)
        if not isinstance(question, str) or not question.strip():
            raise ValueError("question: what you are trying to find out, in words")
        if type(days) is not int or not 1 <= days <= DEBUG_DAYS:
            raise ValueError(f"days is a whole number from 1 to {DEBUG_DAYS}")
        until = self.clock() + days * 86400
        call: JSON = dict(question=question, days=days, until=until)
        done = e.guarded(
            None, "debug_read", call, call_id=f"debug:{uuid4()}", origin="operator"
        )
        e.deliver()
        self.wake.set()
        shown: JSON = dict(souk_id=souk_id, until=until)
        result = cast(Mapping[str, object], done)
        return shown | {
            k: result[k] for k in ("state", "call_id", "reason") if k in done
        }

    def debug_granted(self) -> set[str]:
        """The Souks whose debug_read grant is live."""
        return self.store.host.debug_granted(self.clock())

    def debug_read_logged(
        self, souks: Iterable[str], route: str, query: object
    ) -> None:
        with self.store.transaction():
            for souk in souks:
                self.store.scoped(souk).execute(
                    "INSERT INTO debug_reads (souk, at, route, query) VALUES (?,?,?,?)",
                    (self.clock(), route, json.dumps(query, sort_keys=True)),
                )
                if self.store.records:
                    self.store.records.append(
                        "operator_read",
                        {
                            "souk": souk_ref(souk),
                            # Which kind of read, without the ids in its path.
                            "route": re.sub(r"[0-9a-f-]{8,}|\d+", "{id}", route),
                        },
                    )

    def operator_files(self, souk: str) -> list[JSON]:
        """A Souk's attachments as its members sent them, by message_id and file_index, then
        each thread's workspace files as the runtime last saved them, by thread and path.
        shortcut: listing reads every thread's latest workspace snapshot; keep a list per
        snapshot if Souks with many threads make it slow."""
        e = self.engines.get(souk)
        if e is None or souk not in self.store.instances():
            raise ValueError("no such Souk")

        def saved(thread: str) -> dict[str, int]:
            # One thread's unreadable workspace must not hide the rest of the listing.
            try:
                # Asked only once the runtime runner set workspace.
                read = cast("Callable[[str], dict[str, int]]", e.workspace)
                return read(thread)
            except Exception:
                logging.exception("souk_operator_workspace_unreadable")
                return {}

        workspaces: list[JSON] = [
            dict(thread=thread, path=path, bytes=size)
            for thread in (sorted(e.rows("threads")) if e.workspace else ())
            for path, size in sorted(saved(thread).items())
        ]
        files: list[JSON] = []
        for r in self.store.scoped(souk).execute(
            "SELECT seq, thread, payload FROM events WHERE souk=? AND kind='Message'"
            " ORDER BY seq"
        ):
            raw_files = json.loads(r["payload"]).get("files")
            if not isinstance(raw_files, list):
                continue
            for i, f in enumerate(cast("list[object]", raw_files)):
                # A carried copy points at the message holding the bytes, listed there.
                if isinstance(f, dict) and isinstance(
                    data := cast(JSON, f).get("data_base64"), str
                ):
                    item = cast(JSON, f)
                    files.append(
                        dict(
                            message_id=r["seq"],
                            file_index=i,
                            thread=r["thread"],
                            filename=item.get("filename"),
                            mime_type=item.get("mime_type"),
                            bytes=len(data) * 3 // 4 - data[-2:].count("="),
                        )
                    )
        return files + workspaces

    def runs_outline(
        self, souk: str | None = None, since: float | None = None, limit: int = 50
    ) -> list[RunOutline]:
        """Runs that started since, newest first, as outlines with no member content: ids, times,
        states, the Souk's own model if it names one, and each step's kind, tool, seconds and
        error class. Read from the State events the host logs for runs and tool calls."""
        if not 1 <= limit <= 500:
            raise ValueError("limit is 1 to 500")
        since = self.clock() - 86400 if since is None else since
        found: dict[tuple[str, str], JSON] = {}
        calls: dict[tuple[str, str], tuple[JSON, float]] = {}
        for row in self.store.host.run_changes(since):
            if souk is not None and row["souk"] != souk:
                continue
            p: JSON = json.loads(row["payload"])
            body = cast(JSON, p["body"])
            key = (str(row["souk"]), str(p["id"]))
            if p["table"] == "tool_journal":
                calls[key] = body, float(row["at"])
                continue
            run = found.setdefault(key, dict(body=body, started=None, ended=None))
            run["body"] = body
            if run["started"] is None and body["state"] in ("active", "driven"):
                run["started"] = float(row["at"])
            if body["state"] in ("done", "failed", "interrupted"):
                run["ended"] = float(row["at"])
        steps: dict[tuple[str, str], list[JSON]] = {}
        for (s, call_id), (body, at) in calls.items():
            # A run's call ids start with the run's own id, "<seq>:<index>".
            run_id = ":".join(call_id.split(":")[:2])
            ended = body["state"] != "started"
            call_at = cast(float, body["at"])
            steps.setdefault((s, run_id), []).append(
                dict(
                    at=call_at,
                    kind="tool",
                    tool=body["tool"],
                    seconds=round(at - call_at, 3) if ended else None,
                    error=body.get("error_class", body["state"])
                    if body["state"] in ("failed", "unknown", "denied")
                    else None,
                )
            )
        outlines: list[RunOutline] = []
        for (s, id), run in found.items():
            started = cast(float | None, run["started"])
            if started is None:
                continue
            ended_at = cast(float | None, run["ended"])
            body = cast(JSON, run["body"])
            model_calls = cast(list[JSON], body.get("model_calls") or [])
            outline: list[JSON] = steps.get((s, id), []) + [
                dict(
                    at=m["at"],
                    kind="model",
                    seconds=m.get("seconds"),
                    error=m.get("error"),
                    where=m.get("where"),
                )
                for m in model_calls
            ]
            outlines.append(
                RunOutline(
                    souk=s,
                    thread=cast(str, body["thread"]),
                    run=id,
                    started_at=started,
                    seconds=None if ended_at is None else round(ended_at - started, 3),
                    state=cast(str, body["state"]),
                    error=cast(str | None, body.get("error_class")),
                    model=cast(str | None, body.get("model")),
                    steps=[
                        {k: v for k, v in step.items() if k != "at"}
                        for step in sorted(
                            outline, key=lambda step: cast(float, step["at"])
                        )
                    ],
                )
            )
        outlines.sort(key=lambda o: o["started_at"], reverse=True)
        return outlines[:limit]

    def operator_workspace_file(self, souk: str, thread: str, path: str) -> object:
        e = self.engines.get(souk)
        if e is None or e.workspace is None or thread not in e.rows("threads"):
            raise ValueError(
                "no file there: /api/operator/souks/<id>/files lists this Souk's files"
            )
        return e.workspace(thread, path)

    def operator_file(self, souk: str, message_id: int, file_index: int) -> JSON:
        event = self.store.event(souk, message_id)
        files = (event or {}).get("payload", {}).get("files") or []
        if (
            not event
            or event["kind"] != "Message"
            or not 0 <= file_index < len(files)
            or "data_base64" not in files[file_index]
        ):
            raise ValueError(
                "no file there: /api/operator/souks/<id>/files lists this Souk's files"
            )
        return files[file_index]

    def souk_debug(self, caller: Caller, args: SoukArgs) -> DebugGrants:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            now = self.clock()
            # A done debug_read's result is the grant tools.debug_read returned.
            done = [
                (j, cast(DebugGrantResult, j["result"]))
                for j in e.rows("tool_journal").values()
                if j["tool"] == "debug_read" and j["state"] == "done"
            ]
            grants = [
                DebugGrant(
                    question=r["question"],
                    approved_by=r["approved_by"],
                    granted_at=j["at"],
                    until=r["until"],
                    live=r["until"] > now,
                )
                for j, r in done
            ]
            reads = [
                DebugRead(at=r["at"], route=r["route"], query=json.loads(r["query"]))
                for r in e.scoped.execute(
                    "SELECT at, route, query FROM debug_reads WHERE souk=? ORDER BY at"
                )
            ]
            names = self.store.member_names(e.souk, grants)
        shown = DebugGrants(
            grants=sorted(grants, key=lambda g: g["granted_at"]), reads=reads
        )
        if person == self.store.instances()[e.souk]["created_by"]:
            with self.store.lock:
                routing: list[JSON] = [
                    {"run": r["id"], "thread": r["thread"], "evidence": r["routing"]}
                    for r in e.rows("runs").values()
                    if "routing" in r
                ]
            if routing:
                shown["routing"] = routing
        if names:
            shown["member_names"] = names
        return shown

    def souk_export_traces(self, caller: Caller, args: TraceExportArgs) -> JSON:
        """Export this Souk's run traces under its program's trace_export before_tool rule."""
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            creator = self.store.instances()[e.souk]["created_by"]
        raw = cast(JSON, args)
        call_args: JSON = {"by": person, "creator": creator}
        for key in ("run", "thread", "before", "limit", "after", "redact"):
            if key in raw and raw[key] is not None:
                call_args[key] = raw[key]
        with e.delivery_lock:
            done = e.guarded(
                None,
                "trace_export",
                call_args,
                call_id=f"trace_export:{uuid4()}",
                origin="member",
            )
        if done["state"] == "done":
            return {
                "souk_id": e.souk,
                "state": "done",
                "call_id": done["call_id"],
                **cast(JSON, done.get("result") or {}),
            }
        if done["state"] == "failed":
            raise ValueError(cast(JSON, done.get("result"))["error"])
        if done["state"] != "pending":
            raise PermissionError(done.get("reason") or "trace export not allowed")
        e.deliver()
        self.wake.set()
        return {
            "souk_id": e.souk,
            "state": "pending",
            "call_id": done["call_id"],
            "note": "This Souk's rule asks members to approve trace export first.",
        }

    def souk_revise(self, caller: Caller, args: ReviseArgs) -> JSON:
        person = caller["person"]
        if "name" in args:
            check_souk_name(args["name"])
        settings = {"listed", "name"} & args.keys()
        if "engage_notice" in args:
            if not args["engage_notice"]:
                raise ValueError("an engaged revision notice can't be released")
            with self.store.lock:
                instance = self.store.instances().get(args["souk_id"])
                if instance is None or instance["created_by"] != person:
                    raise PermissionError(
                        "only the creator may engage the revision notice"
                    )
                engine = self.engines[instance["id"]]
            with engine.delivery_lock, self.store.transaction():
                engine.engage_notice()
            (rest := args.copy()).pop("engage_notice")
            done: JSON = {"souk_id": engine.souk, "notice_engaged": True}
            return self.souk_revise(caller, rest) | done if len(rest) > 1 else done
        keyed = {"model_keys", "tool_keys"} & args.keys()
        if keyed and args.get("cancel"):
            raise ValueError("keys come alone or with a bundle, not with cancel")
        if keyed and "bundle" in args and "removes" not in args:
            with self.store.lock:
                engine = self.member_engine(person, args["souk_id"], preview=True)
            # The revision already in effect, sent again with its keys: the keys are the change.
            if in_effect(engine, args["bundle"]):
                args = args.copy()
                del args["bundle"]
        if keyed and "bundle" not in args:
            with self.store.lock:
                engine = self.member_engine(person, args["souk_id"], preview=True)
            result = self.replace_model_keys(engine, person, args)
            rest = args.copy()
            rest.pop("model_keys", None)
            rest.pop("tool_keys", None)
            return self.souk_revise(caller, rest) | result if settings else result
        if not ("bundle" in args or args.get("cancel") or settings):
            with self.store.lock:
                self.member_engine(person, args["souk_id"], preview=True)
            raise ValueError("provide bundle, cancel=true, listed and/or name")
        if "removes" in args and "bundle" not in args:
            raise ValueError("removes needs a bundle")
        if args.get("cancel") and "bundle" in args:
            raise ValueError("provide bundle or cancel=true, not both")
        current = self.engines.get(args["souk_id"])
        # Validation marks a revision `ruled` once it states its rule for revise; a program
        # without the mark is the creator's to revise, whatever its before_tool returns.
        if current and stored(current, current.program()[0]).get("ruled"):
            return self.request_revision(current, person, args)
        return self._revise_unruled(person, args, settings)

    def _revise_unruled(
        self, person: str, args: ReviseArgs, settings: set[str]
    ) -> JSON:
        with self.store.lock:
            instance = self.store.instances().get(args["souk_id"])
            if instance is None or instance["created_by"] != person:
                raise PermissionError("only the creator may revise")
            engine = self.engines.get(instance["id"])
        if engine is None:
            raise ValueError("this Souk failed to load; ask the operator")
        if args.get("cancel"):
            engine.cancel_revision()
            if not settings:
                return {"souk_id": engine.souk, "pending": None}
        bundle, tools = (
            self.validated_bundle(args["bundle"], engine)
            if "bundle" in args
            else (None, [])
        )
        if bundle is not None:
            check_dropped(engine, bundle, args)
            self.store_keys(
                engine.souk,
                self.model_keys(engine.souk, bundle["souk.py"], args.get("model_keys")),
                self.tool_keys(
                    engine.souk, tools, args.get("tool_keys"), bundle["souk.py"], bundle
                ),
            )
        with engine.delivery_lock, self.store.transaction():
            revision, effective_at = engine.program()[0], None
            if bundle is not None:
                revision = engine.install(
                    bundle["souk.py"],
                    created_by=person,
                    bundle=bundle,
                    deliver=False,
                    tools=tools,
                    ruled=True,
                )
                # install scheduled it, which recorded when it takes effect.
                effective_at = stored(engine, revision).get("effective_at")
            self.store.db.execute(
                "UPDATE instances SET listed=COALESCE(?, listed),"
                " name=COALESCE(?, name) WHERE id=?",
                (args.get("listed"), args.get("name"), engine.souk),
            )
        engine.deliver()
        self.wake.set()
        return {
            "souk_id": engine.souk,
            "revision": revision,
            "effective_at": effective_at,
        }

    def souk_discover(self, caller: Caller | None, args: DiscoverArgs) -> list[JSON]:
        with self.store.lock:
            found: list[JSON] = []
            now = self.clock()
            window = args.get("window")
            for id, instance in self.store.instances().items():
                # A Souk whose engine failed to build isn't listed, whatever its row says.
                if not instance["listed"] or (e := self.engines.get(id)) is None:
                    continue
                if "template" in args and RENAMED.get(
                    instance["template"], instance["template"]
                ) != RENAMED.get(args["template"], args["template"]):
                    continue
                # A range seek on events_member_activity; the plain directory counts the week.
                # An aggregate query always gives one row.
                row = cast(
                    "sqlite3.Row",
                    e.scoped.execute(
                        "SELECT COUNT(DISTINCT author) AS active_member_count, MAX(at) AS last_message_at "
                        "FROM events WHERE souk=? AND kind='Message' AND author IS NOT NULL "
                        "AND at>=? AND at<=?",
                        (now - (86400 if window == "day" else 7 * 86400), now),
                    ).fetchone(),
                )
                if window and not row["active_member_count"]:
                    continue
                activity: JSON = (
                    dict(row)
                    if window
                    else {"active_member_count": row["active_member_count"]}
                )
                rev_sha = e.program()[0]
                rev = stored(e, rev_sha)
                bundle = rev["bundle"]
                summary, roles = _discover_meta(
                    bundle["souk.py"], bundle.get("guide.md", "")
                )
                last = e.scoped.execute(
                    "SELECT at FROM events WHERE souk=? ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                found.append(
                    {
                        "souk_id": id,
                        "name": instance["name"],
                        "template": instance["template"],
                        "summary": summary,
                        "member_count": len(e.rows("members")),
                        "last_activity_at": last["at"] if last else None,
                        "not_working_since": not_working_since(e.scoped, now),
                        "roles": list(roles),
                        **disclosed(rev, e.template),
                        **revisions(e),
                        **activity,
                    }
                )
            if window:
                found.sort(
                    key=lambda row: (
                        row["not_working_since"] is None,
                        cast(int, row["active_member_count"]),
                        cast(float, row["last_message_at"]),
                    ),
                    reverse=True,
                )
                return found[:10]
            # A fixed order, not relevance: each member's own agent judges fit. A Souk
            # that isn't working sinks below every one that is.
            found.sort(
                key=lambda row: (
                    row["not_working_since"] is None,
                    cast(int, row["active_member_count"]),
                    cast(int, row["member_count"]),
                    cast(float, row["last_activity_at"] or 0),
                ),
                reverse=True,
            )
            return found

    def souk_join(self, caller: Caller, args: JoinArgs) -> JoinAnswer:
        person = caller["person"]
        e = self.engines.get(args["souk_id"])
        if e is None:
            raise PermissionError("not a listed Souk")
        if (
            len(json.dumps([args.get("note"), args.get("roles")]).encode())
            > MESSAGE_LIMIT
        ):
            raise ValueError("note and roles exceed 64 KiB")
        with e.delivery_lock:
            with self.store.lock:
                instance = self.store.instances()[e.souk]
                # A member already knows the Souk exists, listed or not; anyone else
                # learns nothing about an unlisted one.
                if person in e.rows("members"):
                    return {
                        "admitted": True,
                        "roles": e.rows("members")[person]["roles"],
                        "answer": "You're already a member, so this request and its note "
                        "went nowhere. " + REACH_THE_SOUK,
                    }
                if not instance["listed"]:
                    raise PermissionError("not a listed Souk")
                now = self.clock()
                if any(
                    row["kind"] == "JoinRequest"
                    and row["payload"]["requester"] == person
                    and row["at"] > now - JOIN_REQUEST_SECONDS
                    for row in e.store.events(e.souk)
                ):
                    raise ValueError(
                        "you asked to join this Souk in the last hour; wait for an answer"
                    )
            seq = e.receive(
                JoinRequest(
                    person,
                    args.get("note", ""),
                    tuple(args.get("roles", [])),
                    souk=e.souk,
                    at=now,
                )
            )
            member = e.rows("members").get(person)
            self.wake.set()
            return {
                "event_id": seq,
                "admitted": member is not None,
                "roles": member["roles"] if member else [],
                "answer": " ".join(["Joined.", *revisions(e).values()])
                if member
                else "You aren't admitted yet. This Souk's guide says how admission works; "
                "souk_list shows it if you're admitted later.",
            }

    def souk_repin(self, caller: Caller, args: ThreadArgs) -> object:
        person = caller["person"]
        with self.store.lock:
            engine = self.member_engine(person, args["souk_id"])
        return engine.repin(args["thread_id"], person)

    def souk_list(self, caller: Caller, args: JSON) -> list[MySouk | Invitation]:
        person = caller["person"]
        with self.store.lock:
            instances = self.store.instances()
            scope = caller and caller["souks"]
            rows = [
                MySouk(
                    souk_id=id,
                    name=instances[id]["name"],
                    label="",
                    template=instances[id]["template"],
                    roles=member["roles"],
                    person=person,
                    member_name=member.get("name", ""),
                )
                for id in self.store.host.memberships(person)
                if not scope or id in scope
                for member in [self.store.rows("members", id)[person]]
            ] + [
                Invitation(
                    souk_id=row["souk"],
                    name=instances[row["souk"]]["name"],
                    label="",
                    template=instances[row["souk"]]["template"],
                    roles=json.loads(row["roles"]),
                    invited=True,
                )
                for row in self.auth.invitations(person, instances)
                if not scope or row["souk"] in scope
            ]
        shown = labels((r["souk_id"], r["name"]) for r in rows)
        for r in rows:
            r["label"] = shown[r["souk_id"]]
        return rows

    def souk_accept(self, caller: Caller, args: AcceptArgs) -> JSON:
        person = caller["person"]
        e = self.engines.get(args["souk_id"])
        if e is None:
            raise PermissionError("No invitation to this Souk is waiting for you.")
        with e.delivery_lock:
            name = args.get("name")
            self.auth.accept(
                e, person, "" if name is None else self.member_name(e, person, name)
            )
        self.wake.set()
        with self.store.lock:
            return {
                "souk_id": e.souk,
                "name": self.store.instances()[e.souk]["name"],
                "roles": e.rows("members")[person]["roles"],
                **revisions(e),
            }

    def souk_guide(self, caller: Caller, args: SoukArgs) -> str:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"], preview=True)
            bundle = e.bundle(e.program()[0])
            roles = "Not declared"
            for node in ast.parse(bundle["souk.py"]).body:
                if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "ROLES" for t in node.targets
                ):
                    roles = ast.get_source_segment(bundle["souk.py"], node.value)
            instance = self.store.instances()[e.souk]
            guide = bundle.get("guide.md", "")
            head = (
                [f"# {instance['name']} ({e.souk})"]
                + ([origin] if (origin := created_from(instance)) else [])
                + model_disclosure(bundle["souk.py"])
                + network_disclosure(stored(e, e.program()[0]), e.template)
                + list(revisions(e).values())
                # The participant guide comes first: it is how a newcomer's agent takes part.
                + ([guide] if guide else [])
                + [f"## ROLES\n{roles}"]
            )
            kits = [
                e.kit_module(bundle, kit) for kit in declared_kits(bundle["souk.py"])
            ]
            tail: list[str] = [
                *driven_notice(bundle["souk.py"]),
                *(
                    str(n)
                    for k in kits
                    if "guide_notice" in k and (n := k["guide_notice"](e)) is not None
                ),
                SENDING,
                'To ask the Amin how to take part, send your question with kind "help".',
            ] + [
                f"## {path}\n{text}"
                for path, text in bundle.items()
                if path.startswith("prompts/") and path.endswith(".md")
            ]
        # Outside the store lock: it runs the program.
        rule = f"## Operators' reads\n{e.debug_rule()}"
        return "\n\n".join(head + [rule] + tail)

    def program_attestation(
        self, souk_id: str, nonce: str | None = None
    ) -> dict[str, object]:
        """Hardware TDX quote binding a listed Souk's active souk.py SHA-256."""
        if self.sealing is None:
            raise ValueError("this host has no hardware sealing/attestation key")
        with self.store.lock:
            e = self.engines.get(souk_id)
            inst = self.store.instances().get(souk_id)
            if e is None or not inst or not inst["listed"]:
                raise LookupError("unknown or unlisted Souk")
            revision, _ = e.program()
            souk_py = e.bundle(revision)["souk.py"]
            bundle_sha = sha256(souk_py.encode("utf-8")).hexdigest()
        doc = dict(self.sealing.attest_program(souk_id, bundle_sha, nonce=nonce))
        doc["revision"] = revision
        doc["souk_py"] = souk_py
        from program_audit import audit_information_flow

        doc["information_flow"] = audit_information_flow(souk_py)
        return doc

    @staticmethod
    def _pending_keys_view(e: Engine) -> JSON:
        pending_keys = cast(
            "PendingKeysRow | None", e.rows("souks").get("pending_keys") or None
        )
        if not pending_keys:
            return {}
        return {
            "pending_keys": dict(
                tool_keys=list(pending_keys.get("tool_keys", [])),
                model_keys=list(pending_keys.get("model_keys", [])),
                effective_at=pending_keys["effective_at"],
            )
        }

    def souk_program(self, caller: Caller, args: ProgramArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"], preview=True)
            bundle = e.bundle(e.program()[0])
            # The pending row, or None once it is empty: none is pending.
            pending = cast("PendingRow | None", e.rows("souks").get("pending") or None)
            pending_keys_view = self._pending_keys_view(e)
            member = person in e.rows("members")

            # souk.py first: a reader whose tool output is cut short still gets the program.
            # Member-side tools (client/) are for members, and in full only when asked for.
            full = member and args.get("client") is True

            def first(b: dict[str, str]) -> dict[str, str]:
                return {"souk.py": b["souk.py"]} | {
                    k: v for k, v in b.items() if full or not k.startswith(CLIENT)
                }

            def tools(b: dict[str, str]) -> dict[str, dict[str, str]]:
                listed = {
                    k: sha256(v.encode()).hexdigest()
                    for k, v in b.items()
                    if k.startswith(CLIENT)
                }
                return {"client_files": listed} if member and listed else {}

            if "revision" in args:
                # Any revision stored here, a published candidate included, for members to
                # read before they decide on it.
                row = e.rows("souks").get(args["revision"])
                if (
                    not row
                    or "bundle" not in row
                    or (
                        not member
                        and args["revision"] != e.program()[0]
                        and (not pending or args["revision"] != pending["program_sha"])
                    )
                ):
                    raise ValueError("no such revision of this Souk")
                return dict(
                    revision=args["revision"],
                    bundle=first(row["bundle"]),
                    **tools(row["bundle"]),
                    **disclosed(row, e.template),
                    candidate=bool(row.get("candidate")),
                    # A person ID is shown only to members, as in the member list.
                    **(
                        {"published_by": row.get("created_by")}
                        if person in e.rows("members")
                        else {}
                    ),
                )
            # A thread keeps the revision that opened it, and that program still reads the whole Souk.
            earlier = sorted(
                {
                    t["program_sha"]
                    for t in e.rows("threads").values()
                    if not t.get("help")
                }
                - {e.program()[0]}
            )
            if not member:
                earlier = [
                    sha for sha in earlier if not e.rows("souks")[sha].get("candidate")
                ]
            from program_audit import audit_information_flow

            origin = created_from(self.store.instances()[e.souk])
            return dict(
                bundle=first(bundle),
                **tools(bundle),
                **({"created_from": origin} if origin else {}),
                **disclosed(stored(e, e.program()[0]), e.template),
                information_flow=audit_information_flow(bundle["souk.py"]),
                revision=e.program()[0],
                earlier=[
                    dict(
                        revision=sha,
                        bundle=first(e.bundle(sha)),
                        **disclosed(stored(e, sha), e.template),
                    )
                    for sha in earlier
                ],
                notice=e.effective_notice(),
                notice_engaged=e.notice_engaged(),
                pending=(
                    dict(
                        revision=pending["program_sha"],
                        bundle=first(e.bundle(pending["program_sha"])),
                        **disclosed(stored(e, pending["program_sha"]), e.template),
                        **widening(e, pending["program_sha"]),
                        effective_at=pending["effective_at"],
                    )
                    if pending
                    else None
                ),
                **pending_keys_view,
            )

    def souk_drive_list(self, caller: Caller, args: SoukArgs) -> list[DrivenListing]:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            roles = e.rows("members")[person]["roles"]
            return [
                DrivenListing(
                    run_id=r["id"],
                    thread=r["thread"],
                    prompt=r["prompt"],
                    # A driven run's row always names its driver (Engine._apply_run).
                    driver=r.get("driver"),
                    until=r.get("until"),
                )
                for r in e.rows("runs").values()
                if r["state"] == "driven" and r.get("driver") in roles
            ]

    def souk_drive(self, caller: Caller, args: DriveArgs) -> DriveBrief:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        with e.delivery_lock:
            run = e.driven_run(args["run_id"], person)
            request: RunRequest = {**run, "context": e.agent_context(run)}
            revision = e.program(run["thread"])[0]
            now = e.clock()
            context = context_text(request, now)
            files, left_out = driven_files(e, request)
            # Kept with the run, as the record of what its driver was shown.
            driven: Driven = {
                **(run.get("driven") or {}),
                "context": context,
                "at": now,
            }
            e.put("runs", run["id"], {**run, "driven": driven}, run["thread"])
        tools = [
            DrivenTool(name=n, description=d.description, parameters=d.schema)
            for n in run["tools"]
            if not n.startswith("runtime.")
            for d in [e.definition(revision, n)]
        ]
        return DriveBrief(
            run_id=run["id"],
            thread=run["thread"],
            prompt=run["prompt"],
            until=run.get("until"),
            instructions=system_prompt(e.bundle(revision)[run["prompt"]], run, {}),
            context=context,
            files=files,
            left_out=left_out,
            tools=tools,
            refused_tools=[n for n in run["tools"] if n.startswith("runtime.")],
            next="Call each tool with souk_drive_call(souk_id, run_id, tool, args); end "
            "with souk_drive_finish(souk_id, run_id, transcript, receipt).",
        )

    def souk_drive_call(self, caller: Caller, args: DriveCallArgs) -> object:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        result = e.drive_call(
            args["run_id"], person, args["tool"], args.get("args") or {}
        )
        self.wake.set()
        return result

    def souk_drive_finish(self, caller: Caller, args: DriveFinishArgs) -> RunEnded:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        if len(args["transcript"].encode()) > TRANSCRIPT_LIMIT:
            raise ValueError(
                f"transcript exceeds {TRANSCRIPT_LIMIT >> 20} MiB; send a shorter one"
            )
        receipt = args.get("receipt")
        if len(json.dumps(receipt).encode()) > RECEIPT_LIMIT:
            raise ValueError(
                f"receipt exceeds {RECEIPT_LIMIT >> 10} KiB; souk.py drive finish --receipt "
                "leaves the calls' bodies out"
            )
        with e.delivery_lock:
            e.driven_run(args["run_id"], person)
        # Outside the locks: verifying a quote fetches Intel's collateral.
        checked = receipts.check(receipt) if receipt else None
        run = e.finish_driven(
            args["run_id"], person, args["transcript"], checked, receipt
        )
        if self.archive:
            # The same record a model run leaves, with the driver's calls in place of a trajectory.
            revision = e.program(run["thread"])[0]
            prompt = e.bundle(revision)[run["prompt"]]
            self.archive.save_run(e, run, prompt, [], None)
        self.wake.set()
        return {"run_id": run["id"], "state": run["state"]}

    def souk_inbox(self, caller: Caller, args: InboxArgs) -> list[InboxRow] | InboxPage:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            self.auth.read_inbox(person)
            if "since" not in args:
                return e.inbox(person)
            rows = e.inbox(person, args["since"])
            # The Souk's latest event, so the next read skips what this one already covered.
            seq = max([args["since"], *(x["seq"] for x in e.store.events(e.souk)[-1:])])
            return {"rows": rows, "seq": seq}

    def souk_send(self, caller: Caller, args: SendArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            thread = args.get("thread_id")
            if thread is not None and person not in e.rows("threads").get(
                thread, {}
            ).get("members", []):
                raise PermissionError(NOT_THREAD_MEMBER)
        at = self.clock()
        if len(args.get("text", "").encode()) > MESSAGE_LIMIT:
            raise ValueError("message text exceeds 64 KiB")
        # A kind reaches the Amin's prompt, where a line break could pose as another member.
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.get("kind", "message")):
            raise ValueError("kind is a short word: letters, digits, _ . or -")
        files = check_files(
            args.get("files", []), store=self.store, souk=e.souk, owner=person
        )
        sender = Member(**e.rows("members")[person])
        event = Message(
            sender,
            args["text"],
            tuple(files),
            args.get("kind", "message"),
            souk=e.souk,
            thread=thread,
            at=at,
        )
        seq = e.receive(event)
        self.wake.set()
        return {"event_id": seq}

    def webhook_input(
        self,
        souk: str,
        hook: str,
        headers: "Mapping[str, str]",
        body: bytes,
    ) -> Delivered:
        """Deliver an HMAC-SHA256 verified inbound webhook to a Souk declaring WEBHOOKS."""
        e = self.engines.get(souk)
        if e is None:
            raise KeyError("unknown souk")
        _, source = e.program()
        if hook not in declared_webhooks(source):
            raise KeyError(f"webhook {hook!r} is not declared in WEBHOOKS")
        secret = tool_keys.read(self.store, souk, f"webhook:{hook}")
        if not isinstance(secret, str) or not secret:
            raise PermissionError(
                f"webhook {hook!r} has no signing secret configured in tool_keys"
            )
        now = self.clock()
        data = webhooks.parse_delivery(
            hook, headers, body, secret.encode("utf-8"), now=now
        )
        source_name = f"webhook:{hook}"
        with e.delivery_lock, self.store.lock:
            if e.scoped.execute(
                "SELECT 1 FROM events WHERE souk=? AND kind='Input'"
                " AND json_extract(payload,'$.kind')=?"
                " AND json_extract(payload,'$.data.digest')=?",
                (source_name, data["digest"]),
            ).fetchone():
                return {"delivered": False}
            seq = e.receive(Input(source_name, data, souk=souk, at=now), deliver=False)
        e.deliver()
        self.wake.set()
        return {"delivered": True, "event_id": seq}

    def souk_answer(self, caller: Caller, args: AnswerArgs) -> EventId:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        at = self.clock()
        if len(json.dumps(args["value"]).encode()) > MESSAGE_LIMIT:
            raise ValueError("answer exceeds 64 KiB")
        e.answer(args["question_id"], person, args["value"], at=at)
        seq = next(
            x["seq"]
            for x in reversed(e.store.events(e.souk))
            if x["kind"] == "Answer"
            and x["payload"]["question"] == args["question_id"]
            and x["payload"]["member"] == person
        )
        self.wake.set()
        return {"event_id": seq}

    def souk_read(self, caller: Caller, args: ThreadArgs) -> list[InboxRow]:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            thread = args.get("thread_id")
            return e.read(thread, person)

    def souk_upload_check(self, caller: Caller, args: UploadCheckArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            eph = e.souk if self.store.is_ephemeral(e.souk) else None
        return {
            "missing": self.store.blobs.check(
                args["chunk_hashes"],
                ephemeral_souk=eph,
                souk=e.souk,
                owner=person,
            )
        }

    def souk_upload_chunk(self, caller: Caller, args: UploadChunkArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            ram_key = self.store.ram_key(e.souk)
            eph = e.souk if ram_key is not None else None
        try:
            raw = base64.b64decode(args["data_base64"], validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_base64 isn't valid base64") from None
        size = self.store.blobs.put_chunk(
            args["sha256"],
            raw,
            ephemeral_souk=eph,
            ram_key=ram_key,
            souk=e.souk,
            owner=person,
        )
        return {"sha256": args["sha256"], "size": size}

    def souk_upload_commit(self, caller: Caller, args: UploadCommitArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            ram_key = self.store.ram_key(e.souk)
            eph = e.souk if ram_key is not None else None
        return self.store.blobs.commit(
            souk=e.souk,
            owner=person,
            filename=args["filename"],
            mime_type=args["mime_type"],
            chunk_hashes=args["chunk_hashes"],
            total_size=args["total_size"],
            sha256=args["sha256"],
            ephemeral_souk=eph,
            ram_key=ram_key,
        )

    def _authorized_file(
        self, caller: Caller, souk_id: str, message_id: int, file_index: int
    ) -> JSON:
        person = caller["person"]
        mine = dict(message_id=message_id, file_index=file_index)
        with self.store.lock:
            e = self.member_engine(person, souk_id)
            event = e.store.event(e.souk, mine["message_id"])
            # Their own, or released to them: nobody gets another member's file otherwise.
            if not (
                event
                and event["kind"] == "Message"
                and event["payload"]["sender"]["person"] == person
                or any(
                    o["kind"] == "Output"
                    and person in o["payload"]["recipients"]
                    and any(
                        {k: f.get(k) for k in mine} == mine
                        for f in o["payload"].get("files", ())
                    )
                    for o in e.store.events(e.souk)
                )
            ):
                raise PermissionError(
                    "that file isn't one of yours or one released to you"
                )
            return views.attachment(e.store, e.souk, **mine)

    def souk_file(self, caller: Caller, args: FileArgs) -> JSON:
        file = self._authorized_file(
            caller, args["souk_id"], args["message_id"], args["file_index"]
        )
        if "upload_id" in file:
            upload_id = str(file["upload_id"])
            manifest = self.store.blobs.read_manifest(upload_id)
            size = int(cast(int, manifest["size"]))
            chunks = cast("list[str]", manifest["chunk_hashes"])
            if size > INLINE_DOWNLOAD_LIMIT:
                return {
                    "filename": file["filename"],
                    "mime_type": file["mime_type"],
                    "upload_id": upload_id,
                    "sha256": manifest["sha256"],
                    "size": size,
                    "chunk_count": len(chunks),
                }
            raw = self.store.blobs.read_bytes(
                upload_id, ram_key=self.store.ram_key(args["souk_id"])
            )
            return {
                "filename": file["filename"],
                "mime_type": file["mime_type"],
                "data_base64": base64.b64encode(raw).decode("ascii"),
            }
        return {k: file[k] for k in ("filename", "mime_type", "data_base64")}

    def souk_file_chunk(self, caller: Caller, args: FileChunkArgs) -> JSON:
        file = self._authorized_file(
            caller, args["souk_id"], args["message_id"], args["file_index"]
        )
        if "upload_id" not in file:
            raise ValueError("this attachment is inline; fetch it with souk_file")
        digest, data, count = self.store.blobs.read_chunk(
            str(file["upload_id"]),
            args["chunk_index"],
            ram_key=self.store.ram_key(args["souk_id"]),
        )
        return {
            "chunk_index": args["chunk_index"],
            "chunk_count": count,
            "sha256": digest,
            "data_base64": base64.b64encode(data).decode("ascii"),
        }

    def souk_invite(self, caller: Caller, args: InviteArgs) -> InviteSent:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
        at = self.clock()
        sender = Member(**e.rows("members")[person])
        roles = declared_roles(e.program()[1])
        if not set(args["roles"]) <= set(roles):
            raise ValueError(f"roles must be among {', '.join(roles)}")
        # Programs key invitees on the normalized email. A person ID resolves to it, so it
        # works only for someone who asked to join: anyone sharing a thread sees IDs, and
        # their own program would otherwise be told the email behind any of them.
        target = args["email_or_person"]
        row = self.store.db.execute(
            "SELECT email FROM persons WHERE id=?", (target,)
        ).fetchone()
        asked = row and any(
            x["kind"] == "JoinRequest" and x["payload"]["requester"] == target
            for x in e.store.events(e.souk)
        )
        try:
            email = (
                row["email"]
                if row and asked
                else normalize(target, self.auth.test_code)
            )
        except ValueError:
            raise ValueError(
                "email_or_person must be an email address, or the person ID in a join "
                "request to this Souk, as the program's notice of that request names it. "
                "A person ID seen anywhere else, such as a thread's members, referred_by or "
                "recipients, can't be invited: ask that person for their email"
            ) from None
        # Programs post a bond before admitting, and a second invite admits nobody, so
        # it goes no further. It looks like any invite: this must not reveal who's in.
        members = {
            row["email"]
            for member in e.rows("members")
            for row in self.store.db.execute(
                "SELECT email FROM persons WHERE id=?", (member,)
            )
        }
        if (
            email in members
            or e.scoped.execute(
                "SELECT 1 FROM invites WHERE souk=? AND email=?", (email,)
            ).fetchone()
        ):
            return INVITE_SENT
        event = Invite(
            sender,
            email,
            tuple(args["roles"]),
            souk=e.souk,
            at=at,
        )
        e.receive(event)
        self.wake.set()
        return INVITE_SENT

    def souk_invite_link(self, caller: Inviter, args: InviteLinkArgs) -> JSON:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            return self.invite_link(e, person, args, caller["origin"])

    def souk_invite_links(self, caller: Caller, args: SoukArgs) -> object:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            return self.auth.links(e.souk, person)

    def souk_invite_link_revoke(self, caller: Caller, args: LinkRevokeArgs) -> object:
        person = caller["person"]
        with self.store.lock:
            e = self.member_engine(person, args["souk_id"])
            return self.auth.revoke_link(e.souk, person, args["link_id"])

    def network_link(
        self, inviter: str, origin: str, args: Mapping[str, object]
    ) -> JSON:
        link = self.auth.network_link(
            inviter, email=args.get("email"), days=args.get("days")
        )
        return {
            "url": f"{origin}/invite/{link.pop('token')}",
            "note": "Whoever has this link can use it, once, so send it privately.",
            **link,
        }

    def souk_network_invite(self, caller: Inviter, args: NetworkInviteArgs) -> JSON:
        person = caller["person"]
        return self.network_link(person, caller["origin"], args) | {
            "left": self.auth.network_invites_left(person)
        }

    def operator_invites(self, origin: str, args: object) -> list[JSON]:
        """An operator's network invite links: where a host's inviter chains start."""
        if not isinstance(args, dict) or not cast(JSON, args).keys() <= {
            "count",
            "days",
        }:
            raise ValueError("network invites take count and, optionally, days")
        raw = cast(JSON, args)
        count = raw.get("count", 1)
        if type(count) is not int or not 1 <= count <= 100:
            raise ValueError("count is a whole number from 1 to 100")
        return [
            self.network_link(OPERATOR, origin, cast(NetworkInviteArgs, raw))
            for _ in range(count)
        ]

    def souk_invite_accept(self, caller: Caller, args: InviteAcceptArgs) -> LinkUsed:
        person = caller["person"]
        return self.accept_link(
            person,
            args["link"],
            only_primary=bool(args.get("only_primary", False)),
            name=args.get("name"),
        )

    def mcp(
        self, grant: Caller | str | None, message: object, origin: str | None = None
    ) -> tuple[int, JSON | None]:
        if (
            not isinstance(message, dict)
            or cast(JSON, message).get("jsonrpc") != "2.0"
            or not isinstance(cast(JSON, message).get("method"), str)
        ):
            return 400, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
        request = cast(JSON, message)
        if "id" not in request:
            return 202, None
        reply: JSON = {"jsonrpc": "2.0", "id": request["id"]}
        params = request.get("params", {})
        if not isinstance(params, dict):
            return 200, reply | {"error": {"code": -32602, "message": "Invalid params"}}
        params = cast(JSON, params)
        method = request["method"]
        if method == "initialize":
            version = params.get("protocolVersion")
            result: JSON = {
                "protocolVersion": version if version in VERSIONS else "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "souk", "version": SOUK_VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": name,
                        "description": description,
                        "inputSchema": {
                            "type": "object",
                            "properties": props,
                            "required": required,
                        },
                    }
                    for name, (description, props, required, _) in TOOLS.items()
                ]
            }
        elif method == "tools/call":
            try:
                value = self.call(
                    grant,
                    params.get("name"),
                    params.get("arguments", {}),
                    origin,
                )
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": value
                            if isinstance(value, str)
                            else json.dumps(value),
                        }
                    ]
                }
            except (PermissionError, KeyError, ValueError, TypeError) as error:
                return 200, reply | {
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"Error: {error}"}],
                    }
                }
        else:
            return 200, reply | {
                "error": {"code": -32601, "message": f"Unknown method {method}"}
            }
        return 200, reply | {"result": result}
