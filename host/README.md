# Souk host

The host executes Souk programs and enforces member access.
[How Souk works](../docs/how-souk-works.md) explains the mechanism.

## Modules

- [api.py](api.py): Member tools, authorization and MCP dispatch.
- [anthropic_proxy.py](anthropic_proxy.py) & [openai_proxy.py](openai_proxy.py): Host-side stdio inference proxies injecting multi-seat OAuth / API credentials in enclave RAM with 429/401 failover and exfiltration header blocking.
- [auth.py](auth.py): Email proof, identities, API keys and invite links.
- [calls.py](calls.py): Tool guards, approvals, execution and journal completion.
- [cli_harness.py](cli_harness.py): Out-of-TCB headless agent runners (`managed-agent`, `claude-code`, `codex`, `gemini`) confined inside gVisor sandboxes.
- [debug_archive.py](debug_archive.py): Asynchronous Souk, run and host-log archives, and the trace database operators search on Dev/Staging.
- [pg_backup.py](pg_backup.py): Seals the host SQLite store's 5-minute snapshots (and Dev/Staging trace dumps) under `dstack` keys into the operations bucket, and opens them for a restore ([deploy README](../deploy/README.md)).
- [program_audit.py](program_audit.py): Static AST information-flow, taint, query-cap, and Shannon bit-leakage auditor for `souk.py` bundles.
- [sealing.py](sealing.py): RFC 9180 HPKE request unsealing, hardware quote-bound sealing keys, and `EPHEMERAL = True` volatile TDX RAM room keys.
- [slim_runtime.py](slim_runtime.py) & [slim_web.py](slim_web.py): Dependency-free out-of-TCB `SlimAgentRuntime` and attested `web_fetch` / `web_search` MCP tools (`SOUK_RUNTIME=slim`).
- [engine.py](engine.py): Program installation, event delivery, actions and replay.
- [gvisor_sandbox.py](gvisor_sandbox.py): Docker/runsc workspaces and attested sandbox endpoints.
- [sandbox_pool.py](sandbox_pool.py): starts, replicates and stops sandbox CVMs as runs queue (Dev).
- [help.py](help.py): Private help threads, prompts and message carrying.
- [host.py](host.py): Host workers, clocks, instance loading, opt-in notices and shutdown.
- [lifecycles.py](lifecycles.py): Legal run, journal and approval transitions.
- [mail.py](mail.py): File and SES SMTP delivery of sign-in codes and opt-in notices.
- [oauth.py](oauth.py): OAuth 2.1 sign-in for `/mcp`: discovery, stateless client registration, PKCE codes and the token, an ordinary API key.
- [browser_fetch.py](browser_fetch.py): `web_fetch` through the attested browser CVM, checked against its quote.
- [model_verifier.py](model_verifier.py): Model connection certificate and attestation checks.
- [near_attestation.py](near_attestation.py): NEAR quote measurement extraction.
- [records.py](records.py): Change records at `/api/records`: each boot's quote and compose, signed with a key from dstack KMS and hash-chained; `souk history` checks them.
- [receipts.py](receipts.py): Checks a driven run's attest-proxy receipt: roots, quote, measurements.
- [repin.py](repin.py): Checks for value and outstanding timers before repinning.
- [runs.py](runs.py): Fair run scheduling, completion, deadlines and interruption.
- [runtime_natives.py](runtime_natives.py): Runtime tool middleware and Souk guard bridging.
- [runtime_runner.py](runtime_runner.py): Amin runner, tool profiles and trace archival.
- [runtime_session.py](runtime_session.py): Runtime settings, identities, provider setup and attachments.
- [sandbox.py](sandbox.py): Program validation and confined evaluation.
- [schedules.py](schedules.py): Cron validation and persisted schedule dispatch.
- [schema.py](schema.py): Tool argument validation.
- [serve.py](serve.py): Production host and runtime composition.
- [souk_sdk.py](souk_sdk.py): Program events, snapshots, actions and guards.
- [store.py](store.py): SQLite events, projections, transactions and cached reads. A Souk-keyed table is reached only through `Store.scoped(souk)`, which binds the Souk, or `HostQueries`, the intended crossings (ADR 0036; checked by `tests/store_scope.py`).
- [stats.py](stats.py): In-memory counts and timings for `/api/operator/stats` and the health flags; no content.
- [tool_fetch.py](tool_fetch.py): HTTPS requests program tools make through `fetch`.
- [tool_keys.py](tool_keys.py): Keys a Souk holds for its tools, sealed in the host database: fixed keys, and OAuth 2.0 grants it refreshes.
- [tools.py](tools.py): Trusted tool definitions, registry and native proxies.
- [views.py](views.py): Member reads, inboxes and selected Amin context.
- [web.py](web.py): HTTP transport, pages, request deadlines and connection limits.

## Engine API

`Engine(store, souk, sandbox=..., tools=..., clock=..., auth=...)` restores
recorded instances and recovers pending delivery. Supply trusted tools before
construction; kits register on first use.

| Method | Effect |
|---|---|
| `install(source, bundle=..., created_by=...)` | Pins the program, prompts and kit entry modules; schedules revisions under the running program's notice. |
| `receive(event)` | Persists and delivers an event. |
| `run_next(runner)` | Executes the next queued run, taking turns by sender, oldest first within each sender. |
| `advance(time)` | Activates due revisions and delivers deadlines, timers and schedules. |
| `read(thread, member)` | Returns only the member's permitted messages, outputs and receipts. |
| `inbox(member)` | Returns addressed outputs, cards, threads (with `amin_working_since` while an Amin run there is queued or working), private kit views and creator-only errors. |
| `replay()` | Evaluates recorded programs without repeating effects. |

The creator joins with the roles `CREATOR_ROLES` names, or none. Threads retain their program revision
unless explicitly [repinned](#repin) or opened with `follow=True`. Fair turn order is process-local; a restart
starts with the oldest queued run. Reusing an `open_thread` key adds missing members
to the named thread and removes none.

Program snapshots use `view_version=5`, which carries credits kit balances (`s.balances`) and excludes help threads and help
messages; ordinary messages carried into help retain their program-visible originals.
Only the sender's own help run can resolve help attachments.

`ToolDone.cause` identifies the event that issued the call, or the starting event
of an agent run. A failed, unknown, denied or rejected program call caused by a member message
gets a private failure notice unless its handler delivers an output.
The notice exposes only the tool and, for eligible calls, an error declared safe by
`plain_errors`. The cause is serialized only when present.

## Tools and schemas

`Tool(name, schema, run, internal=False, receipt_fields=(),
completed_required=(), plain_errors=(), program_only=False)` registers a trusted handler.
Local writes use `internal=True`: state changes and journal completion commit in
one Store transaction. External effects run outside that lock; an uncertain outcome
is never automatically retried. `program_only` excludes a tool from Amin calls.

Supplied fields are validated before `before_tool`; complete arguments are checked
before execution or approval. A `modify` result is validated and guarded again;
a second rewrite is denied. Approvals bind exact arguments and recheck the guard.
Reads pass the guard too. Invalid arguments return a code, field path and expected
type without echoing values; dynamic map keys appear as `*`.

Schemas describe types, object properties, required fields, arrays and enums;
`additionalProperties` constrains map values. Program-filled fields stay optional
in the model schema and appear in `completed_required` when execution needs them.
Native calls require the runtime's offered schema, including nullable `anyOf`
branches. Unconstrained JSON remains available for free-form evidence and metadata.

Only fields declared in `receipt_fields` enter public receipts. Never declare
private or sealed-derived fields public. Agent messaging recipients must belong
to the run thread, and a `post` without `thread` goes to the run's own thread, which
the first line of the run's context names; program actions retain their explicit sharing authority.
Reusing a journal ID with different tool arguments raises an error.

## Kits

A program declares `KITS = ("credits", ...)`. Each installed `souk_<kit>` module
provides `register(registry)` and optionally `member_view(engine, member)` and
`on_create(engine, bundle)`, and `check(source)`, which raises ValueError on a bad
declaration at creation and revision. The registry exposes `engine` and `source`.
Only declared kits load in the program sandbox. A revision pins each kit's entry
module under `kits/<name>.py`; the modules it imports belong to the host image and
therefore apply to every thread when that image runs. Program-specific helper modules
live inside the program bundle under `lib/*.py` alongside `contracts/*.sol` and `@tool`
functions rather than in host kits.

## HTTP and MCP surface

`api.Host(store, templates_directory, runner_factory, sandbox=..., sender=...,
environment=...)` loads recorded instances, and templates from the directory if one is given (tests,
previews, local hosts: `SOUK_TEMPLATES_DIR`) and from those an operator published, which the store
keeps (`publish_template`). The image holds none. A bundle holds `souk.py`, `guide.md`, prompts,
contract artifacts and members' tools under `client/` ([templates](../docs/how-souk-works.md#templates)).
Custom bundles carry no other Python files the host or sandbox runs and never run code in the host; a
program's own `@tool` functions run in the sandbox (`Engine.declared_tools`, checked
once at create or revise and stored with the revision). Call `host.close()` before
closing Store. Serve with `host.server(("127.0.0.1", 8080)).serve_forever()`.

Every member tool takes JSON at `POST /api/<tool_name>` with a bearer token.
`POST /mcp` supports `initialize`, `ping`, `tools/list` and `tools/call`.
`/mcp/` is the same endpoint.
An app that adds a remote MCP server by its address signs in with OAuth 2.1: a `401` from `/mcp`
names `/.well-known/oauth-protected-resource/mcp` (also served without `/mcp`), which names this
host as the authorization server at `/.well-known/oauth-authorization-server`. `POST /oauth/register`
registers a public client with no stored row: its client ID encodes its redirect URIs and name.
Each URI is one of the apps' exact callbacks (`oauth.APP_CALLBACKS`: Claude's
`/api/mcp/auth_callback` on `claude.ai` and `claude.com`, ChatGPT's
`/connector_platform_oauth_redirect`, OpenAI's `platform.openai.com/apps-manage/oauth`,
`https://chatgpt.com/connector/oauth/<id>`, and any comma-separated exact `https`
callbacks in `SOUK_OAUTH_CALLBACKS`), with no query, or `http` on `localhost` or `127.0.0.1`
with any port and path; any other path on those hosts, such as a custom GPT's, is refused. `GET /oauth/authorize` (PKCE `S256` only) shows a page where the person signs in with the
emailed code, which `POST /oauth/authorize` checks; every answer back carries `iss`.
`POST /oauth/token` (form-encoded) trades the code and its verifier for an ordinary 30-day API key
for all the person's Souks (listed and revocable at `/keys`) together with a 90-day rotating
`refresh_token` bound to the client; refreshing revokes the superseded key and issues a new pair,
and revoking the key at `/keys` or calling `souk_logout` also revokes its refresh token.
`GET /unsubscribe/<token>` shows a button whose `POST` stops `souk_notify` emails; a token never
changes, so every email's link keeps working.
The groups below follow the tool definitions in [api.py](api.py).

| Group | Tools | Purpose |
|---|---|---|
| Identity and keys | `souk_logout`, `souk_whoami`, `souk_notify`, `souk_keys`, `souk_key_revoke`, `souk_key_create` | Inspect identity, turn opt-in email about waiting cards and replies on or off, revoke credentials and manage keys through the keys-page session. |
| Authoring | `souk_templates`, `souk_reference`, `souk_create`, `souk_revise`, `souk_delete` | Read examples and the SDK, create a Souk, publish a revision, or ask to delete a Souk (the host tool `delete`, which its program decides). |
| Discovery and recovery | `souk_discover`, `souk_join`, `souk_repin` | Find listed Souks (or the top 10 active with `window=day` / `week`), request admission or recover an eligible thread. |
| Membership and reads | `souk_list`, `souk_accept`, `souk_rename`, `souk_leave`, `souk_guide`, `souk_program`, `souk_inbox`, `souk_debug` | Accept invitations, set my own name in a Souk, leave one at once (no program rule; it hears `Left`) and read authorized content; `souk_debug` lists what the Souk let operators read and each read they made. |
| Participation | `souk_send`, `souk_answer`, `souk_read`, `souk_file`, `souk_invite` | Send messages, answer cards, read threads, download attachments that are mine or released to me, and invite members. |
| Invite links | `souk_invite_link`, `souk_invite_links`, `souk_invite_link_revoke`, `souk_invite_accept`, `souk_network_invite` | Create, inspect, revoke and use invitation links; `souk_network_invite` makes a link into the host itself ([admission](../docs/how-souk-works.md#the-hosts-own-admission)). |
| Driven runs | `souk_drive_list`, `souk_drive`, `souk_drive_call`, `souk_drive_finish` | A member holding a run's driver role reads it as its Amin would, makes its guarded calls and ends it with a transcript ([how](../docs/how-souk-works.md#driven-runs)). |

Creation takes exactly one of `template` or `bundle`, plus optional `name`,
`listed` and `revision_notice`. A bundle maps relative paths to text and contains
`souk.py`. Only members ask to revise or change listing or name, the creator included. Who revises the program, its listing and its name, is the program's rule,
and every new program states one: `souk_revise` becomes a guarded `revise` call
(origin `"member"`) its `before_tool` decides, and the program may call `revise`
itself. Creation and revision refuse a program whose `before_tool` answers a member's
`revise` with a plain `allow()`, a fall-through rather than a rule. A program stored
before that rule gets the host's: the creator revises, member or not. A member's bundle the
rule refuses is kept as a candidate only if the rule would let the program schedule it
later, and is otherwise refused outright; candidates, re-sends included, are serialized at
most once per member per hour. `souk_revise` with `name` renames the Souk like `listed`: at
once, with no notice, stored on the instance row as listing is.
`souk_list` adds a `label` to each row: the name, followed by ` · ` and the start of the Souk ID
when another Souk in that person's list has the same name in any case.
Invalid bundles produce no instance or revision. Listing publishes metadata and
rules, not messages. Explicit revision reads by non-members allow only current
and pending bundles; previews also hide earlier thread bundles that were candidates.
Candidates remain stored because later decisions can still refer to them. Re-sends
update `staged_at` through the existing logged row update; event formats and old
readers remain compatible, and replay preserves the latest accepted publication time.

Only `admit` grants membership. Someone who requested admission or used an invite
link joins immediately when admitted; others receive an invitation and join on
`souk_accept`. Sign-in joins nothing. Program guards decide who may invite.
`admit` leaves a current member as they are; only the program's `set_roles` changes
their roles, recorded as a `members` State row that keeps their name.
Being asked a question does not grant thread membership.

`POST /api/webhook/<souk id>/<name>` accepts generic HMAC-verified inbound webhook deliveries
declared in `WEBHOOKS` and delivers them as `Input` events. Opted-in Souks using the [relay kit](../kit/relay/README.md) exchange
typed `Input(kind="relay")` messages through `Host.deliver_relay`
without cross-Souk store reads, and may spawn immutable child Souks with zero-copy blob grants via `relay.spawn`. `souk_invite_link` accepts optional `also` companion Souks (up to
3 the inviter belongs to), shown on `/invite/<token>` and joined on `souk_invite_accept` unless
`only_primary` is true. `open_thread(event=e)` carries a top-level `Input` as it carries a member's
message. Runs an `Input` starts have no member, so `RUN_BUDGET` doesn't count them.

`souk_send`, `souk_read` and `souk_repin` use `thread_id` for their thread argument.
Omit it from `souk_send` for a top-level message.

Files are inline `filename`, `mime_type`, `data_base64` objects. Images must decode
before logging. Receipts acknowledge acceptance, not completion. Invalid tokens
return 401. Tool refusals return 403 on `/api/<tool>`; MCP `tools/call` replies
return HTTP 200 with `isError: true` for refusals or bad arguments. Receipts omit arguments, arbitrary results,
errors and ledger deltas.

`GET /api/agent/connector` serves the standard-library connector, and `POST` to it or to
`/api/agent/skill` answers `{source}`, which `souk update` and `souk skill` read sealed. Its credentials
use mode 0600 under `SOUK_HOME` (default `~/.config/souk`); `SOUK_URL` and `SOUK_TOKEN`
override them. Lost write responses require inbox/state reconciliation, not resend.

`GET /api/health` needs no token and returns the fields `Host.health` in [host.py](host.py) builds,
with 503 when something is down; `GET /api/operator/idle?days=N`
lists Souks idle that long for operators. [Deployment](../deploy/README.md#health) describes both.
`POST /api/operator/templates` with `{name, bundle}` publishes a template, and with
`{name, delete: true}` removes it; each writes a `template` change record.
`POST /api/operator/network-invites` with `{count, days}` returns that many network invite links.
`POST /api/operator/souks/<id>/delete` with `{}` deletes that Souk once no run is active and writes
an `operator_deleted` change record: immediately under `SOUK_OPERATOR_READ=open` (Dev), or under
`SOUK_OPERATOR_READ=consent` (Staging/Prod, accepting the non-reading ops token) once silent for at
least 90 days, empty (>1h old with 0 members), or permanently unloadable.
`POST /api/operator/souks/<id>/request` asks that Souk for a `debug_read` grant; under
`SOUK_OPERATOR_READ=consent` the other operator reads need one ([deployment](../deploy/README.md#logs)).
The stats token reads `GET /api/operator/stats` and `GET /api/operator/runs-outline`, runs with no
content ([deployment](../deploy/README.md#stats)).

## Sign-in and keys

`POST /api/auth/code {email}` returns a challenge; `/api/auth/verify
{challenge_id, code}` returns `{person, token}`. Codes are single-use. Keys are
stored as digests; logout revokes the calling key. Wrong codes count against
their own challenge. Challenges and mail counters are process-local.

`SOUK_MAIL=ses` selects SES SMTP; `mail.FileSender(directory)` writes codes to files.
`SOUK_TEST_SIGNIN_CODE=1` permits `000000` for any address, only in dev/staging. Reserved test
addresses (`example.com/.org/.net`, `.test`, `.example`, `.localhost`) are never mailed; others
also receive a mailed code, and over-hourly-limit challenges remain unmailed.
A key may be read-only or scoped to named Souks. Only the keys-page email session
can create another key. See the [sign-in flow](../docs/how-souk-works.md#signing-in-api-keys-and-invite-links).

## Limits

| Boundary | Value | Source |
|---|---|---|
| Program CPU | 2 s, excluding interpreter startup | `sandbox.CPU_SECONDS` |
| Program wall clock | 10 s | `sandbox.TIMEOUT` |
| Linux address space | 1 GiB | `sandbox.MEMORY_LIMIT` |
| Program result | 16 MiB | `sandbox.RESULT_LIMIT` |
| Actions per evaluation | 64 | `sandbox.ACTION_LIMIT` |
| `souk.py` / any other bundle file | 256 KiB / 64 KiB | `sandbox.PROGRAM_LIMIT`, `FILE_LIMIT` |
| Program tool result and each fetched response | 64 KiB unless the tool's `limits` states `bytes`, at most 16 MiB | `engine.TOOL_LIMITS`, `TOOL_BYTES_CEILING` |
| Requests per program tool call | 32 and 25 s in all unless the tool's `limits` states `requests` or `seconds`; 5 redirects each | `engine.TOOL_LIMITS`, `tool_fetch.REDIRECTS` |
| Program-started network calls running at once, per Souk | 4; the rest wait their turn | `engine.PROGRAM_FETCH_CALLS` |
| Header a Souk's tool key goes in | `Authorization` (Bearer), `x-api-key`, `api-key`, `x-goog-api-key` | `tool_fetch.AUTH_HEADERS` |
| Fetch request URL / headers / body | 8 / 8 / 64 KiB | `tool_fetch.URL_LIMIT`, `HEADER_LIMIT`, `BODY_LIMIT` |
| Member message text | 64 KiB | `api.MESSAGE_LIMIT` |
| Souk name | 80 characters | `engine.NAME_LIMIT` |
| Member's own name (`souk_rename`) | 1 to 40 characters | `api.MEMBER_NAME_LIMIT` |
| Souks per creator | 100 | `api.SOUKS_PER_CREATOR` |
| People one person brings into the network by link | 5 | `auth.NETWORK_INVITES` |
| Runs the host starts on one person's say-so (help, and a Souk with no second member) | 50 per UTC day, 2 at once | `auth.RUNS_PER_DAY`, `RUN_SLOTS_PER_PERSON` |
| Nonmember join retry | 1 hour per Souk | `api.JOIN_REQUEST_SECONDS` |
| Decoded image, across frames | 50,000,000 pixels | `api.IMAGE_PIXELS` |
| Consecutive program actions without an outside event | 1,000 | `engine.MAX_PROGRAM_CHAIN` |
| Amin runs one member's messages start | 100 per rolling hour unless `souk.py` sets `RUN_BUDGET` | `engine.RUN_BUDGET`, `RUN_WINDOW_SECONDS` |
| Unfired timers per Souk | 1,000 | `engine.TIMERS_PER_SOUK` |
| Timer re-arm from its own handler chain | At least 60 s later | `engine.TIMER_REARM_SECONDS` |
| Schedules per revision | 10 | `schedules.MAX_SCHEDULES` |
| Schedule expression | 256 characters | `schedules.EXPR_LIMIT` |
| Request body | 16 MiB | `web.REQUEST_LIMIT` |
| Headers and body read deadline | 120 s | `web.REQUEST_READ_SECONDS` |
| Idle socket read | 10 s | `web.Handler.timeout` |
| Concurrent connections | 512; excess connections close | `web.MAX_CONNECTIONS` |
| Email address | 254 characters | `auth.normalize` |
| Code lifetime | 600 s | `auth.CHALLENGE_TTL_SECONDS` |
| OAuth authorization code | 120 s, single use | `auth.OAUTH_CODE_SECONDS` |
| OAuth client registration | 1–5 redirect URIs of at most 300 characters; name at most 80 | `oauth.register` |
| Code attempts | 5 | `auth.Auth.prove` |
| Code request spacing | 60 s per address | `auth.Auth.request` |
| Mailed codes per address | 5 per hour | `auth.CODES_PER_ADDRESS`, `MAIL_WINDOW_SECONDS` |
| Mailed codes host-wide | 300 per hour to addresses with no account, and a separate 300 to members' | `auth.CODES_PER_HOUR` |
| Opt-in notices | After 5 minutes unread (reading the inbox cancels it), 1 per person per hour; held while members' mail this hour is at 150 | `auth.NOTICE_DELAY_SECONDS`, `NOTICE_SECONDS`, `NOTICES_PER_HOUR` |
| Sign-in API key | 30 days | `auth.SIGNIN_KEY_DAYS` |
| Created key default / maximum | 90 / 365 days; minimum 1 day | `auth.DEFAULT_KEY_DAYS`, `MAX_KEY_DAYS`, `key_options` |
| Key label | 1–80 characters | `auth.key_options` |
| Keys-page session | 1 hour | `auth.SESSION_TTL_SECONDS` |
| Invite link default / maximum | 7 / 30 days; minimum 1 day | `auth.DEFAULT_LINK_DAYS`, `MAX_LINK_DAYS` |
| Invite uses | Default 1; positive integer | `auth.Auth.create_link` |

Read deadlines end before request processing and long polls. Program evaluation
holds the Souk delivery lock, not the global store lock. A child crash leaves the
event undecided; an exception or exceeded limit completes an empty fail-closed
decision, or denies a guard. Creator-only `ProgramError` rows do not enter program
state. Creation and revision reject unbound names in `souk.py`.

## Runs and the runtime runner

`runner_factory(engine)` returns a runner implementing `run(request, tool_executor)`.
Tests use `ScriptedAgent`. Production uses `AgentRuntime` and `RuntimeSession`;
[Runtime embedding](RUNTIME_SEAMS.md) owns profiles, natives, workspaces and settings.
The host uses `RUN_WORKER_CONCURRENCY` and keeps each thread serial. Four clock
workers (`host.CLOCK_WORKERS`) advance separate Souks, skipping busy delivery locks.

Both loops pass each interval but visit only Souks with something to do. Every log
append marks its Souk (`Store.touch`): the clock advances it on the next pass, and the
run workers try it until it has no queued run. After each visit `Engine.next_wake`
gives the earliest time its timers, question deadlines, revision notice or next cron
minute come due, and the clock returns then; a Souk with none of these and no new
events is not visited at all. A Souk's engine is built on its first use, so a start
builds none: it visits only the Souks `HostQueries.waking` finds with work, those with
open runs, calls, timers, deadlines, undelivered events, a pending revision or end, or a
current revision its clock has not yet found free of schedules (`instances.unscheduled`).

Normal program runs emit `RunFinished(run_id, prompt)`; interrupted runs emit
`RunInterrupted`. Help runs emit neither normal completion event nor program actions;
the host posts returned final text if needed and interrupts an unanswered run.
`AgentRunner` enforces `CONVERSATION_RUN_WORK_SECONDS` while waiting, raises
`RunDeadline`, and refuses subsequent agent calls. An external call already running
can still finish and deliver `ToolDone` after interruption.

The built-in `runs` tool ([runs.py](runs.py)) lists the engine's own non-help runs from
its log and reads one run's message items through `Engine.run_trace`, which the runtime
runner sets; see [how an Amin reads its past runs](../docs/how-souk-works.md#how-an-amin-reads-its-past-runs).

## Lifecycles

[lifecycles.py](lifecycles.py) defines legal transitions and unresolved states.
`Engine.put` rejects unknown states and illegal moves; replay rebuilds through Store.

- Runs move `queued` → `active` → `done`, `failed` or `interrupted`. A transient
  failure or a restart with no tool call, approval or question left behind can return
  to `queued`; a restart does so once, then reports `"host restarted"`.
  A driven run starts `driven` and ends `done` when its driver finishes it, or
  `interrupted` past its `until`, as its `RunInterrupted` says; a restart leaves it waiting.
- External calls move `started` → `done` or `unknown`. Internal calls finish
  `done` or `failed` transactionally; denied calls record `denied`, an Amin's with
  `args_hash` in place of its arguments; its receipt omits the reason.
- Approvals move `pending` → `authorized` or `rejected`; redelivery and execution
  record a terminal tool result. An authorized call can also be rejected.

[lifecycles.OPEN](lifecycles.py) identifies
queued/active/driven runs, started/unknown tools and pending/authorized approvals as blockers.

## Repin

`souk_repin(souk_id, thread_id)` is open to any member of that thread. A thread qualifies only after a
recorded `on_event` or `before_tool` failure under its pinned revision, or a refusal
of an action from the current revision because the thread is pinned.

The thread must have no unresolved run/tool/approval and no unexpired unanswered question.
Outside Dev, Staging and previews, neither the pinned nor the current program may declare a kit
that can hold value, and the thread must have used only tools admitted by [repin.py](repin.py)
and have no unfired timer. These checks fail closed because value may exist outside a
thread-local journal.

Checks, `ThreadRepinned`, the thread `State` update and a member notice naming who repinned commit
atomically. The host does not certify that the target revision is healthy.

A thread the program opened with `open_thread(..., follow=True)` needs no repin: when a
revision takes effect, or later at the thread's next event or action, it moves to the
revision in effect unless a run, tool call or approval in it is unresolved, with
`ThreadRepinned` (`follow: true`) and a fixed member notice. Opening it so is the
program's own statement that the thread's rules, value included, change with the program.

## Tests

From the repository root, after installing `host[test]`:

```sh
.venv/bin/python -m pytest -q -n 8 host/tests -p no:cacheprovider
```

HTTP tests need loopback listeners; chain tests need Anvil. Runtime integration
requires the pinned export and services: [runtime_real.sh](runtime_real.sh) and
[runner-tests.sh](../deploy/host/runner-tests.sh) describe the entry points.
`Sandbox(local_unconfined=True)` skips confinement only on macOS; on Linux every evaluation is confined.

## Member names

`Member.name` is display text; `Member.person` remains the action
handle. A member chooses it when joining (`name` on `souk_accept` or `souk_invite_accept`)
or with `souk_rename(souk_id, name)`, at once and with no program rule:
1 to 40 printable characters, unique in the Souk in any case, never `Amin`, `the Amin` or
another member's person ID (`Host.member_name`). Until then the host names them `Member n`,
n their place in the Souk's join order (`joined_at`, then person ID), past any name taken,
and stores it in the member State; a rename is a member State event too, so replay rebuilds it.
Unnamed rows receive names on first read, inside the store transaction. This is an
additive, replay-compatible State field: old events are unchanged, rebuilds retain
assigned names, and readers accept missing names.
Thread listings and approval cards include a name map only for IDs already in
those fields; approval arguments and their hashes remain unchanged. Amin context
gets the same mapping after sealed fields are removed. Existing pinned programs
keep their wording until revised; new template revisions use names in prose.
Wallet signatures and invite commands still use IDs because they are arguments.

### Model routing custody

A program may request `run(..., require_attested_e2ee=True)`. This requires the
configured loopback router and forbids a room model override or member driver. It fails closed if
that router cannot admit a provider with E2EE, enforced passing core checks, and a
current teep authorization. This controls model egress, not host storage, web tools,
sandbox egress or output release. The Workshop demonstration without this flag
still uses the host's ordinary policy and makes no provider-exclusion claim.

On router deployments, each strict run attempt gets a separate provider connection/model
alias. Unflagged runs retain the original identity, provider configuration and
workspace path, without routing registration, evidence fetches or routing row writes. That carries its policy across calls without changing other rooms' provider
priority. The host stores routing records in the run's existing JSON projection,
keyed by attempt token. `souk_debug` exposes them only to the room creator, alongside
the usual debug grants. Other members do not receive routing evidence. Pre-existing
runs have no routing field; absence means unverified, not an attestation success.
Pending/refused/evidence_unavailable are explicit statuses. A recorded response
contains actual attempted providers, policy, exact `waived_checks`, report SHA-256,
and per-core-check statuses, never the full teep report. These are host assertions,
not independently signed execution receipts. A registration failure raises a run
failure with backoff; a later evidence GET or persistence failure records its error text without
replacing the run outcome. Authenticated cleanup failures are recorded separately.

Compatibility: these optional run fields need no SQL migration. Old stored runs
remain readable. Deploy the host and router together: a new host with an old router
refuses registration before starting the run. Rolling back the host removes the
new enforcement, so never process strict-policy rooms on an older host. Per-attempt
runtime service identities add runtime rows; their retention follows the existing
runtime lifecycle and is not solved by room deletion. Full runtime integration,
including compaction preserving the model alias, requires the pinned runtime test
suite before deployment.

Routing evidence persistence failures fall back to an `evidence_unavailable` record.
If that write also fails, an explicit error log includes the routing token and both errors;
the completed run result survives, and router evidence is retained for recovery.
