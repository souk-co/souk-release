"""The `souk` module: the public contract for a Souk's program.

A bundle contains souk.py (the program), guide.md (what members send and what
happens, read with souk_guide), optional helper modules lib/<name>.py, prompt files
such as prompts/assess.md, for the chain kit contract artifacts and Solidity sources
such as contracts/Escrow.json and contracts/Escrow.sol, and, optionally, client/:
tools members run on their own machines (up to 1 MiB a file, 4 MiB in all), which members
download and the program and the Amin never see.
The bundle is public to members, and to anyone if listed (client/ to members only): use
made-up examples, never secrets. Define on_event(e, s) returning a list of actions, and
before_tool(c, s) returning a decision; s is a Souk snapshot in both functions.
Both are required: every action on_event returns, reply and post included, goes
through before_tool before it takes effect. The smallest complete program:

    from souk import Message, allow, reply

    ROLES = ("member",)

    def on_event(e, s):
        if isinstance(e, Message):
            return [reply(e.sender, "Received.")]
        return []

    def before_tool(c, s):
        return allow()

allow() for everything is enough while only the program acts. Once run() hands
the Amin tools, before_tool is what decides which of its calls go through.

Declarative router (Program)
----------------------------
For larger programs or default-deny egress policies, ``Program`` replaces long
``if/elif`` chains in ``on_event`` and ``before_tool`` while keeping static module
declarations (``ROLES``, ``KITS``, ``REVISION_NOTICE``, etc.) unchanged:

    from souk import Program, admit, allow, creator_only, deny, reply

    ROLES = ("member",)

    app = Program(
        revise=lambda c, s: creator_only(c),
        program_tools=("admit", "reply", "store"),
    )

    @app.on_join_request
    def on_join(e, s):
        return [admit(e.requester, ("member",))]

    @app.on_message(thread=None)
    def on_msg(e, s):
        return [reply(e.sender, "Received.")]

    on_event, before_tool = app.bind()

By default, ``Program`` is default-deny: any tool call not matched by a ``@app.guard``,
``revise``, ``program_tools`` (for ``origin == "program"``), or ``agent_tools``
(for ``origin == "agent"``) is denied. Pass ``default_decision=allow()`` only when you
explicitly want default-allow.

Declarations
------------
ROLES is a tuple or list of role names. CREATOR_ROLES names the roles the creator joins
with; without it the creator holds none and joins like anyone else.
SCHEDULES is an optional list of up to 10 cron(expr, name), using five-field UTC cron.
KITS is an optional literal tuple drawn from allocation, anchor, budget, chain, credits,
decisions, diagnostics, driver, github, governance, relay, x;
import a declared kit as souk_<name> (see kit/<name>/README.md). A program on a chain
states it: CHAIN_ID, CHAIN_RPC (its public https:// JSON-RPC URLs; Dev and Staging
also run a test chain, ID 31337, that needs none), CONTRACT (an artifact in its bundle,
deployed at creation by the Souk's own signer with the literal CONTRACT_ARGS, where
"signer" and "token" stand for that signer and TOKEN), or CONTRACT_ADDRESS for a
contract that exists, and TOKEN only if it settles in one. Off the test chain the contract
deploys once members fund the signer and a member sends kind "deploy" (kit/chain/README.md).
REVISION_NOTICE is a literal nonnegative integer of seconds, required with kits that
can hold value and otherwise defaulting to zero; a notice fixed at creation takes
precedence. Who changes the program is the program's rule, and every new program states
one: before_tool decides each revise call, for example with the governance kit

    def before_tool(c, s):
        if c.tool == "revise":
            return governance.creator(c)

or with a rule of its own returning deny, approve_by or a kit rule; a plain allow() is a
fall-through, not a rule, and creation refuses it. A program stored before this rule gets
the host's: the creator revises, with the notice. See docs/how-souk-works.md for the
revision mechanism and its link to the host's revision and repin rules.
RUN_BUDGET is an optional literal positive integer, declared once without an
annotation: how many Amin runs one member's
messages may start in a rolling hour, counting help runs and runs the program starts
for that member's message or a call it caused. None turns the budget off; absent,
the host's generous default applies. Past it the host queues no run, tells the
member when they can ask again, and sends the program RunInterrupted with
reason="run budget". Runs with no member behind them are outside it.

Events
------
Every event has souk (ID), thread (ID or None), at (Unix seconds), and id (event
sequence number); Event is their common base. Member has person (ID), roles,
referred_by (person ID or None), joined_at (Unix seconds), and name (display text).
name is the one the member chose, joining or with souk_rename, unique within this Souk in
any case; until they choose, it is "Member n", n their place in this Souk's join order. Use name in prose;
keep person in records and action arguments. Old members receive stored names
on first read; old event payloads may omit name (default "").
- Message(sender: Member, text, files=(), kind="message"): a member's message.
  Files are metadata/reference dicts: message_id, file_index, and available
  filename, mime_type, name, sha256; s.attachment(file) reads one's bytes.
  Text is at most 64 KiB; attachments are bounded only by the 16 MiB request.
- Invite(sender: Member, invitee, roles=()): an invitation request, including
  use of an invite link from its maker. invitee is an address or person ID.
  Nobody joins unless the program answers with admit; souk_create and
  souk_revise warn when no admit( appears in its code.
- JoinRequest(requester, note="", roles=()): a signed-in non-member asks to
  join a listed Souk. requester is a person ID; note and roles grant no authority.
- Joined(member: Member): admission completes; invitations require acceptance,
  while a join request or invite-link admission joins immediately.
- Left(member: Member): the member left with souk_leave, which no rule can refuse.
  They are already out of s.snapshot["members"] and every thread; the program only
  reacts, for example settling what it holds for them.
- Tick(name): a declared schedule is due, with no thread.
- Timer(name): a set_timer deadline is due, in its target thread.
- Answer(question, member, value): a card receives an answer; question is its
  ID and member a person ID. Expiry emits member=None, value="expired".
- ToolDone(tool, args, result, origin, state="done", cause=None): a tool call
  completes or a program call is denied. state is done, failed, unknown (effect
  uncertain), or denied; cause identifies the event that caused the call or run,
  so s.message(e.cause) can retrieve its member message.
- RunFinished(run_id, prompt, driven=None, text=None): a program-started run completes
  normally; prompt is its bundle path; text is what the model wrote last outside any tool
  call, which no member sees unless the program posts it. Interrupted runs and host help
  runs do not emit this.
  For a driven run, driven is a dict: driver (person ID), transcript (the driver's
  own session text, as they sent it), receipt, and calls (each with tool, args, state
  and reason). receipt is None, or what the host found in the driver's attest-proxy
  receipt: verified is True only when every check held and the quote itself was
  verified, failed lists what stands in the way, calls counts the model calls the
  witness relayed, and commitments_ok, root_ok, report_data_ok, quote_ok, measurements,
  witness, witness_app_id, witness_tree_hash, witness_compose_hash, models_claimed and
  checked_at are the
  separate facts. The host refuses no receipt; a program that requires one checks
  e.driven["receipt"] and e.driven["receipt"]["verified"]. No receipt binds the
  transcript.
  The host shows the transcript to nobody; the program posts it where its rules say.
- RunInterrupted(run_id, runtime_ref=None, reason="host restarted"): a run
  stops after failure, or a restart after it made a tool call (one that made none
  runs again once), was refused by the run budget
  (reason="run budget"), or was driven and not finished by its until
  (reason="driver timeout"). runtime_ref is host runtime metadata; use
  run_id and reason to handle the interruption.

Actions
-------
Return actions from on_event; [] does nothing. Actions are applied in list order.
The view s a handler receives shows state from before the actions it returns: a flag
or record set by a returned action is visible only from the next event. Checking
    return [t.set_flag(f"accepted:{who}")] + (done() if all(t.flag(f"accepted:{m}") for m in pair) else [])
never fires on the last acceptance, because its own flag is not set yet; count the
current event yourself: all(m == who or t.flag(f"accepted:{m}") for m in pair).
Member arguments accept Member objects or person IDs; thread arguments accept
Thread objects or IDs. Cross-thread actions require the same program revision,
unless both revisions are the Souk's own or the target thread follows revisions
(every thread does until the creator engages the revision notice).
- admit(invitee, roles, referred_by=None): invite/admit the person or address
  into chosen declared roles. referred_by defaults to the Invite sender when
  answering an Invite; otherwise it is a member or person ID, or None.
- set_roles(member, roles): replace a joined member's roles with chosen declared
  roles; their name and membership stay. Who may ask for it, and when, is the
  program's own rule; the host grants nobody this power. admit leaves a
  current member as they are.
- run(prompt, see=("thread",), tools=(), files=None, network=None, driver=None,
  until=None, model=None, thread=None): queue an Amin run using a bundle prompt
  path and named tool allowlist, in the event's thread or, with thread, in a
  thread the program may act in, as for post: thread="new" is the thread an
  open_thread earlier in the same action list opened.
  see selects stored records: thread from this thread, sender from the triggering
  message's sender across threads, resident from Souk-wide resident records.
  Sealed top-level fields are omitted. files maps safe relative workspace paths
  to text, or to an attachment (an entry of any Message's files) whose bytes land
  at that path; souk/ and files/ are reserved for the bundle and visible attachments.
  Workspace files are seeded when workspace tools are enabled. network maps
  deny_out and optional allow_out to lists of rules; deny_out must be nonempty.
  The host passes these rules to the runtime. The gVisor provider accepts IPv4
  addresses/CIDRs and resolves allowed domains, but rejects wildcard domains.
  Omission uses the sandbox provider's default network access.
  driver names a declared role: the run is driven. No model runs it; a member
  holding that role drives it from their own agent outside the enclave, through
  the connector's souk_drive tools: they read the prompt, context and tool schemas
  the Amin would get, make its tool calls, each guarded by before_tool with
  origin "agent" as the Amin's are, and finish it with their session's transcript.
  Runtime tools are refused in a driven run: the driver works on their own machine.
  until is Unix seconds or None; a driven run unfinished by then ends with
  RunInterrupted(reason="driver timeout"), and the program decides what follows,
  for example run() again without a driver. A driven run shows whoever holds the
  role what the run would show the Amin, and from their agent it reaches that
  agent's model provider: a program that drives runs says so in its guide.
  model picks the run's model as a literal "<provider>:<model>", such as
  "anthropic:claude-opus-5-5"; omitted, the run uses this environment's default
  model. Providers are the runtime's catalog: openai, anthropic, gemini,
  deepseek, openrouter, bedrock. The host runs only models written literally in
  souk.py and tells members, in souk_program, souk_guide and souk_discover, which
  runs go to which provider. The Souk brings the key, unless the environment
  pays for that provider itself: souk_create or souk_revise
  takes model_keys={"anthropic": "<API key>"}, which goes straight to the
  runtime's encrypted store for this Souk's Amin and is never shown again. A run
  whose provider refuses the key or model is interrupted with that reason; it
  never falls back to the default model. A driven run takes no model.
- store(event, resident=False, sealed=(), key=None): store an Event or dict for
  runs to read. resident makes it available to see=("resident",); sealed names
  top-level fields hidden from the Amin, not from the program. key (a string, with
  resident=True) names the record: a later store with the same key replaces it, for
  runs and for s.resident(key) and s.resident_fields alike. Files may reference only
  the handled message's own attachments. A run reads each record whole: its
  fields as JSON (UTF-8, unescaped), and each multi-line text field after it
  verbatim. One record over 64 KiB that way stays out of the run's context, which
  says so: a run with workspace tools reads it whole at
  /workspace/records/<n>.txt, and a run without them is told it can't. The
  runtime shortens a whole context that outgrows its model's window to a
  preview, so a program that stores large records gives the run a workspace.
- reply(member, text, files=(), data=None): privately send text to one joined member.
- post(thread, text, files=(), data=None): send text to every member of that thread.
  files releases attachments (entries of any Message's files) to the recipients,
  who download each with souk_file. Nobody gets another member's attachment
  otherwise, and only the program releases one: the Amin's reply and post can't.
  data is a JSON object (at most 4 KiB) the recipients' clients read instead of
  parsing text, such as {"type": "locked", "until": 1796750000}: text is for people
  and may change freely, data is the program's contract with its clients, which its
  guide describes. Only the program attaches data; ask and propose take it too.
- open_thread(event=None, members=(), data=None, key=None, follow=False): open a
  thread of joined members with program-defined data. A key reuses the thread and
  adds members. event optionally carries a logged top-level member Message into
  it; omit it for an empty thread. A thread runs the revision it was opened under
  (see "Revisions and threads"); follow=True makes it run the one in effect.
- set_timer(at, name, thread=None): schedule Timer(name) at Unix seconds in the
  current or named thread. Rearming from a timer waits at least 60 seconds.
- ask(members, question, options=(), free_text=False, until=None): send a private
  card to each member. Answers must match an option unless free_text=True;
  set it explicitly for answers in words. until is expiry in Unix seconds or None.
- call(tool, *, thread=None, **args): invoke a tool through before_tool in the
  current or named thread; thread="new" targets the last open_thread in this
  action list. post and set_timer also accept "new" as a thread target.
- t.set_flag(name), t.clear_flag(name): set or remove a thread flag.
- t.clear(*findings): remove named records from the thread.

Decisions
---------
before_tool receives Call(tool, args, origin, thread, call_id). origin is
"program" for an action, "agent" for an Amin call, "member" for a member's
souk_revise or souk_delete, "operator" for debug_read, or "approved" when a call returns after
member approval. Guards run before effects, including reads.
The host tool revise changes this Souk's program, with no thread. A member's
souk_revise asks for it with revision (a bundle digest) or cancel=True, plus by and
creator (person IDs), notice (the seconds it would wait), replace=True and pending
(the pending revision it acts on; the call fails if that has changed). A plain allow()
lets only the creator's request through; the governance kit's rules allow others; the
program may call("revise", revision=...) itself, and the Amin never may. Allowed,
it schedules the revision after the notice, or after a longer notice the args name,
replacing a pending one only with replace=True; cancel clears the pending one. A
member's bundle awaiting approvals, or refused where the rule would let the program
schedule it later, stays a candidate members can read; otherwise it is refused.
The host tool delete ends this Souk permanently, with no thread. A member's souk_delete
asks for it with by and creator; the program may call("delete") itself, and the Amin never
may. Unlike revise, no rule is required, and a program rules on deletion only by naming the
tool (c.tool == "delete", or "delete" in a tuple it tests c.tool against): otherwise, or with a
plain allow(), a member may delete only a Souk nobody else has ever joined; unanswered
invitations end with it. A Souk that can never be deleted:
`if c.tool == "delete": return deny("This Souk is permanent.")`; one its members end by
majority: `if c.tool == "delete": return governance.majority(s.snapshot["members"])`.
The host tool debug_read is Souk's operators asking to read this Souk's log, run traces
and files, with origin "operator", no thread, and question, days (1 to 14) and until (Unix
seconds, days after the request). Allowed or approved, operators may read until then, and
each read is listed to members by souk_debug. A plain allow() asks every member with a card
that lapses at until; a member who joins later is asked too, and ends any grant given before
they joined. deny refuses, approve_by applies the program's own rule, and the governance
kit's open_to_operators() lets operators read without asking if the revision in effect took
effect before anyone but the creator joined; otherwise it asks every member too.
- allow(): permit the call.
- deny(reason): refuse it with a reason.
- modify(**args): replace the complete argument dict, validate it, and guard it
  again. A second modify is denied; an approved call cannot be modified.
- approve_by(members, options=("approve", "reject"), needed=None): require the
  named members to approve the exact arguments, all of them or any `needed` distinct
  ones. The first option approves; any other option rejects, and the call is
  rejected once too few are left to approve it. The resumed call is guarded again
  with origin="approved". wait=SECONDS makes the card lapse that long after it is
  issued, as an Answer valued "expired"; its row's until shows when.

State
-----
The snapshot already includes the event being handled. Accessors expose program
state, including private messages and sealed fields; they do not publish it.
Missing singular lookups return None unless specified otherwise.
Souk:
- member(person): Member by person ID; members_with(role): tuple of Members.
- name(person): a member's name, or the person ID of someone not a member, as after Left.
- referrers: dict mapping referred person IDs to their referrer's person ID.
- vouches: {member: {sponsor: credits}}, the live vouch bonds the credits kit holds
  for each joined member (empty without that kit), for weighting chains by stake.
- stakes: {person: credits}, what each person has locked in live credits bonds they
  own, vouch bonds included (empty without that kit).
- balances: {member: credits}, each member's spendable credits kit balance (empty without
  that kit).
- thread(id), thread_for(key): Thread by ID or reuse key.
- threads(): tuple of all program-visible Threads.
- message(id): Message by event ID; messages(thread): tuple of that thread's
  Messages (None selects top-level messages), in event order. They are the same
  objects on_event receives, with the same id.
- question(id): card dict; questions(thread): tuple of card dicts in a thread.
  Fields: id, thread, members (person IDs), prompt, options, free_text, until,
  answers ({person ID: value}), expired, proposal_id, and answered_at when answered.
- answers(question): Answers for that card ID, or None.
- resident_fields(*names): list of resident record dicts projected to those keys;
  missing fields are omitted, sealed fields remain accessible to the program.
- resident(key): the resident record last stored with that key, or None.
- attachment(file): the bytes of an attachment, given an entry of any Message's
  files; .decode() reads text. Reading the first time evaluates the handler again
  with it, so handlers stay pure; help messages' attachments aren't readable.
- posts(thread): tuple of Posts sent in that thread (None: top level), in order:
  replies and posts from the program and the Amin, and the host's own notices.
  Post has id, thread, at, text, to (person IDs), by ("program", "amin" or
  "host"), kind ("reply", "post" or None for the host's) and files (released
  attachments). Read only when called, as attachment() is.
Thread:
- id: thread ID; key: reuse key or None; members: tuple of Members;
  opener: opening sender's person ID or None; data: program-defined dict;
  created_at: Unix seconds.
- flag(name): bool indicating membership in the thread's flags.
- record(finding): latest record tool argument dict for that finding, or None;
  it contains finding, state, reason and any additional recorded fields.
- tool_fact(tool): latest journal result with state done, or None.
- tool_results(tool): list of all journal results with state done, oldest first;
  each result has the tool's own shape (see its kit reference).
Answers:
- complete: bool, true when every requested member has answered.
- all(value): bool, true when complete and every answer equals value.

Run tools
---------
Name allowed tools explicitly in run(tools=...). Each call goes through the guard.
Built-ins: reply(member, text), post(text, thread=the run's), ask and propose (members,
question, optional options/free_text/until/proposal_id/purpose), record(finding,
state, reason, plus program-defined fields), set_timer(at, name, thread=None).
ask/propose create cards; unlike the ask action, the tool defaults to free text
when options are omitted. record saves its argument dict under finding.
runs(thread=None, before=None, limit=20) lists this Souk's runs newest first, each
with run, thread, prompt, state, reason, started_at, seconds and calls counted by
tool and outcome; runs(run, thread=None, after=0) reads one run as its Amin saw it
(prompt, context, turns, calls, results), a page at a time, with next for after.
Past runs in other threads hold other members' private inputs: a program that
lists runs without guarding thread lets its Amin carry them across threads.
WORKSPACE_TOOLS contains runtime.execute, runtime.write_file, runtime.edit_file,
runtime.read_file, runtime.ls, runtime.glob, runtime.grep. Other runtime names:
runtime.web_search, runtime.web_fetch, runtime.read_attachment, which reads a
message's file or image by message_id and block_id. A run naming the old
runtime.read_message_file or runtime.read_message_image gets runtime.read_attachment;
its calls keep the old name in guards and the journal.
Their schemas come from the runtime. Declared kits
supply additional tools documented in kit/<name>/README.md; kit tools run in the
host, and souk_guide names the outside addresses they reach.

Program tools
-------------
A program may define its own tools: decorate a function with tool(description,
parameters), where parameters is a JSON Schema object using type, properties,
required, items, enum, anyOf, additionalProperties and description. The function's
name is the tool's name: lowercase letters, digits and underscores, never a host
tool's. It runs like a hook, in the sandbox with the same limits, receives
Call(tool, args, origin, thread, call_id) and the snapshot, and returns a dict
the caller gets as the result. Name it in run(tools=...) or call it with
call(name, ...): before_tool guards it, the journal records its result and the
program receives ToolDone, as for any tool. An exception or a result that is not
a dict, or more than its bytes limit (below), fails the call with the exception's type
and line or the size, nothing more. Declarations are checked once, at creation or revision.
tool(..., network=["api.example.com", "*.example.org"]) lets the tool call
fetch(url, method="GET", headers=None, body=None), which returns dict(status,
content_type, text). The host makes the request outside the sandbox, then runs the
tool again from the start with the responses so far, so a tool must make the same
requests each time. The Amin's call in a run returns when the requests finish. A
program's own call(...) or an approved call to such a tool returns at once: the host
makes its requests on its own, without holding up the Souk's other events, and the
program receives the result as the call's ToolDone; a restart in between ends it
unknown, and nothing is fetched again. Only https on port 443 to a listed host (*.domain: its subdomains,
two labels at least) on a public address; at most 8 KiB of URL, 8 KiB of headers and 64
KiB of body per request. Per call, a tool gets 32 requests, 25 seconds for all of them and
64 KiB for each response and for its result, unless it states its own:
tool(..., limits=dict(seconds=120, requests=200, bytes=1 << 20)) sets any of the three,
whole and positive, bytes at most 16 MiB (what the sandbox returns). The host frames the
request: Host, Content-Length, Transfer-Encoding and other hop-by-hop headers are
refused. A redirect is followed only to a listed host, without Authorization or Cookie
when the host changes, and never with a body. In a run whose network denies 0.0.0.0/0,
the host must also be in its allow_out, as for web_fetch. A refusal or failure fails
the call. A tool without network reaches nothing. The bundle is public, and so is any
key written in it. A key the Souk holds instead: tool(..., network=["api.example.com"],
auth="example") names it, souk_create or souk_revise takes tool_keys={"example":
"<key>"}, and the host adds Authorization: Bearer <key> to the tool's first request
(auth_header="x-api-key", "api-key" or "x-goog-api-key" sends the key itself in that
header; no other header takes it). The key goes only to the hosts the tool lists, never
on a redirect, and no refusal names a redirect's target; a key may be an OAuth 2.0 grant,
tool_keys={"example": {"token_url", "client_id", "client_secret", "refresh_token"}}, whose
access token the host refreshes at token_url, one of the tool's hosts; program code, members and the log never see
it, though a listed host that echoes requests would hand it back. The host tells
members, in souk_program, souk_guide and souk_discover, which hosts each network tool
sends data to and which of the Souk's keys it uses.

Three ways to run an Amin
-------------------------
- A model inside the run: run(...) with this environment's default model, or
  run(..., model="<provider>:<model>"). What the program shows the run goes to
  that model; members are told when it is a model the Souk picked.
- A person's agent driving the run: run(..., driver="<role>"). What the run would
  show its Amin goes to that member and from their agent to its model provider.
- Code only, with typed calls out: no run() at all. on_event validates members'
  input, keeps it in the Souk, and call()s its own network tools, which send only
  what the program builds, to the hosts they list; the replies come back as
  ToolDone for the program to check. Only those requests leave the enclave, so a
  program that builds them from typed fields alone sends no member's text.

    from souk import Message, allow, reply, run, tool

    PRICES = {"apple": 3, "pear": 4}

    @tool("Price of one item in cents.", {"type": "object",
          "properties": {"item": {"type": "string"}}, "required": ["item"]})
    def price(c, s):
        return {"cents": PRICES.get(c.args["item"])}

    def on_event(e, s):
        if isinstance(e, Message) and e.thread:
            return [run("prompts/quote.md", tools=["price", "reply"])]
        return []

    def before_tool(c, s):
        return allow()

Revisions and threads
---------------------
A thread runs the program revision it was opened under: its events, guards and run
prompts come from that bundle, and a later revision can neither act in it nor add
members to it, so members keep the rules they joined it under. Two exceptions. When
the program's own call("revise") scheduled the later revision, both are the Souk's
own and may act in each other's threads. And a thread opened with follow=True runs
the revision in effect: when one takes effect, after its public notice, the thread
moves to it and its members are told there, unless a run, an approval or a tool
call is still unresolved in it; it then moves at its next event, or when the
program acts in it. Opening a thread with follow=True is the program's statement,
readable in its bundle, that the thread's rules change with the program's,
value held in it included.

How an Amin remembers between runs
----------------------------------
Each run starts a new conversation. A program can opt in to a note using existing
record and store tools; record alone saves a finding for the program, not the
next run's context. In this example, prompts/work.md asks the Amin to call
record(finding="note", state="saved", reason="What to carry forward"). A later
message in the same thread starts another run, which reads the stored note:

    from souk import Message, ToolDone, allow, deny, run, store

    def on_event(e, s):
        if isinstance(e, Message) and e.thread:
            return [store(e), run("prompts/work.md", tools=["record"])]
        if isinstance(e, ToolDone) and e.tool == "record" and e.state == "done":
            return [store(e.args)]
        return []

    def before_tool(c, s):
        if c.tool == "record" and len(c.args.get("reason", "")) > 1000:
            return deny("Keep the note within 1000 characters.")
        return allow()

The program chooses whether to offer and store a note, can read it through
ToolDone.args or t.record("note"), and can refuse or shorten it in before_tool.
store defaults to resident=False: see=("thread",) reads it only in that thread.
resident=True also exposes it to every later run in the Souk selecting "resident",
across threads: a note can carry one member's private text into another's case.
Sealed top-level fields stay hidden from runs, but the program can read them;
store(..., sealed=("reason",)) hides the note's reason too. Sealing does not follow
text copied into a different, unsealed field. Stored notes accumulate; they are
not an automatically replaced memory slot, and remain untrusted model output.

Rules and limits
----------------
Handlers and guards must be pure: the sandbox blocks files and network, not the
clock; reading it breaks replay. Imports are limited to souk, math, re, json,
fractions and declared kits. Builtins are restricted to plain types and functions
such as str, int, len, sorted, isinstance; no repr, print or open.
Evaluation limits: 2 seconds CPU, 10 seconds wall time, 1 GiB memory, 16 MiB
result, 64 actions per evaluation; souk.py is at most 256 KiB, every other bundle file 64 KiB.
The host stops a chain after 1,000 program-origin ToolDone evaluations descended
from one outside event; at most 1,000 timers may be pending per Souk. These are host bounds, not Amin work budgets.
Help threads belong to the host: programs neither see nor guard them. A member
message returning [] goes to help, as does kind="help"; store it to handle it
without invoking help. A carried message does not fall through to help again.
Handler failure produces no actions; guard failure denies the call. Rejected
actions and exceptions produce creator-only ProgramError inbox rows, not program
state. Earlier applied actions are not undone by a later rejected action.
If a failed, denied or rejected program tool call receives no response from its
ToolDone handler, the host privately notifies the member whose message caused it.
"""

from dataclasses import asdict, dataclass, field

# The sandbox runs this file with no imports, so names only annotations use come this way.
TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, KeysView, Mapping, Sequence
    from typing import Any

    from shapes import QuestionRow, Snapshot, SnapshotThread, StoredRecord
del TYPE_CHECKING

WORKSPACE_TOOLS = (
    "runtime.execute",
    "runtime.write_file",
    "runtime.edit_file",
    "runtime.read_file",
    "runtime.ls",
    "runtime.glob",
    "runtime.grep",
)


class _Fields:
    """Programs released before Member and Message were objects read them as dicts
    (`m["sender"]["person"]`, `Member(**m["sender"])`). Reading by key keeps those running."""

    def __getitem__(self, key: str) -> object:
        return self.__dict__[key]

    def keys(self) -> "KeysView[str]":
        return self.__dict__.keys()

    def get(self, key: str, default: object = None) -> object:
        return self.__dict__.get(key, default)

    def __contains__(self, key: object) -> bool:
        return key in self.__dict__


@dataclass(frozen=True)
class Member(_Fields):
    person: str
    roles: "Sequence[str]" = ()
    referred_by: str | None = None
    joined_at: float = 0
    name: str = ""


@dataclass(frozen=True, kw_only=True)
class Event(_Fields):
    souk: str
    thread: str | None = None
    at: float = 0
    id: int = 0


@dataclass(frozen=True)
class Message(Event):
    sender: Member
    text: str
    files: "Sequence[Mapping[str, object]]" = ()
    kind: str = "message"


@dataclass(frozen=True)
class Invite(Event):
    sender: Member
    invitee: str
    roles: "Sequence[str]" = ()


@dataclass(frozen=True)
class JoinRequest(Event):
    requester: str
    note: str = ""
    roles: "Sequence[str]" = ()


@dataclass(frozen=True)
class Joined(Event):
    member: Member


@dataclass(frozen=True)
class Left(Event):
    member: Member


@dataclass(frozen=True)
class Tick(Event):
    name: str


@dataclass(frozen=True)
class Timer(Event):
    name: str


@dataclass(frozen=True)
class Answer(Event):
    question: str
    member: str | None
    value: object


@dataclass(frozen=True)
class Input(Event):
    """Something the host verified came from outside, such as a signed GitHub webhook."""

    kind: str
    data: "Mapping[str, object]"
    files: "tuple[Mapping[str, object], ...] | list[Mapping[str, object]]" = ()


@dataclass(frozen=True)
class ToolDone(Event):
    tool: str
    args: "Mapping[str, object]"
    result: object
    origin: str
    state: str = "done"
    cause: int | None = None


@dataclass(frozen=True)
class RunFinished(Event):
    run_id: str
    prompt: str
    driven: "Mapping[str, object] | None" = None
    text: "str | None" = None


@dataclass(frozen=True)
class RunInterrupted(Event):
    run_id: str
    runtime_ref: object = None
    reason: str = "host restarted"  # or the runtime's failure after its own retries


# Each event's own constructor: payloads are keyword arguments of whichever kind they are.
EVENTS: "dict[str, Callable[..., Event]]" = {
    c.__name__: c
    for c in (
        Message,
        Invite,
        JoinRequest,
        Joined,
        Left,
        Tick,
        Timer,
        Answer,
        Input,
        ToolDone,
        RunInterrupted,
        RunFinished,
    )
}


def event_dict(event: Event) -> dict[str, object]:
    payload = asdict(event)
    # Omit empty Input.files to preserve pre-upgrade Input event payloads.
    if isinstance(event, Input) and not event.files:
        payload.pop("files")
    # Absent causes preserve pre-upgrade events and store(e) evaluation results.
    if isinstance(event, ToolDone) and event.cause is None:
        payload.pop("cause")
    # Only a driven run's event carries driven, so other runs' payloads stay as they were.
    if isinstance(event, RunFinished) and event.driven is None:
        payload.pop("driven")
    # Likewise text, for a run that ended on a tool call.
    if isinstance(event, RunFinished) and event.text is None:
        payload.pop("text")
    return payload


def _member(fields: "Any") -> Member:
    return Member(**fields)


def event_from(kind: str, payload: "Mapping[str, Any]") -> Event:
    payload = dict(payload)
    for name in ("sender", "member"):
        if isinstance(payload.get(name), dict):
            payload[name] = _member(payload[name])
    return EVENTS[kind](**payload)


@dataclass(frozen=True)
class Action:
    kind: str
    args: dict[str, object] = field(default_factory=dict[str, object])


def _person(member: "Member | str | None") -> str | None:
    return member.person if isinstance(member, Member) else member


def _thread(thread: "Thread | str | None") -> str | None:
    return thread.id if isinstance(thread, Thread) else thread


def admit(
    invitee: "Member | str",
    roles: "Sequence[str]",
    referred_by: "Member | str | None" = None,
) -> Action:
    """Admit or invite into roles, defaulting the referrer to the Invite sender."""
    return Action(
        "admit",
        dict(invitee=_person(invitee), roles=roles, referred_by=_person(referred_by)),
    )


def set_roles(member: "Member | str", roles: "Sequence[str]") -> Action:
    """Replace a joined member's roles with chosen declared roles."""
    return Action("set_roles", dict(member=_person(member), roles=roles))


def run(
    prompt: str,
    see: "Sequence[str]" = ("thread",),
    tools: "Sequence[str]" = (),
    files: "Mapping[str, str | Mapping[str, object]] | None" = None,
    network: "Mapping[str, Sequence[str]] | None" = None,
    driver: str | None = None,
    until: float | None = None,
    model: str | None = None,
    thread: "Thread | str | None" = None,
    require_attested_e2ee: bool = False,
    harness: str | None = None,
    effort: str | None = None,
) -> Action:
    """Queue an Amin run with a prompt, stored-record scope, tools, workspace settings,
    model or opt-in CLI harness ("claude-code", "codex", "gemini") and optional effort;
    with driver, a member holding that role drives it until `until`."""
    args: dict[str, object] = dict(prompt=prompt, see=see, tools=tools)
    if thread is not None:
        args["thread"] = _thread(thread)
    if files is not None:
        args["files"] = {
            path: _files([value])[0] if isinstance(value, dict) else value
            for path, value in files.items()
        }
    if network is not None:
        args["network"] = network
    if driver is not None:
        args["driver"] = driver
        args["until"] = until
    if model is not None:
        args["model"] = model
    if harness is not None:
        args["harness"] = harness
    if effort is not None:
        args["effort"] = effort
    if require_attested_e2ee:
        args["require_attested_e2ee"] = require_attested_e2ee
    return Action("run", args)


def store(
    event: "Event | Mapping[str, object]",
    resident: bool = False,
    sealed: "Sequence[str]" = (),
    key: str | None = None,
) -> Action:
    """Store an event or dict for runs, optionally resident and with sealed fields; a
    resident record's key replaces the record stored earlier under it."""
    args: dict[str, object] = dict(
        event=event_dict(event) if isinstance(event, Event) else dict(event),
        resident=resident,
        sealed=sealed,
    )
    if key is not None:
        args["key"] = key
    return Action("store", args)


def redact(message: "Event | int") -> Action:
    """Permanently redact a Message event's text/files in SQLite and delete its upload manifests."""
    mid = message.id if isinstance(message, Event) else int(message)
    return Action("redact", {"message_id": mid})


def _files(files: "Sequence[Mapping[str, object]]") -> list[dict[str, object]]:
    # Only the reference: the host reads the bytes from the message that holds them.
    return [dict(message_id=f["message_id"], file_index=f["file_index"]) for f in files]


def reply(
    member: "Member | str",
    text: str,
    files: "Sequence[Mapping[str, object]]" = (),
    data: "Mapping[str, object] | None" = None,
) -> Action:
    """Send text privately to one joined member, releasing the attachments in files,
    with data for the member's client."""
    args: dict[str, object] = dict(member=_person(member), text=text)
    if files:
        args["files"] = _files(files)
    if data is not None:
        args["data"] = data
    return Action("reply", args)


def post(
    thread: "Thread | str",
    text: str,
    files: "Sequence[Mapping[str, object]]" = (),
    data: "Mapping[str, object] | None" = None,
) -> Action:
    """Send text to every member of a thread, releasing the attachments in files, with
    data for the members' clients."""
    args: dict[str, object] = dict(thread=_thread(thread), text=text)
    if files:
        args["files"] = _files(files)
    if data is not None:
        args["data"] = data
    return Action("post", args)


def open_thread(
    event: Event | None = None,
    members: "Sequence[Member | str]" = (),
    data: dict[str, object] | None = None,
    key: str | None = None,
    follow: bool = False,
) -> Action:
    """Open or extend a keyed thread of joined members, optionally carrying a message;
    follow=True makes it run whichever program revision is in effect."""
    args: dict[str, object] = dict(
        event=event_dict(event) if event else None,
        event_kind=type(event).__name__ if event else None,
        members=[_person(m) for m in members],
        data=data or {},
        key=key,
    )
    if follow:
        args["follow"] = True
    return Action("open_thread", args)


def set_timer(at: float, name: str, thread: "Thread | str | None" = None) -> Action:
    """Schedule a named timer in the current or supplied thread."""
    return Action("set_timer", dict(at=at, name=name, thread=_thread(thread)))


def ask(
    members: "Sequence[Member | str]",
    question: str,
    options: "Sequence[str]" = (),
    free_text: bool = False,
    until: float | None = None,
    data: "Mapping[str, object] | None" = None,
) -> Action:
    """Send members a card with allowed answers and an optional expiry, with data for
    their clients."""
    args: dict[str, object] = dict(
        members=[_person(m) for m in members],
        question=question,
        options=options,
        free_text=free_text,
        until=until,
    )
    if data is not None:
        args["data"] = data
    return Action("ask", args)


def call(tool: str, *, thread: "Thread | str | None" = None, **args: object) -> Action:
    """Call a guarded tool in the current, supplied or last opened ("new") thread."""
    return Action("call", dict(tool=tool, args=args, thread=_thread(thread)))


@dataclass(frozen=True)
class Decision:
    kind: str
    args: dict[str, object] = field(default_factory=dict[str, object])


def _with_notice(args: dict[str, object], notice: int | None) -> dict[str, object]:
    if notice is not None:
        if type(notice) is not int or notice < 0:
            raise ValueError("notice must be a nonnegative integer number of seconds")
        args["notice"] = notice
    return args


def allow(notice: int | None = None) -> Decision:
    """Permit the guarded call. For ``revise``, an explicit ``notice`` (seconds, 0 allowed)
    sets the programmable waiting period for this revision or key rotation."""
    return Decision("allow", _with_notice({}, notice))


def deny(reason: str) -> Decision:
    """Refuse the guarded call with a reason."""
    return Decision("deny", dict(reason=reason))


def approve_by(
    members: "Sequence[Member | str]",
    options: "Sequence[str]" = ("approve", "reject"),
    needed: int | None = None,
    weights: "Mapping[Member | str, int] | None" = None,
    wait: float | None = None,
    notice: int | None = None,
) -> Decision:
    """Require the named members to approve the exact call arguments: every one of them, or
    any ``needed`` of them. With ``weights`` ({member: whole number}), approvers' weights
    must add up to ``needed``, by default the number of approvers; the host asks before_tool again at each answer, so the
    weights counted are the ones it returns then. With ``wait`` (seconds), the card lapses
    that long after it is issued; its row shows ``until``. For ``revise``, ``notice`` (seconds)
    sets the programmable waiting period after approval before the revision activates."""
    args: dict[str, object] = dict(
        members=[_person(m) for m in members], options=options
    )
    if wait is not None:
        args["wait"] = wait
    if needed is not None:
        args["needed"] = needed
    if weights is not None:
        args["weights"] = {_person(m): w for m, w in weights.items()}
    _with_notice(args, notice)
    return Decision("approve_by", args)


def modify(**args: object) -> Decision:
    """Replace all call arguments and ask the guard to check again."""
    return Decision("modify", args)


@dataclass(frozen=True)
class Call:
    tool: str
    args: dict[str, object]
    origin: str
    # None for a call with no thread: revise, delete and debug_read.
    thread: str | None
    call_id: str


_TOOLS: "dict[str, tuple[dict[str, object], Callable[..., object]]]" = {}
# Requests the host already made for this tool call, in order, with their responses.
_FETCHED: "list[dict[str, object]]" = []
# What the host already read for this evaluation: [request, value] pairs.
_READ: "list[tuple[list[object], object]]" = []


class _Fetch(BaseException):
    """Leaves the tool so the host can make its next request outside the sandbox."""


class _Read(BaseException):
    """Leaves the handler so the host can read an attachment or posts and evaluate again."""


def _read(request: "list[object]") -> "Any":
    for done, value in _READ:
        if done == request:
            return value
    raise _Read(request)


def tool(
    description: str,
    parameters: dict[str, object] | None = None,
    network: "Sequence[str]" = (),
    auth: str | None = None,
    auth_header: str = "Authorization",
    limits: "Mapping[str, int] | None" = None,
) -> "Callable[[Callable[..., object]], Callable[..., object]]":
    """Make the decorated function a tool of this program, named after the function;
    network lists the hosts its fetch calls may reach, and auth names the Souk's key the
    host adds to each request in auth_header: Authorization (as Bearer <key>), x-api-key,
    api-key or x-goog-api-key (the key itself). limits=dict(seconds=, requests=, bytes=)
    replaces any of the host's defaults for one call (25, 32 and 64 KiB)."""

    def define(function: "Callable[..., object]") -> "Callable[..., object]":
        spec: dict[str, object] = dict(
            name=function.__name__,
            description=description,
            parameters=parameters or {"type": "object", "properties": {}},
        )
        if network:
            spec["network"] = list(network)
        if auth is not None:
            spec.update(auth=auth, auth_header=auth_header)
        if limits:
            spec["limits"] = dict(limits)
        _TOOLS[function.__name__] = (spec, function)
        return function

    return define


def fetch(
    url: str,
    method: str = "GET",
    headers: "Mapping[str, str] | None" = None,
    body: str | None = None,
) -> object:
    """Make an HTTPS request from a tool declared with network; the host makes it and
    returns dict(status, content_type, text)."""
    request = dict(url=url, method=method, headers=dict(headers or {}), body=body)
    if not _FETCHED:
        raise _Fetch(request)
    done = _FETCHED.pop(0)
    if done["request"] != request:
        raise ValueError("a tool must make the same requests each time it runs")
    return done["response"]


@dataclass(frozen=True)
class Schedule:
    expr: str
    name: str


def cron(expr: str, name: str) -> Schedule:
    """Declare a named schedule using a five-field UTC cron expression."""
    return Schedule(expr, name)


@dataclass(frozen=True)
class Thread:
    id: str
    snapshot: "SnapshotThread"

    @property
    def members(self) -> tuple[Member, ...]:
        """Return the thread members as a tuple of Member objects."""
        return tuple(Member(**m) for m in self.snapshot["members"])

    @property
    def key(self) -> str | None:
        """Return the thread's reuse key, or None."""
        return self.snapshot["key"]

    @property
    def opener(self) -> str | None:
        """Return the opening sender's person ID, or None."""
        return self.snapshot["opener"]

    @property
    def data(self) -> dict[str, object]:
        """Return the thread's program-defined data dict."""
        return self.snapshot["data"]

    @property
    def created_at(self) -> float:
        """Return the thread creation time in Unix seconds."""
        return self.snapshot["created_at"]

    def flag(self, name: str) -> bool:
        """Return whether this flag is set."""
        return name in self.snapshot["flags"]

    def set_flag(self, name: str) -> Action:
        """Set a named flag in this thread."""
        return Action("set_flag", dict(thread=self.id, name=name))

    def clear_flag(self, name: str) -> Action:
        """Remove a named flag from this thread."""
        return Action("clear_flag", dict(thread=self.id, name=name))

    def clear(self, *findings: str) -> Action:
        """Remove named finding records from this thread."""
        return Action("clear", dict(thread=self.id, findings=findings))

    def record(self, finding: str) -> dict[str, object] | None:
        """Return the latest argument dict recorded for this finding, or None."""
        return self.snapshot["records"].get(finding)

    def tool_fact(self, tool: str) -> object:
        """Return the latest completed journal result for this tool, or None."""
        return self.snapshot["facts"].get(tool)

    def tool_results(self, tool: str) -> list[object]:
        """Return all completed journal results for this tool, oldest first."""
        return list(self.snapshot.get("results", {}).get(tool, []))


@dataclass(frozen=True)
class Answers:
    snapshot: "QuestionRow"

    @property
    def complete(self) -> bool:
        """Return whether every requested member has answered."""
        return set(self.snapshot["members"]) <= self.snapshot["answers"].keys()

    def all(self, value: object) -> bool:
        """Return whether all requested members have answered with this value."""
        return self.complete and all(
            v == value for v in self.snapshot["answers"].values()
        )


@dataclass(frozen=True)
class Souk:
    snapshot: "Snapshot"

    def member(self, person: str) -> Member | None:
        """Return the Member with this person ID, or None."""
        value = self.snapshot["members"].get(person)
        return Member(**value) if value else None

    def name(self, person: str) -> str:
        """Return the member's name, or the person ID of someone who isn't one, as after they
        left."""
        member = self.member(person)
        return member.name if member and member.name else person

    def threads(self) -> "tuple[Thread, ...]":
        """Return a tuple of all program-visible Thread objects."""
        return tuple(Thread(id, t) for id, t in self.snapshot["threads"].items())

    def messages(self, thread: "Thread | str | None") -> tuple[Event, ...]:
        """Return a tuple of the Messages in this thread, in event order."""
        return tuple(
            event_from("Message", m)
            for m in self.snapshot["messages"].values()
            if m["thread"] == _thread(thread)
        )

    def members_with(self, role: str) -> tuple[Member, ...]:
        """Return a tuple of Members holding the role."""
        return tuple(
            Member(**m) for m in self.snapshot["members"].values() if role in m["roles"]
        )

    @property
    def referrers(self) -> dict[str, str]:
        """Return a dict mapping referred person IDs to referrer person IDs."""
        return {
            p: m["referred_by"]
            for p, m in self.snapshot["members"].items()
            if m["referred_by"]
        }

    @property
    def vouches(self) -> dict[str, dict[str, int]]:
        """Return {member: {sponsor: credits}} from the credits kit's live vouch bonds."""
        result: dict[str, dict[str, int]] = {}
        for bond in self.snapshot.get("bonds", {}).values():
            member, sponsor = bond.get("vouch_for"), bond["owner"]
            if bond["amount"] > 0 and member in self.snapshot["members"]:
                stakes = result.setdefault(member, {})
                stakes[sponsor] = stakes.get(sponsor, 0) + bond["amount"]
        return result

    @property
    def stakes(self) -> dict[str, int]:
        """Return {person: credits} locked in the live credits bonds each person owns."""
        result: dict[str, int] = {}
        for bond in self.snapshot.get("bonds", {}).values():
            if bond["amount"] > 0:
                result[bond["owner"]] = result.get(bond["owner"], 0) + bond["amount"]
        return result

    @property
    def balances(self) -> dict[str, int]:
        """Return {member: credits}, each member's spendable credits kit balance."""
        return {
            p: n
            for p, n in self.snapshot.get("accounts", {}).items()
            if n and p in self.snapshot["members"]
        }

    def thread(self, id: str) -> Thread | None:
        """Return the Thread with this ID, or None."""
        value = self.snapshot["threads"].get(id)
        return Thread(id, value) if value else None

    def thread_for(self, key: str | None) -> Thread | None:
        """Return the Thread with this reuse key, or None."""
        return next(
            (
                Thread(id, t)
                for id, t in self.snapshot["threads"].items()
                if t["key"] == key
            ),
            None,
        )

    def message(self, id: int | str) -> Event | None:
        """Return the Message with this event ID, or None."""
        row = self.snapshot["messages"].get(str(id))
        return row and event_from("Message", row)

    def question(self, id: str) -> "QuestionRow | None":
        """Return a card dict by question ID, or None."""
        return self.snapshot["questions"].get(id)

    def questions(self, thread: str | None) -> "tuple[QuestionRow, ...]":
        """Return a tuple of card dicts belonging to the thread ID."""
        return tuple(
            q for q in self.snapshot["questions"].values() if q["thread"] == thread
        )

    def answers(self, question: str) -> "Answers | None":
        """Return Answers for a card ID, or None."""
        value = self.snapshot["questions"].get(question)
        return Answers(value) if value else None

    def resident_fields(self, *names: str) -> list[dict[str, object]]:
        """Return resident record dicts projected to the named keys, including sealed keys."""
        return [
            {k: v for k, v in row.items() if k in names}
            for row in self.snapshot["resident"]
        ]

    def resident(self, key: str) -> "StoredRecord | None":
        """Return the resident record last stored with this key, or None."""
        index = self.snapshot.get("resident_keys", {}).get(key)
        return None if index is None else self.snapshot["resident"][index]

    def get(self, key: str, default: "Any" = None) -> "Any":
        """O(1) keyed resident lookup returning a shallow dict copy, or default if absent."""
        row = self.resident(key)
        return dict(row) if row is not None else default

    def attachment(self, file: "Mapping[str, object]") -> object:
        """Return the bytes of an attachment, given an entry of a Message's files."""
        return _read(["file", file["message_id"], file["file_index"]])

    def posts(self, thread: "Thread | str | None") -> "tuple[Post, ...]":
        """Return a tuple of the Posts sent in this thread, or at top level for None."""
        raw: Sequence[Mapping[str, Any]] = _read(["posts", _thread(thread)])
        return tuple(Post(**p) for p in raw)


@dataclass(frozen=True)
class Post(_Fields):
    id: int
    thread: str | None
    at: float
    text: str
    to: "Sequence[str]" = ()
    by: str = "host"
    kind: str | None = None
    files: "Sequence[Mapping[str, object]]" = ()


_ANY = object()


def _name_set(names: "str | Sequence[str] | None") -> frozenset[str] | None:
    if names is None:
        return None
    if isinstance(names, str):
        return frozenset((names,))
    return frozenset(names)


def _thread_matches(actual: str | None, thread: object, in_thread: bool | None) -> bool:
    if thread is not _ANY and actual != thread:
        return False
    if in_thread is True and actual is None:
        return False
    if in_thread is False and actual is not None:
        return False
    return True


def creator_only(c: Call, *, notice: int | None = None) -> Decision:
    """Governance rule: only the Souk's creator may revise or delete it."""
    if c.origin == "member" and c.args.get("by") == c.args.get("creator"):
        return Decision("allow", _with_notice({"rule": "governance"}, notice))
    if c.tool == "delete":
        return deny("Only this Souk's creator can delete it.")
    return deny("Only this Souk's creator revises its program.")


def program_only(c: Call, *, notice: int | None = None) -> Decision:
    """Governance rule: only the program itself may revise or delete it."""
    if c.origin == "program":
        return Decision("allow", _with_notice({"rule": "governance"}, notice))
    if c.tool == "delete":
        return deny("This Souk ends only by its own program's decision.")
    return deny("This Souk changes its program only by its own decision.")


def unanimous(s: Souk, *, notice: int | None = None) -> Decision:
    """Governance rule: every currently seated member must approve."""
    members = list(s.snapshot["members"])
    if not members:
        return deny("No members seated yet.")
    return approve_by(members, notice=notice)


def open_to_operators() -> Decision:
    """For debug_read: explicitly allow operator trace/file reads under the program's rule."""
    return Decision("allow", {"rule": "governance"})


def allow_trace_export() -> Decision:
    """For trace_export: explicitly allow a member to export this Souk's run traces."""
    return Decision("allow", {"rule": "trace_export"})


def _is_json_object(obj: "Any") -> bool:
    return isinstance(obj, dict)


def _validate_message_schema(
    text: str, schema: "Mapping[str, type[Any] | tuple[type[Any], Any]]"
) -> "tuple[dict[str, Any] | None, str | None]":
    import json

    try:
        raw: Any = json.loads(text)
    except ValueError as err:
        return None, f"invalid JSON ({err})"
    if not _is_json_object(raw):
        return None, "expected a JSON object"
    raw_map: Mapping[str, Any] = raw
    out: dict[str, Any] = {}
    for field_name, spec in schema.items():
        if isinstance(spec, tuple):
            expected_type: type[Any] = spec[0]
            default: Any = spec[1]
            optional = True
        else:
            expected_type = spec
            default = None
            optional = False
        if field_name not in raw_map or raw_map[field_name] is None:
            if optional:
                out[field_name] = default
                continue
            return None, f"missing required field '{field_name}'"
        val: Any = raw_map[field_name]
        if expected_type is int and isinstance(val, bool):
            return None, f"field '{field_name}' must be int, not bool"
        if expected_type is float:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return None, f"field '{field_name}' must be float"
            out[field_name] = float(val)
            continue
        if not isinstance(val, expected_type):
            return None, f"field '{field_name}' must be {expected_type.__name__}"
        out[field_name] = val
    return out, None


class Program:
    """Declarative, default-deny router for Souk programs.

    Bind the generated handlers at module scope with ``on_event, before_tool = app.bind()``.
    All top-level static declarations (``ROLES``, ``KITS``, ``REVISION_NOTICE``, etc.) remain
    plain module constants so the host and external verifiers inspect them statically.
    """

    def __init__(
        self,
        *,
        revise: "Callable[[Call, Souk], Decision] | None" = None,
        trace_export: "Callable[[Call, Souk], Decision] | None" = None,
        program_tools: "Sequence[str]" = (),
        agent_tools: "Sequence[str]" = (),
        default_decision: "Decision | None" = None,
    ) -> None:
        self._event_routes: list[
            tuple[Callable[[Event, Souk], bool], Callable[[Any, Souk], list[Action]]]
        ] = []
        self._fallback: Callable[[Event, Souk], list[Action]] | None = None
        self._guards: list[
            tuple[Callable[[Call, Souk], bool], Callable[[Call, Souk], Decision | None]]
        ] = []
        self._program_tools = frozenset(program_tools)
        self._agent_tools = frozenset(agent_tools)
        self._trace_export = trace_export
        self._default_decision = (
            default_decision
            if default_decision is not None
            else deny("Tool call not permitted by program policy.")
        )
        if revise is not None:
            self._guards.append((lambda c, s: c.tool == "revise", revise))
        if trace_export is not None:
            self._guards.append((lambda c, s: c.tool == "trace_export", trace_export))

    def _add_event(
        self,
        predicate: "Callable[[Event, Souk], bool]",
    ) -> "Callable[[Callable[[Any, Souk], list[Action]]], Callable[[Any, Souk], list[Action]]]":
        def register(
            fn: "Callable[[Any, Souk], list[Action]]",
        ) -> "Callable[[Any, Souk], list[Action]]":
            self._event_routes.append((predicate, fn))
            return fn

        return register

    def on_event(
        self,
        event_type: "type[Event]",
        *,
        when: "Callable[[Any, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Any, Souk], list[Action]]], Callable[[Any, Souk], list[Action]]]":
        def matches(e: Event, s: Souk) -> bool:
            return isinstance(e, event_type) and (when is None or bool(when(e, s)))

        return self._add_event(matches)

    def on_join_request(
        self, fn: "Callable[[JoinRequest, Souk], list[Action]]"
    ) -> "Callable[[JoinRequest, Souk], list[Action]]":
        self._event_routes.append((lambda e, s: isinstance(e, JoinRequest), fn))
        return fn

    def on_invite(
        self, fn: "Callable[[Invite, Souk], list[Action]]"
    ) -> "Callable[[Invite, Souk], list[Action]]":
        self._event_routes.append((lambda e, s: isinstance(e, Invite), fn))
        return fn

    def on_joined(
        self, fn: "Callable[[Joined, Souk], list[Action]]"
    ) -> "Callable[[Joined, Souk], list[Action]]":
        self._event_routes.append((lambda e, s: isinstance(e, Joined), fn))
        return fn

    def on_left(
        self, fn: "Callable[[Left, Souk], list[Action]]"
    ) -> "Callable[[Left, Souk], list[Action]]":
        self._event_routes.append((lambda e, s: isinstance(e, Left), fn))
        return fn

    def on_message(
        self,
        *,
        kind: "str | Sequence[str] | None" = None,
        role: "str | Sequence[str] | None" = None,
        thread: object = _ANY,
        in_thread: bool | None = None,
        schema: "Mapping[str, type[Any] | tuple[type[Any], Any]] | None" = None,
        when: "Callable[[Message, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[..., list[Action]]], Callable[..., list[Action]]]":
        kinds = _name_set(kind)
        roles = _name_set(role)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, Message):
                return False
            if not _thread_matches(e.thread, thread, in_thread):
                return False
            if kinds is not None and e.kind not in kinds:
                return False
            if roles is not None and not any(r in roles for r in e.sender.roles):
                return False
            return when is None or bool(when(e, s))

        if schema is None:
            return self._add_event(matches)

        schema_copy = dict(schema)

        def register(
            fn: "Callable[..., list[Action]]",
        ) -> "Callable[..., list[Action]]":
            def wrapped(e: Message, s: Souk) -> "list[Action]":
                data, err = _validate_message_schema(e.text, schema_copy)
                if err is not None or data is None:
                    return [reply(e.sender, f"Invalid {e.kind} payload: {err}.")]
                return fn(e, s, data)

            self._event_routes.append((matches, wrapped))
            return fn

        return register

    def on_tool_done(
        self,
        tool: "str | Sequence[str] | None" = None,
        *,
        origin: "str | Sequence[str] | None" = None,
        state: "str | Sequence[str] | None" = "done",
        thread: object = _ANY,
        in_thread: bool | None = None,
        when: "Callable[[ToolDone, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[ToolDone, Souk], list[Action]]], Callable[[ToolDone, Souk], list[Action]]]":
        tools = _name_set(tool)
        origins = _name_set(origin)
        states = _name_set(state)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, ToolDone):
                return False
            if not _thread_matches(e.thread, thread, in_thread):
                return False
            if tools is not None and e.tool not in tools:
                return False
            if origins is not None and e.origin not in origins:
                return False
            if states is not None and e.state not in states:
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_timer(
        self,
        name: "str | Sequence[str] | None" = None,
        *,
        in_thread: bool | None = None,
        when: "Callable[[Timer, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Timer, Souk], list[Action]]], Callable[[Timer, Souk], list[Action]]]":
        names = _name_set(name)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, Timer):
                return False
            if not _thread_matches(e.thread, _ANY, in_thread):
                return False
            if names is not None and e.name not in names:
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_tick(
        self,
        name: "str | Sequence[str] | None" = None,
        *,
        when: "Callable[[Tick, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Tick, Souk], list[Action]]], Callable[[Tick, Souk], list[Action]]]":
        names = _name_set(name)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, Tick):
                return False
            if names is not None and e.name not in names:
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_answer(
        self,
        *,
        in_thread: bool | None = None,
        when: "Callable[[Answer, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Answer, Souk], list[Action]]], Callable[[Answer, Souk], list[Action]]]":
        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, Answer):
                return False
            if not _thread_matches(e.thread, _ANY, in_thread):
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_run_finished(
        self,
        prompt: "str | Sequence[str] | None" = None,
        *,
        in_thread: bool | None = None,
        when: "Callable[[RunFinished, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[RunFinished, Souk], list[Action]]], Callable[[RunFinished, Souk], list[Action]]]":
        prompts = _name_set(prompt)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, RunFinished):
                return False
            if not _thread_matches(e.thread, _ANY, in_thread):
                return False
            if prompts is not None and e.prompt not in prompts:
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_run_interrupted(
        self,
        *,
        reason: "str | Sequence[str] | None" = None,
        in_thread: bool | None = None,
        when: "Callable[[RunInterrupted, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[RunInterrupted, Souk], list[Action]]], Callable[[RunInterrupted, Souk], list[Action]]]":
        reasons = _name_set(reason)

        def matches(e: Event, s: Souk) -> bool:
            if not isinstance(e, RunInterrupted):
                return False
            if not _thread_matches(e.thread, _ANY, in_thread):
                return False
            if reasons is not None and e.reason not in reasons:
                return False
            return when is None or bool(when(e, s))

        return self._add_event(matches)

    def on_input(
        self,
        *,
        when: "Callable[[Input, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Input, Souk], list[Action]]], Callable[[Input, Souk], list[Action]]]":
        return self.on_event(Input, when=when)

    def fallback_event(
        self, fn: "Callable[[Event, Souk], list[Action]]"
    ) -> "Callable[[Event, Souk], list[Action]]":
        self._fallback = fn
        return fn

    def guard(
        self,
        tool: "str | Sequence[str] | None" = None,
        *,
        origin: "str | Sequence[str] | None" = None,
        when: "Callable[[Call, Souk], bool] | None" = None,
    ) -> "Callable[[Callable[[Call, Souk], Decision | None]], Callable[[Call, Souk], Decision | None]]":
        tools = _name_set(tool)
        origins = _name_set(origin)

        def matches(c: Call, s: Souk) -> bool:
            if tools is not None and c.tool not in tools:
                return False
            if origins is not None and c.origin not in origins:
                return False
            return when is None or bool(when(c, s))

        def register(
            fn: "Callable[[Call, Souk], Decision | None]",
        ) -> "Callable[[Call, Souk], Decision | None]":
            self._guards.append((matches, fn))
            return fn

        return register

    def on_revise(
        self, fn: "Callable[[Call, Souk], Decision]"
    ) -> "Callable[[Call, Souk], Decision]":
        self._guards.append((lambda c, s: c.tool == "revise", fn))
        return fn

    def on_trace_export(
        self, fn: "Callable[[Call, Souk], Decision]"
    ) -> "Callable[[Call, Souk], Decision]":
        self._guards.append((lambda c, s: c.tool == "trace_export", fn))
        return fn

    def handle_event(self, e: Event, s: Souk) -> "list[Action]":
        for matches, fn in self._event_routes:
            if matches(e, s):
                return fn(e, s)
        if self._fallback is not None:
            return self._fallback(e, s)
        return []

    def handle_tool(self, c: Call, s: Souk) -> Decision:
        for matches, fn in self._guards:
            if matches(c, s):
                decision = fn(c, s)
                if decision is not None:
                    return decision
        if c.tool == "trace_export":
            return deny("Trace export is disabled for this Souk.")
        if c.origin == "program" and c.tool in self._program_tools:
            return allow()
        if c.origin == "agent" and c.tool in self._agent_tools:
            return allow()
        return self._default_decision

    def bind(
        self,
    ) -> (
        "tuple[Callable[[Event, Souk], list[Action]], Callable[[Call, Souk], Decision]]"
    ):
        return self.handle_event, self.handle_tool


DEFAULT_AIRGAP_NETWORK: dict[str, tuple[str, ...]] = {"deny_out": ("0.0.0.0/0",)}


@dataclass(frozen=True)
class AskBudget:
    """Deterministic card budget for agent ``ask`` calls in a thread."""

    per_member: int = 3
    allow_free_text: bool = True

    def check(self, c: Call, s: Souk) -> Decision | None:
        if c.origin != "agent" or c.tool != "ask":
            return None
        if not self.allow_free_text and (
            c.args.get("free_text", not bool(c.args.get("options")))
            or not c.args.get("options")
        ):
            return deny("ask requires fixed options; free-text questions are disabled.")
        raw_members: Any = c.args.get("members")
        if type(raw_members) not in (list, tuple):
            return deny("ask requires a list of target members.")
        cards = s.questions(c.thread)
        member: Any
        for member in raw_members:
            if not isinstance(member, str):
                return deny("ask target members must be person IDs.")
            asked_count = sum(member in q["members"] for q in cards)
            if asked_count >= self.per_member:
                return deny(
                    f"ask budget reached for {member} ({self.per_member} per case)."
                )
        return None


def _matches_finite(value: object, allowed: "Sequence[object]") -> bool:
    for item in allowed:
        if type(value) is type(item) and value == item:
            return True
    return False


def _empty_findings() -> dict[str, tuple[str, ...]]:
    return {}


def _empty_finite() -> dict[str, tuple[object, ...]]:
    return {}


@dataclass(frozen=True)
class Egress:
    """Deterministic anti-steganography egress guard for agent tool calls."""

    allow_freeform_reply: bool = False
    allowed_findings: dict[str, tuple[str, ...]] = field(
        default_factory=_empty_findings
    )
    finite_fields: dict[str, tuple[object, ...]] = field(default_factory=_empty_finite)

    def check(self, c: Call) -> Decision | None:
        if c.origin != "agent":
            return None
        if not self.allow_freeform_reply and c.tool in ("reply", "post"):
            return deny("Free-form agent replies are disabled by Egress policy.")
        if c.tool != "record":
            return None
        finding = c.args.get("finding")
        state = c.args.get("state")
        if self.allowed_findings:
            if not isinstance(finding, str) or finding not in self.allowed_findings:
                return deny("finding is not permitted by Egress policy.")
            if (
                not isinstance(state, str)
                or state not in self.allowed_findings[finding]
            ):
                return deny(f"state for {finding} is not permitted by Egress policy.")
        for key, allowed in self.finite_fields.items():
            if key in c.args and not _matches_finite(c.args[key], allowed):
                return deny(f"field {key} must match its declared finite domain.")
        if self.finite_fields:
            extra = [
                k
                for k in c.args
                if k not in ("finding", "state", "reason")
                and k not in self.finite_fields
            ]
            if extra:
                return deny(
                    f"undeclared record fields blocked by Egress: {', '.join(extra)}."
                )
            if not self.allow_freeform_reply:
                fixed_reason = (
                    str(state) if isinstance(state, str) and state else "recorded"
                )
                if c.args.get("reason") != fixed_reason:
                    return modify(**{**c.args, "reason": fixed_reason})
        return None


class Machine(Program):
    """Explicit state-machine router with air-gapped sandbox defaults and Egress guards."""

    def __init__(
        self,
        *,
        states: "Sequence[str]" = (),
        initial: str | None = None,
        terminal: "Sequence[str]" = (),
        revise: "Callable[[Call, Souk], Decision] | None" = None,
        governance: "Callable[[Call, Souk], Decision] | None" = None,
        trace_export: "Callable[[Call, Souk], Decision] | None" = None,
        program_tools: "Sequence[str]" = (
            "admit",
            "ask",
            "open_thread",
            "post",
            "redact",
            "reply",
            "run",
            "set_roles",
            "set_timer",
            "store",
            "thread.clear",
            "thread.clear_flag",
            "thread.set_flag",
        ),
        agent_tools: "Sequence[str]" = (
            *WORKSPACE_TOOLS,
            "runtime.read_attachment",
            "record",
        ),
        ask_budget: AskBudget | None = None,
        egress: Egress | None = None,
        default_sandbox: bool = True,
        default_network: "Mapping[str, Sequence[str]] | None" = None,
        default_decision: "Decision | None" = None,
    ) -> None:
        if initial is not None and states and initial not in states:
            raise ValueError("initial state must be declared in states")
        for term in terminal:
            if states and term not in states:
                raise ValueError(f"terminal state {term} must be declared in states")
        effective_program_tools = tuple(program_tools)
        if states:
            for internal in ("thread.set_flag", "thread.clear_flag"):
                if internal not in effective_program_tools:
                    effective_program_tools = (*effective_program_tools, internal)
        Program.__init__(
            self,
            revise=revise if revise is not None else governance,
            trace_export=trace_export,
            program_tools=effective_program_tools,
            agent_tools=agent_tools,
            default_decision=default_decision,
        )
        self._states = tuple(str(st) for st in states)
        self._initial = str(initial) if initial is not None else None
        self._terminal = frozenset(str(st) for st in terminal)
        self._ask_budget = ask_budget
        self._egress = egress
        self._default_sandbox = default_sandbox
        self._default_network: dict[str, list[str]] | None = (
            {k: list(v) for k, v in default_network.items()}
            if default_network is not None
            else (
                {k: list(v) for k, v in DEFAULT_AIRGAP_NETWORK.items()}
                if default_sandbox
                else None
            )
        )

    def state_of(self, thread: "Thread | None") -> str | None:
        if thread is None:
            return None
        for st in self._states:
            if thread.flag(f"state:{st}"):
                return st
        raw = thread.data.get("state")
        if isinstance(raw, str) and (not self._states or raw in self._states):
            return raw
        return self._initial

    def set_state(self, thread: Thread, new_state: str) -> "list[Action]":
        target = str(new_state)
        if self._states and target not in self._states:
            raise ValueError(f"undeclared state: {target}")
        current = self.state_of(thread)
        if current in self._terminal and current != target:
            raise ValueError(f"cannot transition out of terminal state {current}")
        clears = [
            thread.clear_flag(f"state:{st}")
            for st in self._states
            if st != target and thread.flag(f"state:{st}")
        ]
        return [*clears, thread.set_flag(f"state:{target}")]

    def in_state(
        self, s: Souk, thread_id: str | None, allowed: "str | Sequence[str] | None"
    ) -> bool:
        names = _name_set(allowed)
        if names is None:
            return True
        if thread_id is None:
            return False
        t = s.thread(thread_id)
        if t is None:
            return False
        current = self.state_of(t)
        return current is not None and current in names

    def run(
        self,
        prompt: str,
        *,
        see: "Sequence[str]" = ("thread",),
        tools: "Sequence[str]" = (),
        files: "Mapping[str, str | Mapping[str, object]] | None" = None,
        network: "Mapping[str, Sequence[str]] | None" = None,
        sandbox: bool | None = None,
        driver: str | None = None,
        until: float | None = None,
        model: str | None = None,
        thread: "Thread | str | None" = None,
        require_attested_e2ee: bool = False,
        harness: str | None = None,
    ) -> Action:
        use_sandbox = (
            (self._default_sandbox and driver is None) if sandbox is None else sandbox
        )
        merged: list[str] = []
        base_tools = (
            (*WORKSPACE_TOOLS, "runtime.read_attachment", *tools)
            if use_sandbox
            else tuple(tools)
        )
        for name in base_tools:
            if name not in merged:
                merged.append(name)
        chosen_net = (
            network
            if network is not None
            else (self._default_network if use_sandbox else None)
        )
        return run(
            prompt,
            see=see,
            tools=tuple(merged),
            files=files,
            network=chosen_net,
            driver=driver,
            until=until,
            model=model,
            thread=thread,
            require_attested_e2ee=require_attested_e2ee,
            harness=harness,
        )

    def handle_tool(self, c: Call, s: Souk) -> Decision:
        if self._egress is not None:
            egress_decision = self._egress.check(c)
            if egress_decision is not None:
                return egress_decision
        if self._ask_budget is not None:
            ask_decision = self._ask_budget.check(c, s)
            if ask_decision is not None:
                return ask_decision
        return Program.handle_tool(self, c, s)
