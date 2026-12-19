# Model router

A small OpenAI-compatible HTTP router in front of [teep](https://github.com/13rac1/teep). It serves
one model name over an ordered list of attested deployments of that model, each one a teep
`provider:model`. If one deployment stalls or fails, the router moves the call to the next itself,
so a client that repeats a call unchanged still lands elsewhere. The router does routing, failover
and warm-up, and nothing else.

It is one stdlib-only Python file and imports nothing from Souk. Souk runs it from the host image
on the runtime's loopback provider port (ADR 0005, `deploy/cvm/render.py`).

## What it does

- `POST /v1/chat/completions` for `ROUTER_MODEL`.
  - It reads OpenRouter's request-level `provider` routing (`order`, `only`, `ignore`,
    `allow_fallbacks`), but only over the listed deployments, and removes it from the body.
  - It sends the body to teep with `model` set to the chosen deployment's `provider:model`.
  - It stamps `provider: <name>` on every streamed chunk and on non-stream replies. Errors get
    `error.metadata.provider_name`.
  - Deployments teep currently holds as verified are tried first, so a request rarely waits on
    attestation. Demoted ones go last.
  - It holds a stream, headers included, until its first output: non-blank content, reasoning or
    tool-call part, or a finish reason, the same test the runtime's progress timeout uses. Role,
    empty and usage chunks are held with it. If teep refuses, errors, or sends no output within
    `ROUTER_FIRST_OUTPUT_SECONDS`, nothing has reached the client, so the router sends the same
    request to the next listed deployment that teep holds as verified. A 400 or 413 is the request's own fault and is
    returned as is. A non-stream call gets the same treatment, with 90 s for the whole reply.
  - Once output has been forwarded, two generations can't be spliced. If the stream then falls
    silent for `ROUTER_PROGRESS_SECONDS` (a deadline, not a per-read timeout) or breaks, the router ends it with an in-stream error,
    `{"error": {"code": 504, "metadata": {"provider_name": ...}}}`. The runtime retries that
    (its `ObservedProviderStreamError` with a transient code), and the repeat goes elsewhere
    because the deployment is now demoted.
  - A deployment that went silent or broke is demoted: it goes to the end of the order for
    `ROUTER_COOLDOWN_SECONDS`. A refusal or error status moves the call without demoting.
  - Every move is logged. Each chunk, non-stream reply and error carries, beside `provider`,
    `router_moves` (the moves this request made) and `router_demoted` (deployments demoted by
    earlier calls), each a list of `{provider, reason}`, when they are not empty.
  - A request tries at most `ROUTER_ATTEMPTS` deployments. When they all fail, or no listed
    deployment is left, it answers 503. Any other model name gets 404. It never sends anywhere
    except teep, and only for listed deployments.
- `GET /v1/providers` and `GET /v1/models/{model}/endpoints` return OpenRouter's catalogue and
  endpoints shapes for the listed deployments. A client's upstream failover reads these. In Souk
  that client is the agent runtime's `UpstreamFailover`, which it uses with `PROVIDER_LOOPBACK_UPSTREAM_FAILOVER`.
- `GET /v1/stats` returns cumulative counts since start, by fixed names only: completed and failed
  attempts (by kind: `timeout`, `unreachable`, `timeout_after_output`, `unreachable_after_output`, `empty`, `stream_error`, `http_<status>`), a latency histogram, verification refusals, calls refused with
  no deployment left (`router`), demotions, and failovers (a failed attempt the router moved to
  the next deployment), each per
  deployment, plus each deployment's last completed call. The host reads it for its operator stats.
- Warm-up runs at start, then every `ROUTER_WARM_SECONDS`, or every 30 s while a deployment isn't
  verified. Each check reads teep's `GET /v1/tee/report`, which returns 200 only while teep holds a
  published authorization. A deployment without a current authorization gets one fixed one-token
  request, which makes teep verify it in full. A refusal is logged with teep's reply, and that
  deployment is skipped until it verifies. `GET /v1/stats` also serves each deployment's last
  refusal as `refusals`: its time and the reason (the enforced factors that failed in teep's
  report, or the reply's text, at most 500 characters), from this warm-up only, never a client's
  call.

## Config (environment)

| variable | meaning |
|---|---|
| `ROUTER_MODEL` | the one model name clients ask for |
| `ROUTER_ROUTES` | JSON object, deployment name to teep `provider:model`, in order of preference |
| `ROUTER_TEEP_ADDR` | teep's `host:port` |
| `ROUTER_LISTEN_ADDR` | the router's `host:port` |
| `ROUTER_WARM_SECONDS` | warm-up interval once every deployment is verified (default 300) |
| `ROUTER_FIRST_OUTPUT_SECONDS` | wait for a stream's first output before moving the call (default 25) |
| `ROUTER_PROGRESS_SECONDS` | silence after output before the stream ends in an error (default 30) |
| `ROUTER_ATTEMPTS` | deployments one request may try (default 2) |
| `ROUTER_COOLDOWN_SECONDS` | how long a failed deployment stays demoted (default 300) |

The defaults follow Souk's runtime settings. The runtime's read timeout
(`PROVIDER_RUNTIME_REQUEST_TIMEOUT_SECONDS`, 60 s) runs while the router holds headers, so two
25 s waits plus the next deployment's first output fit inside it. `ROUTER_PROGRESS_SECONDS`
matches `MODEL_PROGRESS_TIMEOUT_SECONDS`, and the runtime waits at least 1 s before a retry, so
the deployment is demoted before the repeat arrives.

## What it relies on teep for

The security comes from teep. teep verifies each provider's attestation against its policy, pins
the TLS key or encrypts each request to the attested key, and refuses a request when an enforced
factor fails. It does this before any prompt byte leaves. The router's "verified" state is only a
routing hint read from teep. If teep's authorization has ended, teep verifies again inline.

## Tests

`python -m pytest -q model-router` runs against a fake teep, with no runtime and no network.

## Per-run custody

Only for strict runs, the host generates a random 128-bit token and registers `POST /v1/routing/<32-hex-token>` with
`{"require_attested_e2ee": true}` and uses the returned model name for that
run's provider connection, including its capability probe. The model's token is
removed before forwarding. A registered token's policy cannot change; an unknown
or deleted token is refused. Registration and deletion require the bearer
router capability; absent capabilities disable registration while ordinary model calls
continue to work. The host derives it from `PROVIDER_CREDENTIAL_ENCRYPTION_KEY`
using HKDF-SHA256, empty salt, and context `souk model router v1` (32 bytes, hex encoded).
A network-isolated host-image initialization service writes only the derived value
into a volume mounted read-only by the router, named by `SOUK_MODEL_ROUTER_SECRET_FILE`.
The router never receives the credential root. Standalone routers may instead set
`SOUK_MODEL_ROUTER_SECRET` to the derived value. Deleted tokens are tombstoned until router
restart and cannot be registered again. Reads require possession of the random
token. These loopback interfaces remain inside the trusted host boundary.

For a strict run, each deployment must have `e2ee: true` and no core check
in `allow_fail`. `CORE_CHECKS` is pinned to teep's signed CPU/GPU evidence,
certificate/TCB checks, reportdata and TLS key binding, client nonces, and usable
E2EE, including gateway and compose-manager equivalents, plus code/boot measurements,
compose and event-log integrity, and Tinfoil Sigstore code verification. The router requires
these report factors to be enforced and PASS; teep's explicit N/A is permitted,
but SKIP, missing factors, and deferred E2EE probes are refused. Gateway factors
are required for providers marked `gateway: true` in `ROUTER_POLICIES` or when
the report has a gateway tier; `evidence_verified` is teep's
conditional error sentinel. A current report must also have zero enforced failures.

Other configured exceptions, including hardware registries, CPU/GPU
chain, NVSwitch binding, and model-weight gaps, are permitted and disclosed as `waived_checks` on
every attempt. This list is the provider's complete configured `allow_fail`, not
only checks that happened to fail. The record also identifies `core_checks`.
The former accepted-set environment/metadata settings are removed; core checks
cannot be made optional by configuration. The room selects this policy with
`require_attested_e2ee=True`. Refusals do not consume the forwarding-attempt budget.

Checks happen before room context is forwarded. teep still verifies the actual
connection and encrypts requests, including reauthorization after preflight.
Tinfoil and NEAR metadata contain no core waivers; Phala and Chutes do and are
refused. No shared provider configuration is changed by this patch.

`GET /v1/routing/<token>` returns each attempted provider/model, timestamp, policy,
compact `core_status`, `teep_report_id`, and outcome, including refused and failed attempts.
The ID is `sha256:` plus the SHA-256 of the report serialized as sorted compact
JSON: teep has no native report ID. It identifies the observed snapshot, not a signature.
The full report is not retained in routing records or host run rows.
The record contains no model messages. Capability probes and inference calls share the run
record; it does not identify exact file reads. The report is a teep authorization
snapshot, not a signed binding of an input or output to a quote. Unflagged runs
use the original model/identity without registering or persisting routing evidence.

The host persists the record before acknowledging it with `DELETE` on the same
path. Unknown/deleted tokens cannot send further context. Pending router records
are in memory: a router restart loses them and the host reports evidence unavailable,
with status `evidence_unavailable` and the error text, not success. This does not
change a completed run into a failed one. Registration errors request retry backoff.
A host crash before acknowledgement can leave a record until router
restart. This is not an exactly-once durable audit log.
