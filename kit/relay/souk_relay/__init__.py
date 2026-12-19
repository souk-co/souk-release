"""Opt-in Souk-to-Souk typed relay, zero-copy file grant, and child-Souk spawn kit (ADR 0038)."""

import json
import re

MAX_RELAY_HOPS: int = 4
MAX_RELAY_FILES: int = 16
MAX_SPAWN_DEPTH: int = 1
MAX_SPAWNED_CHILDREN: int = 16
PAYLOAD_LIMIT: int = 65536
NAME_LIMIT: int = 128
REFUSED: str = "target souk does not accept relays"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def is_relay(event, kind=None):
    """Whether an event is a relay Input, optionally matching one message kind."""
    from souk import Input

    if not isinstance(event, Input) or event.kind != "relay":
        return False
    return kind is None or event.data.get("kind") == kind


def _file_refs(files):
    out = []
    for entry in files:
        if not isinstance(entry, dict) or not {"message_id", "file_index"} <= set(
            entry
        ):
            raise ValueError(
                "relay files entries must be attachment references from e.files"
            )
        out.append(
            {"message_id": entry["message_id"], "file_index": entry["file_index"]}
        )
    return out


def send(
    to_souk,
    kind,
    ref,
    payload,
    *,
    depth=0,
    thread=None,
    files=(),
    target_revision=None,
    target_ephemeral=None,
):
    """Program action sending a typed relay message (and optional read-only file grants) to a peer Souk."""
    from souk import call

    kwargs = {
        "to_souk": to_souk,
        "kind": kind,
        "ref": ref,
        "payload": payload,
        "depth": depth,
    }
    if files:
        kwargs["files"] = _file_refs(files)
    if target_revision is not None:
        kwargs["target_revision"] = target_revision
    if target_ephemeral is not None:
        kwargs["target_ephemeral"] = target_ephemeral
    return call("relay.send", thread=thread, **kwargs)


def reply(event, kind, payload, *, thread=None, files=()):
    """Reply to a received relay Input, preserving ref and advancing hop depth."""
    data = event.data
    return send(
        data["from_souk"],
        kind,
        data["ref"],
        payload,
        depth=int(data.get("depth", 0)) + 1,
        thread=thread,
        files=files,
    )


def spawn(
    name,
    prefix,
    *,
    ref="",
    admit=None,
    payload=None,
    listed=False,
    thread=None,
):
    """Program action spawning a child Souk from an attested prefix inside this Souk's own bundle."""
    from souk import call

    kwargs = {
        "name": name,
        "prefix": prefix,
        "ref": ref,
        "listed": listed,
    }
    if admit is not None:
        kwargs["admit"] = {str(k): list(v) for k, v in admit.items()}
    if payload is not None:
        kwargs["payload"] = payload
    return call("relay.spawn", thread=thread, **kwargs)


SEND_SCHEMA = {
    "type": "object",
    "description": (
        "Send a typed, host-authenticated relay message (with optional zero-copy read-only "
        "file grants and cryptographic target revision/ephemeral assertions) to another opted-in Souk."
    ),
    "properties": {
        "to_souk": {"type": "string"},
        "kind": {"type": "string"},
        "ref": {"type": "string"},
        "payload": {"type": "object"},
        "depth": {"type": "integer", "minimum": 0},
        "files": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "message_id": {"type": "integer"},
                    "file_index": {"type": "integer", "minimum": 0},
                },
                "required": ["message_id", "file_index"],
            },
        },
        "target_revision": {"type": "string"},
        "target_ephemeral": {"type": "boolean"},
    },
    "required": ["to_souk", "kind", "ref", "payload"],
}

SPAWN_SCHEMA = {
    "type": "object",
    "description": (
        "Spawn an attested child Souk (typically EPHEMERAL=True) from a bundle prefix "
        "embedded inside this Souk's own hashed bundle."
    ),
    "properties": {
        "name": {"type": "string"},
        "prefix": {"type": "string"},
        "ref": {"type": "string"},
        "admit": {
            "type": "object",
            "additionalProperties": {"type": "array", "items": {"type": "string"}},
        },
        "payload": {"type": "object"},
        "listed": {"type": "boolean"},
    },
    "required": ["name", "prefix"],
}


def _check_text(value, label):
    if not isinstance(value, str) or not value or len(value) > NAME_LIMIT:
        raise ValueError(f"{label} must be 1 to {NAME_LIMIT} characters")
    return value


def _check_json_payload(payload, label="payload"):
    if not isinstance(payload, dict):
        raise ValueError(f"{label} must be an object")
    try:
        encoded = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode()
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be strict JSON") from None
    if len(encoded) > PAYLOAD_LIMIT:
        raise ValueError("relay payload too large")
    return payload


def _execute_send(args, ctx):
    to_souk = _check_text(args["to_souk"], "to_souk")
    kind = _check_text(args["kind"], "kind")
    ref = _check_text(args["ref"], "ref")
    depth = args.get("depth", 0)
    if type(depth) is not int or depth < 0:
        raise ValueError("depth must be a non-negative integer")
    if depth > MAX_RELAY_HOPS:
        raise ValueError("relay depth limit reached")
    payload = _check_json_payload(args["payload"])
    files = args.get("files") or ()
    if not isinstance(files, (list, tuple)) or len(files) > MAX_RELAY_FILES:
        raise ValueError(f"at most {MAX_RELAY_FILES} files per relay")
    target_revision = args.get("target_revision")
    if target_revision is not None and (
        not isinstance(target_revision, str) or not _HEX64.fullmatch(target_revision)
    ):
        raise ValueError("target_revision must be a 64-char hex digest")
    target_ephemeral = args.get("target_ephemeral")
    if target_ephemeral is not None and type(target_ephemeral) is not bool:
        raise ValueError("target_ephemeral must be a boolean")
    deliver = ctx.engine.relay_deliver
    if deliver is None:
        raise ValueError(REFUSED)
    return deliver(
        ctx.engine.souk,
        ctx.engine.program()[0],
        ctx.call_id,
        to_souk,
        kind,
        ref,
        payload,
        depth,
        ctx.at,
        files=list(files),
        target_revision=target_revision,
        target_ephemeral=target_ephemeral,
    )


def _execute_spawn(args, ctx):
    name = _check_text(args["name"], "name")
    prefix = _check_text(args["prefix"], "prefix")
    if not prefix.endswith("/") or ".." in prefix.split("/") or prefix.startswith("/"):
        raise ValueError("prefix must be a safe relative folder ending with '/'")
    ref = args.get("ref", "")
    if not isinstance(ref, str) or len(ref) > NAME_LIMIT:
        raise ValueError(f"ref must be at most {NAME_LIMIT} characters")
    admit = args.get("admit") or {}
    if not isinstance(admit, dict):
        raise ValueError("admit must be a mapping of person_id to role list")
    payload = _check_json_payload(args.get("payload") or {})
    listed = args.get("listed", False)
    if type(listed) is not bool:
        raise ValueError("listed must be a boolean")
    spawner = ctx.engine.relay_spawn
    if spawner is None:
        raise ValueError("this host does not allow relay.spawn")
    return spawner(
        ctx.engine.souk,
        ctx.engine.program()[0],
        ctx.call_id,
        name=name,
        prefix=prefix,
        ref=ref,
        admit=admit,
        payload=payload,
        listed=listed,
        at=ctx.at,
    )


def register(registry):
    from tools import Tool

    registry.register(
        Tool(
            "relay.send",
            SEND_SCHEMA,
            _execute_send,
            internal=True,
            program_only=True,
            receipt_fields=("to_souk", "kind", "ref"),
            plain_errors=(
                REFUSED,
                "relay depth limit reached",
                "relay payload too large",
                "cannot relay to self",
                "cannot grant an ephemeral upload to another Souk",
                "target souk revision mismatch",
                "target souk ephemeral mode mismatch",
            ),
        )
    )
    registry.register(
        Tool(
            "relay.spawn",
            SPAWN_SCHEMA,
            _execute_spawn,
            internal=True,
            program_only=True,
            receipt_fields=("name", "prefix", "ref"),
            plain_errors=(
                "this host does not allow relay.spawn",
                "relay spawn depth limit reached",
                "relay child limit reached",
                "no child souk.py found under prefix",
                "relay.spawn can admit only existing members of the parent Souk",
            ),
        )
    )


def peers_of(source: str) -> tuple[str, ...] | None:
    """Read optional literal RELAY_PEERS tuple (plus CONFIG['relay_peers'] if declared), or None."""
    from sandbox import declared

    peers = declared(source, "RELAY_PEERS")
    if peers is not None and (
        not isinstance(peers, tuple) or not all(isinstance(p, str) and p for p in peers)
    ):
        raise ValueError("RELAY_PEERS must be a literal tuple of non-empty Souk IDs")
    cfg = declared(source, "CONFIG")
    extra: tuple[str, ...] = ()
    if isinstance(cfg, dict) and "relay_peers" in cfg:
        raw = cfg["relay_peers"]
        if not isinstance(raw, (list, tuple)) or not all(
            isinstance(p, str) and p for p in raw
        ):
            raise ValueError(
                "CONFIG['relay_peers'] must be a list or tuple of non-empty Souk IDs"
            )
        extra = tuple(p for p in raw if isinstance(p, str))
    if peers is None:
        return tuple(dict.fromkeys(extra)) if extra else None
    base = tuple(p for p in peers if isinstance(p, str))
    return tuple(dict.fromkeys((*base, *extra)))


def check(source):
    peers_of(source)


def guide_notice(engine):
    revision, source = engine.program()
    peers = peers_of(source)
    bundle = engine.bundle(revision)
    child_prefixes = sorted(
        path[: -len("souk.py")]
        for path in bundle
        if path != "souk.py"
        and path.endswith("/souk.py")
        and not path.startswith("kits/")
    )
    if peers is not None:
        names = ", ".join(peers) if peers else "no peers"
        base = (
            f"Relay: this Souk exchanges typed relay messages (and explicitly granted read-only "
            f"file snapshots) with peer Souks ({names})."
        )
    else:
        base = (
            "Relay: this Souk exchanges typed relay messages (and explicitly granted read-only "
            'file snapshots) with other opted-in Souks through `relay.send` and `Input(kind="relay")`.'
        )
    if child_prefixes:
        base += (
            f" It embeds attested child Souk bundles under {', '.join(child_prefixes)} "
            "(inspectable via `souk_program`) that it may spawn on demand via `relay.spawn`."
        )
    return base
