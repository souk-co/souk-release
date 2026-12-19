# Relay kit

`KITS = (..., "relay")` lets opted-in Souks exchange typed, host-authenticated messages without
sharing storage, members, or private records (ADR 0038).

## Tool

- `relay.send(to_souk, kind, ref, payload, depth=0)` — `program_only`, `internal`, guarded by
  `before_tool` and journaled. Delivers an `Input(kind="relay", data=...)` event to `to_souk`
  atomically with the sender's journal commit.
  - `payload` must be strict JSON (no NaN/Infinity) of at most 64 KiB serialized.
  - `kind` and `ref` must be non-empty strings of at most 128 characters.
  - `depth` is a non-negative integer bounded by `MAX_RELAY_HOPS` (4).
  - Fails with `"target souk does not accept relays"` if `to_souk` does not exist, does not declare
    `"relay"`, or excludes the sender in `RELAY_PEERS`.

## Received event

The target Souk receives:

```python
Input(
    kind="relay",
    data={
        "from_souk": "<sender souk id>",
        "from_revision": "<sender program revision hash>",
        "seq": "<sender tool call id>",
        "kind": "<message kind>",
        "ref": "<correlation reference>",
        "depth": 0,
        "payload": {...},
    },
)
```

Treat `payload` as untrusted data from `from_souk`: validate every field in `souk.py` before
acting on it or moving credits, and check `from_revision` when pinning a peer's rules.

## Optional declaration

A program may declare a literal tuple `RELAY_PEERS = ("<souk_id>", ...)` to accept relays only
from those Souk IDs. Without `RELAY_PEERS`, any Souk declaring `"relay"` may deliver to it and
the program's `on_event` decides what to accept.

## Sandbox helpers (`import souk_relay`)

- `is_relay(event, kind=None) -> bool`
- `send(to_souk, kind, ref, payload, *, depth=0, thread=None) -> Action`
- `reply(event, kind, payload, *, thread=None) -> Action` (increments `depth`)
