"""Keys a Souk holds for its program tools, sealed in the host's database.

The host opens a key only to add it to a request its tool sends to a host that tool lists;
program code, members and the log never see it. The root is the key the runtime seals
model keys under, with a key of its own derived from it.

A key is a fixed string, or an OAuth 2.0 grant the host refreshes: it sends the current
access token, refreshes it before expiry or after a 401, and stores the rotated grant
before using it.
"""

import base64
import hashlib
import json
import os
import threading
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote, quote_plus, urlencode, urlsplit

import tool_fetch
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

if TYPE_CHECKING:
    from shapes import FetchResponse, OAuthGrant
    from store import Store

ROOT = "PROVIDER_CREDENTIAL_ENCRYPTION_KEY"
GRANT = ("token_url", "client_id", "client_secret", "refresh_token")
# A token this close to expiry is refreshed first, so a call never starts on a lapsing one.
EARLY = 60
# A provider that rotates refresh tokens honours only one use: one refresh at a time per key.
LOCKS: dict[tuple[str, str], threading.RLock] = {}
# A refresh's own budget: a call's leftover time could cut it off after the provider rotated.
REFRESH_SECONDS = 30
# shortcut: a grant remembers its last 100 spent refresh tokens; keep all if one is resent later.
SPENT = 100
PENDING_TOOL_PREFIX = "__pending_tool__:"
PENDING_MODEL_PREFIX = "__pending_model__:"


def sealing_key() -> bytes | None:
    """None where the host has no root key: it then holds no tool keys."""
    value = os.environ.get(ROOT, "").strip()
    if not value:
        return None
    root = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    key = HKDF(root, 32, b"", SHA256, context=b"souk.tool-keys.v1")
    assert isinstance(key, bytes)  # one key, not a tuple: num_keys is 1
    return key


def lock(souk: str, name: str) -> threading.RLock:
    return LOCKS.setdefault((souk, name), threading.RLock())


def table(grant: bool) -> str:
    return "tool_grants" if grant else "tool_keys"


def context(souk: str, name: str, grant: bool) -> str:
    return f"{souk}\0{name}" + ("\0grant" if grant else "")


def check(name: str, secret: "str | OAuthGrant") -> None:
    """A key is text, or a grant with an https token_url and the fields a refresh needs."""
    if isinstance(secret, str):
        return
    missing = [f for f in GRANT if not secret.get(f)]
    if missing:
        raise ValueError(f"tool key {name} is a grant without {', '.join(missing)}")
    if urlsplit(secret["token_url"]).scheme != "https":
        raise ValueError(f"tool key {name}'s token_url must be https")


def digest(value: Any) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def seal(souk: str, name: str, secret: Any) -> bytes:
    key = sealing_key()
    if key is None:
        raise ValueError(
            "this host has no key store, so a Souk can't hold keys for its tools here"
        )
    grant = isinstance(secret, dict)
    cipher: Any = cast(Any, AES).new(key, AES.MODE_GCM)
    cipher.update(context(souk, name, grant).encode())
    text = json.dumps(secret) if grant else secret
    sealed, tag = cipher.encrypt_and_digest(text.encode())
    return bytes(cipher.nonce) + tag + sealed


def put(
    store: "Store", souk: str, name: str, secret: "str | Mapping[str, object]"
) -> None:
    """A key set with souk_create or souk_revise, replacing any held under the name. A grant keeps the
    refresh tokens the host already spent, and refuses one of them."""
    with lock(souk, name):
        if isinstance(secret, dict):
            secret = dict(secret, spent=unspent(store, souk, name, secret))
        grant = isinstance(secret, dict)
        sealed = seal(souk, name, secret)
        with store.transaction():
            store.scoped(souk).execute(
                f"DELETE FROM {table(not grant)} WHERE souk=? AND name=?", (name,)
            )
            store.scoped(souk).execute(
                f"INSERT OR REPLACE INTO {table(grant)} (souk, name, sealed) VALUES (?,?,?)",
                (name, sealed),
            )


def unspent(
    store: "Store", souk: str, name: str, grant: "Mapping[str, object]"
) -> list[str]:
    """The refresh tokens this host spent for the key; refuses a grant that resends one."""
    held = read(store, souk, name)
    spent: list[str] = held.get("spent", []) if isinstance(held, dict) else []
    if digest(grant["refresh_token"]) in spent:
        raise ValueError(
            f"tool key {name}'s refresh_token was already spent by this host's own refresh,"
            " so the provider refuses it: get a new grant"
        )
    return spent


def rotate(store: "Store", souk: str, name: str, grant: Mapping[str, object]) -> None:
    """Store a refreshed grant over the one it came from; a grant deleted or replaced by a
    fixed key meanwhile stays gone."""
    with store.transaction():
        store.scoped(souk).execute(
            "UPDATE tool_grants SET sealed=? WHERE souk=? AND name=?",
            (seal(souk, name, grant), name),
        )


def held(store: "Store", souk: str, name: str) -> bool:
    return any(
        store.scoped(souk)
        .execute(f"SELECT 1 FROM {table(grant)} WHERE souk=? AND name=?", (name,))
        .fetchone()
        for grant in (False, True)
    )


def read(store: "Store", souk: str, name: str) -> str | dict[str, Any] | None:
    """The key, opened for one request: text, or a grant as a dict; None when this Souk
    holds none by that name."""
    key = sealing_key()
    for grant in (False, True):
        row = (
            store.scoped(souk)
            .execute(
                f"SELECT sealed FROM {table(grant)} WHERE souk=? AND name=?", (name,)
            )
            .fetchone()
        )
        if row is None or key is None:
            continue
        sealed = bytes(row["sealed"])
        cipher: Any = cast(Any, AES).new(key, AES.MODE_GCM, nonce=sealed[:16])
        cipher.update(context(souk, name, grant).encode())
        text = cipher.decrypt_and_verify(sealed[32:], sealed[16:32]).decode()
        return json.loads(text) if grant else text
    return None


def delete(store: "Store", souk: str, name: str) -> None:
    """Remove any sealed key or grant stored under name for this Souk."""
    with store.transaction():
        for grant in (False, True):
            store.scoped(souk).execute(
                f"DELETE FROM {table(grant)} WHERE souk=? AND name=?", (name,)
            )


def put_pending_tool(
    store: "Store", souk: str, name: str, secret: "str | Mapping[str, object]"
) -> None:
    """Stage a sealed tool key for delayed activation under a reserved slot."""
    put(store, souk, f"{PENDING_TOOL_PREFIX}{name}", secret)


def put_pending_model(store: "Store", souk: str, model: str, secret: str) -> None:
    """Stage a sealed model provider key for delayed activation."""
    put(store, souk, f"{PENDING_MODEL_PREFIX}{model}", secret)


def promote_pending_tool(store: "Store", souk: str, name: str) -> bool:
    """Activate a staged tool key if present, then shred the pending slot."""
    pending_name = f"{PENDING_TOOL_PREFIX}{name}"
    secret = read(store, souk, pending_name)
    if secret is None:
        return False
    put(store, souk, name, secret)
    delete(store, souk, pending_name)
    return True


def pop_pending_model(store: "Store", souk: str, model: str) -> str | None:
    """Read and shred a staged model key for delayed activation."""
    pending_name = f"{PENDING_MODEL_PREFIX}{model}"
    secret = read(store, souk, pending_name)
    if not isinstance(secret, str):
        return None
    delete(store, souk, pending_name)
    return secret


def clear_pending(store: "Store", souk: str) -> None:
    """Shred all staged pending tool/model keys for this Souk."""
    with store.transaction():
        for grant in (False, True):
            store.scoped(souk).execute(
                f"DELETE FROM {table(grant)} WHERE souk=? AND name LIKE '__pending_%'",
                (),
            )


def token(
    store: "Store",
    souk: str,
    name: str,
    rules: Mapping[str, Sequence[str]],
    spent: str | None = None,
) -> Any:
    """The value to send: a fixed key, or a grant's access token, refreshed when it is
    near expiry or is `spent`, the one a server just answered 401 to."""
    with lock(souk, name):
        secret = read(store, souk, name)
        if not isinstance(secret, dict):
            return secret
        current = secret.get("access_token")
        if (
            current
            and current != spent
            and secret.get("expires_at", 0) > time.time() + EARLY
        ):
            return current
        issued = refresh(secret, name, rules)
        # The new refresh token is kept before anything else in the reply can fail.
        if (
            issued.get("refresh_token", secret["refresh_token"])
            != secret["refresh_token"]
        ):
            secret = dict(
                secret,
                refresh_token=issued["refresh_token"],
                spent=[*secret.get("spent", []), digest(secret["refresh_token"])][
                    -SPENT:
                ],
                access_token=None,
            )
            rotate(store, souk, name, secret)
        secret = dict(
            secret,
            access_token=issued["access_token"],
            expires_at=time.time() + int(issued.get("expires_in", 0)),
        )
        rotate(store, souk, name, secret)
        return secret["access_token"]


def basic(grant: Mapping[str, Any]) -> str:
    pair = f"{grant['client_id']}:{grant['client_secret']}".encode()
    return "Basic " + base64.b64encode(pair).decode()


def redact(text: str, *secrets: str | None) -> str:
    """Text a provider sent back, without any of the secrets in any form it may echo them."""
    for value in secrets:
        if value:
            for form in (value, quote_plus(value), quote(value, safe="")):
                text = text.replace(form, "<key>")
    return text


def grant_secrets(grant: Mapping[str, Any]) -> tuple[str | None, ...]:
    return (
        grant["refresh_token"],
        grant["client_secret"],
        grant.get("access_token"),
        basic(grant),
        basic(grant).split(" ")[1],
    )


def refresh(
    grant: Mapping[str, Any], name: str, rules: Mapping[str, Sequence[str]]
) -> dict[str, Any]:
    """A refresh_token grant (RFC 6749 section 6) with the client's Basic credentials, under
    its own deadline. The endpoint must be one of the tool's hosts, like every request that
    carries the key. Returns the provider's reply, parsed."""
    request = dict(
        url=grant["token_url"],
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=urlencode(
            dict(grant_type="refresh_token", refresh_token=grant["refresh_token"])
        ),
    )
    response = tool_fetch.fetch(
        request,
        rules,
        64 << 10,
        time.monotonic() + REFRESH_SECONDS,
        ("Authorization", basic(grant)),
    )
    if response["status"] != 200:
        text = redact(response["text"], *grant_secrets(grant))
        raise ValueError(
            f"fetch failed: refreshing the key {name} got HTTP {response['status']}: {text}"
        )
    return json.loads(response["text"])


def fetch(
    store: "Store",
    souk: str,
    name: str,
    header: str,
    request: object,
    rules: "Mapping[str, Sequence[str]]",
    limit: int,
    deadline: float,
    body_limit: int = tool_fetch.BODY_LIMIT,
) -> "FetchResponse":
    """tool_fetch.fetch with the Souk's key `name` in header; a grant's 401 refreshes once
    and the request goes again."""

    def send(value: str) -> "FetchResponse":
        bearer = f"Bearer {value}" if header.lower() == "authorization" else value
        return tool_fetch.fetch(
            request, rules, limit, deadline, (header, bearer), body_limit
        )

    value = token(store, souk, name, rules)
    if value is None:
        raise ValueError(f"this Souk holds no key {name}")
    sent = [value]
    response = send(value)
    if response["status"] == 401 and isinstance(read(store, souk, name), dict):
        sent.append(token(store, souk, name, rules, spent=value))
        response = send(sent[-1])
    # What goes back to the program, the journal or the log never holds the key.
    held = read(store, souk, name)
    secrets = grant_secrets(held) if isinstance(held, dict) else (held,)
    return {**response, "text": redact(response["text"], *sent, *secrets)}
