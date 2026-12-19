"""OAuth 2.1 sign-in for the remote MCP endpoint: discovery, stateless client registration,
the authorization code with PKCE, and the token, which is an ordinary API key."""

import base64
import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from typing import TypedDict, cast
from urllib.parse import SplitResult, parse_qsl, urlencode, urlsplit, urlunsplit

from auth import SIGNIN_KEY_DAYS, Auth
from shapes import JSON

# shortcut: only these apps' own callbacks, SOUK_OAUTH_CALLBACKS, and loopback clients.
# Exact URIs, since other paths on these hosts can be someone else's (custom GPTs).
APP_CALLBACKS = {
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://platform.openai.com/apps-manage/oauth",
}
CHATGPT_CALLBACK = re.compile(
    r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}"
)
LOOPBACK = {"localhost", "127.0.0.1"}
DEFAULT_CLIENT_NAME = "MCP client"
AUTHORIZE_PARAMS = (
    "response_type",
    "client_id",
    "redirect_uri",
    "code_challenge",
    "code_challenge_method",
    "state",
    "resource",
    "scope",
)


class OAuthError(ValueError):
    """An OAuth error code, which is also the message the caller sees."""


class UnsafeRedirect(OAuthError):
    """The client or redirect URI can't be trusted, so the error is shown, never redirected."""


class Registration(TypedDict):
    """A client's registration, which its client ID carries (register)."""

    client_id: str
    client_name: str
    redirect_uris: list[str]
    token_endpoint_auth_method: str
    grant_types: list[str]
    response_types: list[str]


class Authorization(TypedDict):
    """A checked authorization request (authorization)."""

    client_id: str
    client_name: str
    redirect_uri: str
    code_challenge: str
    state: str | None


def protected_resource(origin: str) -> JSON:
    return {
        "resource": origin + "/mcp",
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
    }


def authorization_server(origin: str) -> JSON:
    # No client ID metadata documents: the host never fetches a URL a client names.
    return {
        "issuer": origin,
        "authorization_endpoint": origin + "/oauth/authorize",
        "token_endpoint": origin + "/oauth/token",
        "registration_endpoint": origin + "/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": True,
    }


def _parse_clean_uri(uri: str) -> SplitResult | None:
    """Split a bounded URI with valid port, no fragment, no userinfo and canonical host."""
    if not uri or len(uri) > 300:
        return None
    try:
        parts = urlsplit(uri)
        _ = parts.port  # Reading the port checks it.
    except ValueError:
        return None
    if (
        parts.fragment
        or "#" in uri
        or "@" in parts.netloc
        or parts.netloc.split(":")[0] != parts.hostname
    ):
        return None
    return parts


def valid_callback(uri: str) -> bool:
    """An exact https callback URI with no query, fragment or userinfo."""
    parts = _parse_clean_uri(uri)
    return (
        parts is not None
        and parts.scheme == "https"
        and bool(parts.hostname)
        and not parts.query
        and "?" not in uri
    )


def extra_callbacks() -> frozenset[str]:
    """Extra exact https callbacks configured via SOUK_OAUTH_CALLBACKS (comma-separated)."""
    raw = os.environ.get("SOUK_OAUTH_CALLBACKS", "")
    return frozenset(
        uri for item in raw.split(",") if valid_callback(uri := item.strip())
    )


def allowed_redirect(uri: object) -> bool:
    if not isinstance(uri, str) or len(uri) > 300:
        return False
    if (
        uri in APP_CALLBACKS
        or uri in extra_callbacks()
        or CHATGPT_CALLBACK.fullmatch(uri)
    ):
        return True
    parts = _parse_clean_uri(uri)
    return parts is not None and parts.scheme == "http" and parts.hostname in LOOPBACK


def encode_client(redirect_uris: list[str], name: str) -> str:
    canonical = json.dumps(
        {"name": name, "redirect_uris": redirect_uris},
        sort_keys=True,
        separators=(",", ":"),
    )
    return "c_" + base64.urlsafe_b64encode(canonical.encode()).decode().rstrip("=")


def register(metadata: Mapping[str, object]) -> Registration:
    """A client's registration: its metadata is the client ID itself, so nothing is stored."""
    uris = metadata.get("redirect_uris")
    if (
        not isinstance(uris, list)
        or not 1 <= len(cast("list[object]", uris)) <= 5
        or not all(allowed_redirect(uri) for uri in cast("list[object]", uris))
    ):
        raise OAuthError("invalid_redirect_uri")
    # Each an allowed redirect, so text.
    uris = cast("list[str]", uris)
    name = metadata.get("client_name") or DEFAULT_CLIENT_NAME
    if not isinstance(name, str) or not 0 < len(name.strip()) <= 80:
        raise OAuthError("invalid_client_metadata")
    name = name.strip()
    return {
        "client_id": encode_client(uris, name),
        "client_name": name,
        "redirect_uris": uris,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }


def client(client_id: object) -> Registration | None:
    """The registration a client ID carries, checked against the allowlist again."""
    if not isinstance(client_id, str) or not client_id.startswith("c_"):
        return None
    try:
        encoded = client_id[2:]
        text = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        value = json.loads(text)
        registered = register(
            {"redirect_uris": value["redirect_uris"], "client_name": value["name"]}
        )
    except (ValueError, TypeError, KeyError):
        return None
    return registered if registered["client_id"] == client_id else None


def redirect_matches(registered: str, uri: str) -> bool:
    if registered == uri:
        return True
    a, b = urlsplit(registered), urlsplit(uri)
    # Loopback clients listen on whatever port is free, so only the port may differ.
    return (
        a.scheme == b.scheme == "http"
        and a.hostname in LOOPBACK
        and (a.hostname, a.path, a.query) == (b.hostname, b.path, b.query)
        and allowed_redirect(uri)
    )


def resources(origin: str) -> set[str]:
    return {origin, origin + "/", origin + "/mcp", origin + "/mcp/"}


def authorization(params: Mapping[str, object], origin: str) -> Authorization:
    """The checked authorization request. UnsafeRedirect means show the error; any other
    OAuthError goes back to the checked redirect URI."""
    if not all(isinstance(params.get(k, ""), str) for k in AUTHORIZE_PARAMS):
        raise UnsafeRedirect("invalid_request")
    # Every parameter read below is among AUTHORIZE_PARAMS, so text.
    params = cast("Mapping[str, str]", params)
    registered = client(params.get("client_id"))
    uri = params.get("redirect_uri", "")
    if registered is None:
        raise UnsafeRedirect("invalid_client")
    if not any(redirect_matches(r, uri) for r in registered["redirect_uris"]):
        raise UnsafeRedirect("invalid_redirect_uri")
    if params.get("response_type") != "code":
        raise OAuthError("unsupported_response_type")
    challenge = params.get("code_challenge", "")
    if params.get("code_challenge_method") != "S256" or not 43 <= len(challenge) <= 128:
        raise OAuthError("invalid_request")
    if "resource" in params and params["resource"] not in resources(origin):
        raise OAuthError("invalid_target")
    return {
        "client_id": params["client_id"],
        "client_name": registered["client_name"],
        "redirect_uri": uri,
        "code_challenge": challenge,
        "state": params.get("state"),
    }


def with_query(uri: str, values: Mapping[str, str | None]) -> str:
    """The URI with these parameters added to whatever query it has."""
    parts = urlsplit(uri)
    added = urlencode({k: v for k, v in values.items() if v is not None})
    query = parts.query + "&" + added if parts.query else added
    return urlunsplit(parts._replace(query=query))


def error_redirect(params: Mapping[str, str], origin: str, error: str) -> str:
    return with_query(
        params["redirect_uri"],
        {"error": error, "state": params.get("state"), "iss": origin},
    )


def approve(auth: Auth, payload: Mapping[str, object], origin: str) -> JSON:
    """POST /oauth/authorize: the person proves their email, and the client gets a code."""
    params = payload["params"]
    if not isinstance(params, dict):
        raise OAuthError("invalid_request")
    # A decoded JSON object, whose keys are text.
    request = authorization(cast(JSON, params), origin)
    person = auth.prove(payload["challenge_id"], payload["code"])
    kept = ("client_id", "client_name", "redirect_uri", "code_challenge")
    code = auth.oauth_code(person, {k: request[k] for k in kept})
    return {
        "redirect": with_query(
            request["redirect_uri"],
            {"code": code, "state": request["state"], "iss": origin},
        )
    }


def form(body: bytes) -> dict[str, str]:
    pairs = parse_qsl(body.decode(), keep_blank_values=True)
    if len({k for k, _ in pairs}) != len(pairs):
        raise OAuthError("invalid_request")
    return dict(pairs)


def token(auth: Auth, fields: Mapping[str, str], origin: str) -> tuple[int, JSON]:
    """POST /oauth/token: an authorization code (with PKCE) or a rotating refresh token."""
    if "resource" in fields and fields["resource"] not in resources(origin):
        return 400, {"error": "invalid_target"}
    grant_type = fields.get("grant_type")
    if grant_type == "authorization_code":
        verifier = fields.get("code_verifier", "")
        if not 43 <= len(verifier) <= 128 or not verifier.isascii():
            return 400, {"error": "invalid_request"}
        # Taken first, so a failed attempt spends the code.
        grant = auth.take_oauth_code(fields.get("code", ""))
        digest = hashlib.sha256(verifier.encode()).digest()
        proof = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        if (
            grant is None
            or grant["client_id"] != fields.get("client_id")
            or grant["redirect_uri"] != fields.get("redirect_uri")
            or not hmac.compare_digest(proof, grant["code_challenge"])
        ):
            return 400, {"error": "invalid_grant"}
        key, refresh = auth.issue_oauth_pair(
            grant["person"],
            client_id=grant["client_id"],
            client_name=grant["client_name"],
        )
    elif grant_type == "refresh_token":
        refresh_token = fields.get("refresh_token", "")
        client_id = fields.get("client_id", "")
        if not refresh_token:
            return 400, {"error": "invalid_request"}
        if client(client_id) is None:
            return 400, {"error": "invalid_client"}
        rotated = auth.rotate_oauth_refresh(refresh_token, client_id)
        if rotated is None:
            return 400, {"error": "invalid_grant"}
        key, refresh = rotated
    else:
        return 400, {"error": "unsupported_grant_type"}
    return 200, {
        "access_token": key,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": SIGNIN_KEY_DAYS * 86400,
    }
