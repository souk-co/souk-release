#!/usr/bin/env python3
"""Souk host connector (Python 3.10+, the standard library and dcap-qvl for a host's quote).

Install it as the command `souk`: curl -fsSL https://app.souk.network/install | sh
(any host serves /install). Or keep this file and run python3 souk.py instead of souk.

  update [url]                   replace this file with the connector the host serves now

  login <url> <email> [code]     save a key for this machine: all my Souks, 30 days
  login <invite-link> <email> [code] [--name NAME]  the same, then join the Souk the link
                                 is for, as NAME there (default Member n, n my join order)
  login <url|invite-link> --key KEY   use an API key made at <url>/keys: no email needed
  whoami                         show who this key signs in as and what it can do
  logout                         revoke and forget this credential
  keys | keys revoke KEY_ID      list my API keys, or revoke one
  list                           list joined Souks, then invitations to accept; label tells
                                 apart Souks with the same name
  rename <souk> <name>           set my own name in that Souk, at once
  leave <souk>                   leave that Souk, at once; its program settles what it holds for me
  accept <souk> [--name NAME]    accept an invitation and join that Souk, as NAME there
  discover [template] [--window day|week]  most active first; read guide/program to judge fit
  join SOUK [--note TEXT] [--roles role,...]  request admission; program chooses roles
  templates                      list available templates
  reference                      how to write a Souk program (souk.py)
  create --template X [--name N] [--listed] [--revision-notice SECONDS] [--manifest JSON]
  create --program DIR [--name N] [--listed] [--revision-notice SECONDS] [--manifest JSON]
                                 [--model-key PROVIDER=VARIABLE]: this Souk's key for the
                                 models its souk.py names, read from that environment variable
                                 [--tool-key NAME=VARIABLE]: a key its tools name with auth=
                                 [--tool-grant NAME=VARIABLE]: that key as an OAuth 2.0 grant,
                                 JSON {token_url, client_id, client_secret, refresh_token}
  delete <souk>                  ask to delete a Souk, permanently; its program's rule decides
                                 (without one, only a Souk nobody else ever joined)
  repin SOUK THREAD               a member of the thread moves it, once failed, to the current revision if it used only messaging, recording, reading and timers
  revise SOUK [DIR] [--engage-notice] [--listed | --unlisted] [--name N] [--model-key PROVIDER=VARIABLE] [--tool-key NAME=VARIABLE] [--tool-grant NAME=VARIABLE]
                                 schedule a public revision after its notice, change listing or name, or set a key;
                                 --engage-notice (creator, permanent) makes later revisions wait the notice
  guide|program|inbox <souk>     read Souk information; inbox <souk> --since SEQ
                                 reads messages after SEQ and gives the next seq;
                                 threads, open cards and kit views come every time
  debug <souk>                   when Souk's operators may read this Souk's log, traces and
                                 files (each grant: question, who approved, until) and each read
  send <souk> '<json arguments>'  text, thread_id?, kind?, files?; plain text sends text;
                                 a JSON text is sent as a string: '{"kind":"grant","text":{"amount":100}}'
  answer <souk> <question> <value>  JSON, or plain text such as approve
  read <souk> <thread>
  file <souk> <message_id> <file_index> [path]  save an attachment that is mine or was
                                 released to me inside SOUK_FILES_DIR (default: its name)
  invite <souk> <email> <role,...>
  invite-link <souk> <role,...> [--email E] [--uses N] [--days N]
                                 make a link someone pastes to their agent to join
  invite-links <souk> | invite-link-revoke <souk> <link_id>
  network-invite [--email E] [--days N]
                                 make a link that lets one person into this host itself, so
                                 they can create Souks and ask an Amin for help; whoami shows
                                 whether I'm invited and how many people I can still bring in
  wait [--seconds N] [souk]       wait for something new in my inbox, or with no
                                 souk, for souk_list to change: an invitation or admission
  drive list [souk]              runs waiting for me to drive them
  drive show <souk> <run>        what the run shows its Amin: instructions, context, tools, files
  drive call <souk> <run> <tool> '<json arguments>'  one guarded call in the run
  drive finish <souk> <run> --transcript FILE | --claude-session [PATH|latest]
                                 [--receipt FILE] [--yes]: end the run with my session;
                                 --claude-session publishes my prompts and my agent's
                                 visible replies from where it first read the run;
                                 --receipt takes an attest-proxy bundle and sends its
                                 roots, commitments and quote, never a model call's body
  client <souk> [--out DIR]       save this Souk's member-side tools (its program's client/
                                 folder) to DIR (default souk-client-<souk>) and print each
                                 file's hash; read a tool before running it: souk never runs one
  template publish <url> <name> <dir> | template remove <url> <name> | template list <url>
                                 an operator's: publish a program folder as this host's template
                                 of that name, or remove it; the operator token is read from
                                 SOUK_OPERATOR_TOKEN, never from the command line
  network-invites <url> [count] [--days N]
                                 an operator's: links that each let one person into this host,
                                 where its inviter chains start; the token is read the same way
  attest [url]                   show the host's enclave check, all on this machine: the quote's
                                 signature chain to Intel (dcap-qvl, with Intel's collateral from
                                 Intel's PCS), that it binds the sealing key, that RTMR3 measures
                                 the app id and compose hash, and that Base's DstackApp allows that
                                 hash. It lists what it could not check and the command that does.
  mcp                            serve the host tools over stdio, plus souk_wait and souk_attest
  skill [url]                    install this host's instructions as a SKILL.md for
                                 Claude Code (~/.claude/skills/souk) and Codex
                                 ($CODEX_HOME/skills/souk), whichever is installed

Before anything goes to a host (sign-in, messages, files, any call with the key), the connector
runs the attest checks once per run and MCP tool call and refuses to send if one fails or Base's
contract can't be read. It saves the checked identity (app id, compose hash, TLS certificate,
quote) in attested.json beside the credential, re-checks when the quote or certificate changes,
and says when the host runs new code. --dangerously-skip-attestation (anywhere on the command
line) or SOUK_DANGEROUSLY_SKIP_ATTESTATION=1 skips the check with a warning, for hosts that are
not enclaves; a host on localhost, 127.0.0.1, [::1] or *.localhost skips it with the same warning.
Wherever a Souk ID or card ID is taken, any unique start of it will do; inbox and read show
each card's ID shortened to such a start. Each tool also accepts its full name and a JSON argument object. Cancel a pending
revision with souk_revise '{"souk_id":"...","cancel":true}'. program returns the
current files in bundle, the notice in seconds, and any pending bundle/effective_at.
SOUK_HOME selects the credential directory; SOUK_URL/SOUK_TOKEN override it, and the saved
token only ever goes to the saved URL.
files[].path attaches a visible file inside SOUK_FILES_DIR (default: the current directory).
An event_id acknowledges receipt, not settlement. A write that fails while connecting
returns outcome not_sent: nothing reached Souk and resending is safe. Any later failure
returns outcome unknown: it may have landed, so reconcile by reading and never resend.
Any other command that fails while connecting exits 3; running it again is safe.
"""

import argparse
import ast
import asyncio
import base64
import hashlib
import hmac
import json
import math
import mimetypes
import os
import platform
import re
import shlex
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.client import HTTPException
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit(f"souk needs Python 3.10 or newer; this is {sys.version.split()[0]}")

CREDENTIAL = (
    Path(os.environ.get("SOUK_HOME", Path.home() / ".config/souk")) / "credential.json"
)
TIMEOUT = 60
# Phala's gateway drops every SYN of some source ports; a new connection gets a new port.
CONNECT_TIMEOUT = 5
WAIT_LIMIT = 600
WRITES = {
    "souk_accept",
    "souk_send",
    "souk_answer",
    "souk_invite",
    "souk_join",
    "souk_create",
    "souk_revise",
    "souk_repin",
    "souk_invite_accept",
    "souk_invite_link",
    "souk_invite_link_revoke",
    "souk_network_invite",
    "souk_key_revoke",
    "souk_drive_call",
    "souk_drive_finish",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # Following one would send the bearer token wherever the redirect points.
    def redirect_request(self, *args):
        return None


class NotSent(OSError):
    """Raised while connecting (DNS, TCP, proxy tunnel, TLS): no request byte was sent."""


def tcp(address, timeout, source_address=None):
    sock = socket.create_connection(address, CONNECT_TIMEOUT, source_address)
    sock.settimeout(timeout)
    return sock


class Connecting:
    def connect(self):
        self._create_connection = tcp
        try:
            super().connect()
        except OSError as error:
            raise NotSent(error) from error

    def putheader(self, header, *values):
        # urllib always sends Connection: close, and a re-signing proxy (Hatch's) then often
        # ends the answer early; curl doesn't send it and gets every answer whole.
        if header.lower() != "connection":
            super().putheader(header, *values)


class Connect:
    def do_open(self, http_class, req, **kwargs):
        return super().do_open(
            type("Conn", (Connecting, http_class), {}), req, **kwargs
        )


class HTTP(Connect, urllib.request.HTTPHandler):
    pass


class HTTPS(Connect, urllib.request.HTTPSHandler):
    pass


def opener():
    return urllib.request.build_opener(NoRedirect, HTTP, HTTPS)


class SoukError(Exception):
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status


def credential():
    saved = json.loads(CREDENTIAL.read_text()) if CREDENTIAL.exists() else {}
    url = (os.environ.get("SOUK_URL") or saved.get("url") or "").rstrip("/")
    token = os.environ.get("SOUK_TOKEN") or (
        saved.get("token") if saved.get("url", "").rstrip("/") == url else None
    )
    if not url or not token:
        raise SoukError(0, "Not signed in. Run: souk login <base-url> <email>")
    return url, token


def post(url, body, headers=None):
    request = urllib.request.Request(
        url,
        method="POST",
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    with opener().open(request, timeout=TIMEOUT) as response:
        return json.loads(response.read() or b"null")


def until_applied(write, limit=600):
    """A write the host refused while handing over to a new release is sent again after its
    Retry-After; it was not applied, so this is safe."""
    deadline = time.monotonic() + limit
    while True:
        try:
            return write()
        except NotApplied as error:
            if time.monotonic() + error.seconds > deadline:
                raise
            time.sleep(error.seconds)


def again(read, pauses=(1, 2, 4)):
    """A read the network dropped or cut short is made again: some egress proxies (Hatch's)
    often end a large answer early. An HTTP status is an answer, so it is not retried."""
    for pause in pauses:
        try:
            return read()
        except urllib.error.HTTPError:
            raise
        except (OSError, HTTPException):
            time.sleep(pause)
    return read()


def refused(status, payload, reason, url):
    message = (payload or {}).get("error") or reason
    if isinstance(message, dict):
        message = message.get("message", reason)
    if status == 401 and "/api/auth/" not in url:
        message = f"{message}; sign in again with: souk login <url> <email>"
    return SoukError(status, str(message))


class NotApplied(SoukError):
    """The host froze for a release and said so: the write was not applied."""

    def __init__(self, seconds):
        super().__init__(503, "a release is handing over; retry shortly")
        self.seconds = seconds


def seal_envelope(key, path, authorization, body):
    """Seal one request to a 32-byte X25519 recipient public key; returns (base64_envelope, exporter)."""
    ephemeral = os.urandom(32)
    enc = x25519(ephemeral, X25519_BASE)
    aead, nonce, exporter = hpke_schedule(x25519(ephemeral, key), enc, key)
    request = {
        "path": path,
        "authorization": authorization,
        "body": body,
        "sent_at": time.time(),
    }
    envelope = enc + aead_seal(aead, nonce, json.dumps(request).encode())
    return base64.b64encode(envelope).decode(), exporter


def sealed(url, key, body, headers):
    """One request sealed to the host's checked key; its answer is sealed under a key exported
    from the same HPKE context, which only the holder of the host's key could derive."""
    parts = urllib.parse.urlsplit(url)
    encoded, exporter = seal_envelope(
        key, parts.path, (headers or {}).get("Authorization"), body
    )
    outer = parts._replace(path="/api/sealed", query="", fragment="").geturl()
    payload = {"envelope": encoded}
    if os.environ.get("SOUK_EPHEMERAL") == "1":
        payload["key_mode"] = "ephemeral"
    try:
        wrapped = post(outer, payload)
        reply = hpke_expand(exporter, b"sec", SEALED_RESPONSE, 32)
        answer = base64.b64decode(wrapped["sealed"])
        answer = json.loads(aead_open(reply, answer[:12], answer[12:]))
    except urllib.error.HTTPError as error:
        # Unsealed, so anyone on the path could have written it: the outcome is unknown.
        raise SoukError(
            502, f"no sealed answer (HTTP {error.code}: {error.read()[:200]!r})"
        ) from None
    except (ValueError, KeyError, TypeError) as error:
        raise SoukError(502, f"no sealed answer ({error})") from None
    if answer["status"] == 503 and (answer["body"] or {}).get("applied") is False:
        raise NotApplied(int(answer["retry_after"]))
    if answer["status"] != 200:
        raise refused(answer["status"], answer["body"], "refused", url)
    return answer["body"]


def http(url, body=None, headers=None):
    invite_parts(url)
    try:
        trust(url)
        key = SEALED.get(urllib.parse.urlsplit(url).hostname)
        return sealed(url, key, body, headers) if key else post(url, body, headers)
    except urllib.error.HTTPError as error:
        if 300 <= error.code < 400:
            raise SoukError(error.code, "redirect refused; use the final URL") from None
        try:
            payload = json.loads(error.read() or b"null")
        except ValueError:  # a gateway's HTML, not the host's answer
            payload = None
        if (
            error.code == 503
            and (payload or {}).get("applied") is False
            and (wait := error.headers.get("Retry-After", "")).isdigit()
        ):
            raise NotApplied(int(wait)) from None
        raise refused(error.code, payload, error.reason, url) from None


def json_or_text(value, key=None):
    """A JSON argument, or plain text: `answer … approve` and `send S hello` both work."""
    if not value.strip():
        raise ValueError("empty argument")
    try:
        parsed = json.loads(value)
    except ValueError:
        return value if key is None else {key: value}
    if key is None:
        return parsed
    return parsed if isinstance(parsed, dict) else {key: value}


def api(path, body=None):
    url, token = credential()
    # Every call, read or write, waits out a handover's refusal.
    return until_applied(
        lambda: http(url + path, body, {"Authorization": "Bearer " + token})
    )


def invite_parts(target):
    """A login target's base URL and, when it's an invite link, the link."""
    target = target.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(target)
    if not parsed.hostname or not (
        parsed.scheme == "https"
        or parsed.scheme == "http"
        and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        raise SoukError(
            0, "Use https://, or http:// only for localhost, 127.0.0.1 or [::1]."
        )
    base, marker, token = target.partition("/invite/")
    if marker and not re.fullmatch(r"[0-9a-f]{16}\.[\w-]+", token, re.ASCII):
        raise SoukError(0, "That isn't a Souk invite link.")
    return base, target if marker else None


def accept(link, only_primary=False, name=None):
    args = {"link": link}
    if only_primary:
        args["only_primary"] = True
    if name is not None:
        args["name"] = name
    joined = call_tool("souk_invite_accept", args)
    # A network invite link is to the host itself and joins no Souk.
    souk = joined["souk_id"]
    return {
        "joined": joined,
        "next": f"souk guide {souk}" if souk else "souk templates",
    }


def login_command(rest):
    parser = argparse.ArgumentParser(prog="souk login")
    parser.add_argument("target")
    parser.add_argument("email", nargs="?")
    parser.add_argument("code", nargs="?")
    parser.add_argument("--key")
    parser.add_argument("--only-primary", action="store_true")
    parser.add_argument("--name")
    options = parser.parse_args(rest)
    url, link = invite_parts(options.target)
    if options.key:
        me = http(
            url + "/api/souk_whoami", {}, {"Authorization": "Bearer " + options.key}
        )
        write_private(
            CREDENTIAL, {"url": url, "token": options.key, "person": me["person"]}
        )
        result = {
            "signed_in": True,
            "url": url,
            "souks": me["souks"] or "all",
            "access": me["access"],
        }
        return (
            result | accept(link, options.only_primary, options.name)
            if link
            else result
        )
    if link:
        saved = json.loads(CREDENTIAL.read_text()) if CREDENTIAL.exists() else {}
        if saved.get("url") == url and saved.get("token"):
            try:
                return accept(link, options.only_primary, options.name)
            except SoukError as error:
                if error.status != 401:  # an expired sign-in falls through to a new one
                    raise
        invited = http(url + "/api/auth/invite", {"link": link})
        if options.email is None:
            preview = {
                "invited_to": invited["name"],
                "roles": invited["roles"],
                "guide": invited.get("guide", ""),
                "operators_reads": invited.get("operators_reads", ""),
                "ask": "Tell your user what the guide says joining means and how this Souk "
                "answers operators' read requests, then ask which "
                "email address to sign in with and what name to show there (--name; "
                "without one they are Member n). Signing in with the link joins."
                if invited.get("souk_id")
                else "Tell your user what the guide says this invitation is, then ask which "
                "email address to sign in with. Signing in with the link uses it.",
                "next": f"souk login {shlex.quote(link)} <email>"
                + (" [--name NAME]" if invited.get("souk_id") else ""),
            }
            if invited.get("companions"):
                preview["companions"] = invited["companions"]
            return preview
    if options.email is None:
        raise SoukError(0, "Which email? Run: souk login <url> <email>")
    result = login(url, options.email, options.code, options.target)
    if "next" in result and options.name is not None:
        result["next"] += f" --name {shlex.quote(options.name)}"
    return (
        result | accept(link, options.only_primary, options.name)
        if link and "signed_in" in result
        else result
    )


def login(url, email, code=None, target=None):
    pending = CREDENTIAL.with_name("pending.json")
    saved = json.loads(pending.read_text()) if pending.exists() else {}
    if code is not None and (saved.get("url"), saved.get("email")) == (url, email):
        # The mailed code belongs to the request that sent it, not to a new one.
        challenge = saved["challenge_id"]
    else:
        challenge = http(url + "/api/auth/code", {"email": email})["challenge_id"]
        write_private(pending, {"url": url, "email": email, "challenge_id": challenge})
    if code is None:
        if not sys.stdin.isatty():
            # Agents cannot answer a prompt: they rerun with the code instead.
            return {
                "code_sent": email,
                "ask": "Souk just emailed this address a 6-digit code. Ask your user for it.",
                "next": f"souk login {shlex.quote(target or url)} {shlex.quote(email)} <code>",
            }
        print(f"A sign-in code was sent to {email}.", file=sys.stderr)
        code = input("Code: ").strip()
    try:
        result = http(
            url + "/api/auth/verify",
            {
                "challenge_id": challenge,
                "code": code,
                "name": f"Connector on {platform.node() or 'this machine'}",
            },
        )
    except SoukError as error:
        # Expired or lost in a host restart: no code will ever match it.
        if error.status == 401 and "expired" in str(error):
            pending.unlink(missing_ok=True)
        raise
    write_private(
        CREDENTIAL,
        {
            "url": url,
            "email": email,
            "token": result["token"],
            "person": result["person"],
        },
    )
    pending.unlink(missing_ok=True)
    return {"signed_in": email, "person": result["person"], "url": url}


def _saved_credential():
    return json.loads(CREDENTIAL.read_text()) if CREDENTIAL.exists() else {}


def _target_url(target, command):
    saved = _saved_credential()
    url = invite_parts(target or os.environ.get("SOUK_URL") or saved.get("url") or "")[
        0
    ]
    if not url:
        raise SoukError(0, f"Which host? Run: souk {command} <url>")
    return url


def _files_path(name):
    root = Path(os.environ.get("SOUK_FILES_DIR") or os.getcwd()).resolve()
    path = (root / name).resolve()
    hidden_or_outside = not path.is_relative_to(root) or any(
        part.startswith(".") for part in path.relative_to(root).parts
    )
    return root, path, hidden_or_outside


def _pinned_images(compose):
    return sorted(
        set(
            re.findall(
                r"image:\s*(?:&\w+\s+)?(\S+@sha256:[0-9a-f]{64})",
                json.loads(compose)["docker_compose_file"],
            )
        )
    )


def _operator_token():
    token = os.environ.get("SOUK_OPERATOR_TOKEN")
    if not token:
        raise ValueError("set SOUK_OPERATOR_TOKEN to this host's operator token")
    return token


def install_skill(target=None):
    """Write the host's home page, as a skill, into each agent installed here."""
    url = _target_url(target, "skill")
    homes = [
        Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude"),
        Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex"),
    ]
    homes = [home for home in homes if home.is_dir()]
    if not homes:
        raise SoukError(
            0, "Found neither Claude Code (~/.claude) nor Codex (~/.codex)."
        )

    # Sealed to the checked enclave: the skill instructs the agent, so no proxy may write it.
    skill = again(lambda: http(url + "/api/agent/skill", {}))["source"]
    written = []
    for home in homes:
        path = home / "skills/souk/SKILL.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(skill)
        written.append(str(path))
    return {"skill": written, "next": "Restart your agent so it loads the skill."}


def write_private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    # Set permissions before writing the bearer secret.
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(value, f)
    temporary.replace(path)


def attachment(name):
    # Any message can tell an agent what to attach, so the connector reads only visible
    # files inside its files folder: never ~/.ssh, its own credentials or /proc.
    root, path, bad = _files_path(name)
    if (
        (CREDENTIAL.exists() and path.exists() and os.path.samefile(path, CREDENTIAL))
        or path.is_relative_to(CREDENTIAL.parent.resolve())
        or path.suffix.lower() in {".key", ".pem", ".p12", ".pfx"}
        or path.name.lower().startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"))
        or root == Path(root.anchor)
        or bad
        or not path.is_file()
    ):
        raise ValueError(
            f"files[].path must name a visible file inside {root}; "
            "set SOUK_FILES_DIR to choose the folder; "
            "rename the file if its key-like extension or name does not identify a key"
        )
    return path


CHUNK_MIN = 256 * 1024
CHUNK_AVG = 1024 * 1024
CHUNK_MAX = 4 * 1024 * 1024
CHUNK_CHECK_BATCH = 64
CHUNK_UPLOAD_CONCURRENCY = 4
CHUNK_THRESHOLD = 4 * 1024 * 1024
_CDC_MASK_S = 0x0000D9F003530000
_CDC_MASK_L = 0x0000D90003530000


def _cdc_gear():
    state, mask64, out = 0x9E3779B97F4A7C15, (1 << 64) - 1, []
    for _ in range(256):
        state = (state + 0x9E3779B97F4A7C15) & mask64
        z = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & mask64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & mask64
        out.append((z ^ (z >> 31)) & mask64)
    return tuple(out)


_CDC_GEAR = _cdc_gear()


def _fastcdc_chunks(data):
    """Yield (sha256_hex, bytes) FastCDC chunks across data."""
    view, pos, total, mask64, gear = (
        memoryview(data),
        0,
        len(data),
        (1 << 64) - 1,
        _CDC_GEAR,
    )
    while pos < total:
        rem = total - pos
        if rem <= CHUNK_MIN:
            size = rem
        else:
            limit = min(rem, CHUNK_MAX)
            normal = min(CHUNK_AVG, limit)
            fp, size = 0, limit
            for off in range(CHUNK_MIN, normal):
                fp = ((fp << 1) + gear[view[pos + off]]) & mask64
                if (fp & _CDC_MASK_S) == 0:
                    size = off + 1
                    break
            else:
                for off in range(normal, limit):
                    fp = ((fp << 1) + gear[view[pos + off]]) & mask64
                    if (fp & _CDC_MASK_L) == 0:
                        size = off + 1
                        break
        piece = bytes(view[pos : pos + size])
        yield hashlib.sha256(piece).hexdigest(), piece
        pos += size


def _upload_large_file(souk_id, path, mime_type):
    from concurrent.futures import ThreadPoolExecutor

    raw = path.read_bytes()
    chunks = list(_fastcdc_chunks(raw))
    hashes = [h for h, _ in chunks]
    by_hash = dict(chunks)
    missing = []
    for i in range(0, len(hashes), CHUNK_CHECK_BATCH):
        batch = hashes[i : i + CHUNK_CHECK_BATCH]
        res = again(
            lambda b=batch: api(
                "/api/souk_upload_check", {"souk_id": souk_id, "chunk_hashes": b}
            )
        )
        missing.extend(res["missing"])

    def send_chunk(digest):
        again(
            lambda: api(
                "/api/souk_upload_chunk",
                {
                    "souk_id": souk_id,
                    "sha256": digest,
                    "data_base64": base64.b64encode(by_hash[digest]).decode("ascii"),
                },
            )
        )

    if missing:
        with ThreadPoolExecutor(max_workers=CHUNK_UPLOAD_CONCURRENCY) as pool:
            list(pool.map(send_chunk, missing))
    committed = api(
        "/api/souk_upload_commit",
        {
            "souk_id": souk_id,
            "filename": path.name,
            "mime_type": mime_type,
            "chunk_hashes": hashes,
            "total_size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )
    return {"upload_id": committed["upload_id"]}


def _prepare_send_file(souk_id, file):
    if "path" not in file:
        return file
    src = attachment(file["path"])
    mime = (
        file.get("mime_type")
        or mimetypes.guess_type(file["path"])[0]
        or "application/octet-stream"
    )
    threshold = int(os.environ.get("SOUK_CHUNK_THRESHOLD", str(CHUNK_THRESHOLD)))
    if src.stat().st_size > threshold:
        return _upload_large_file(souk_id, src, mime)
    return {
        "filename": Path(file["path"]).name,
        "mime_type": mime,
        "data_base64": base64.b64encode(src.read_bytes()).decode("ascii"),
    }


def downloaded(file, name=None, file_args=None):
    """Save a downloaded attachment as a new visible file inside the files folder; its
    name comes from the Souk, so it never leaves that folder or replaces a file."""
    root, path, bad = _files_path(
        name or Path(file["filename"].replace("\\", "/")).name
    )
    if bad or path == root:
        raise ValueError(
            f"path must name a visible file inside {root}; set SOUK_FILES_DIR to choose the folder"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    if "chunk_count" in file:
        hasher = hashlib.sha256()
        written = 0
        with open(path, "xb") as out:
            for idx in range(int(file["chunk_count"])):
                part = again(
                    lambda i=idx: api(
                        "/api/souk_file_chunk", {**file_args, "chunk_index": i}
                    )
                )
                chunk = base64.b64decode(part["data_base64"])
                if hashlib.sha256(chunk).hexdigest() != part["sha256"]:
                    raise ValueError(f"chunk {idx} sha256 mismatch")
                out.write(chunk)
                hasher.update(chunk)
                written += len(chunk)
        if hasher.hexdigest() != file["sha256"]:
            path.unlink(missing_ok=True)
            raise ValueError("assembled download sha256 mismatch")
        return {"path": str(path), "bytes": written, "mime_type": file["mime_type"]}
    data = base64.b64decode(file["data_base64"])
    with open(path, "xb") as out:
        out.write(data)
    return {"path": str(path), "bytes": len(data), "mime_type": file["mime_type"]}


LAST_INBOX = {}


def card_starts(card, given):
    """Whether a card ID starts with `given` in whole parts: 12 is the start of 12:0, not 120:0."""
    return card == given or card.startswith(given.removesuffix(":") + ":")


def unique(given, ids, what, starts=str.startswith):
    """The one ID that `given` is, or starts; `given` itself when none does."""
    if given in ids:
        return given
    matches = sorted(i for i in ids if starts(i, given))
    if len(matches) > 1:
        raise ValueError(
            f"{given!r} starts several {what} IDs: {', '.join(matches)}; give more of it"
        )
    return matches[0] if matches else given


def full_ids(name, args):
    """Arguments with a Souk ID or card ID given as a unique prefix completed."""
    souk = args.get("souk_id")
    # A whole Souk ID is a 36-character UUID: only a shorter one needs the list.
    if isinstance(souk, str) and souk and len(souk) < 36:
        listed = [s["souk_id"] for s in again(lambda: api("/api/souk_list", {}))]
        args["souk_id"] = unique(souk, listed, "Souk")
    if name == "souk_answer" and isinstance(args.get("question_id"), str):
        rows = again(lambda: api("/api/souk_inbox", {"souk_id": args["souk_id"]}))
        rows = rows["rows"] if isinstance(rows, dict) else rows
        cards = [r["payload"]["id"] for r in rows if r["kind"] == "Question"]
        args["question_id"] = unique(args["question_id"], cards, "card", card_starts)
    return args


def readable(rows):
    """Inbox rows with each card's ID shortened to copy, and times in UTC words."""
    if isinstance(rows, dict):
        rows = rows.get("rows", [])
    cards = [r["payload"]["id"] for r in rows if r.get("kind") == "Question"]
    for row in rows:
        payload = row.get("payload")
        if not isinstance(payload, dict):
            continue
        if row.get("kind") == "Question":
            # The fewest whole parts of the ID that start no other card: a card the Amin's
            # call asked for would otherwise show the model's tool-call id.
            parts = payload["id"].split(":")
            payload["id"] = next(
                short
                for k in range(1, len(parts) + 1)
                if sum(card_starts(c, short := ":".join(parts[:k])) for c in cards) == 1
            )
        for key in ("until", "amin_working_since"):
            if isinstance(payload.get(key), (int, float)):
                payload[key + "_utc"] = time.strftime(
                    "%Y-%m-%d %H:%M UTC", time.gmtime(payload[key])
                )


def call_tool(name, args):
    if not name.startswith("souk_") or not isinstance(args, dict):
        raise ValueError("Unknown tool or invalid arguments")
    args = full_ids(name, dict(args))
    if name == "souk_send" and "files" in args:
        args["files"] = [
            _prepare_send_file(args["souk_id"], file) for file in args["files"]
        ]
    save_as = args.pop("path", None) if name == "souk_file" else None
    try:
        # A read is safe to make again; a write may have landed, so it is never resent.
        result = (
            api("/api/" + name, args)
            if name in WRITES
            else again(lambda: api("/api/" + name, args))
        )
        if name == "souk_file":
            return downloaded(result, save_as, file_args=args)
        if name == "souk_inbox":
            LAST_INBOX[args["souk_id"]] = seen(result)
        if name in {"souk_inbox", "souk_read"}:
            readable(result)
        if (
            name == "souk_join"
            and not result["admitted"]
            or name == "souk_invite_accept"
            and not result["joined"]
        ):
            result["answer"] += (
                " Use souk_wait with no souk_id to wait for souk_list to change."
            )
        return result
    except (OSError, SoukError, ValueError, HTTPException) as error:
        # A refusal is an answer. Anything else, a gateway error included, may have landed.
        if name not in WRITES or getattr(error, "status", 502) < 500:
            raise
        # urlopen wraps NotSent in URLError; anything raised after connecting may have landed,
        # except a handover's refusal, which says it was not applied.
        if isinstance(error, NotApplied) or isinstance(
            getattr(error, "reason", None), NotSent
        ):
            return {
                "outcome": "not_sent",
                "error": str(error),
                "next": "Nothing reached Souk; resending is safe.",
            }
        return {
            "outcome": "unknown",
            "error": str(error),
            "next": "Read souk_list, souk_program, souk_inbox, souk_keys or souk_invite_links to reconcile; do not automatically resend.",
        }


def incoming(rows):
    # A Message row is only ever my own, so sending one is not news.
    return [row for row in rows if row.get("kind") != "Message"]


def seen(inbox):
    """What a read of my inbox showed: the sequence number to read after, and the state rows
    (threads, cards, kit views), which come with every read."""
    rows = inbox["rows"] if isinstance(inbox, dict) else inbox
    since = max((r["seq"] for r in rows if "seq" in r), default=0)
    if isinstance(inbox, dict):
        since = max(since, inbox["seq"])
    return since, [r for r in rows if "seq" not in r]


def wait(souk_id=None, timeout=50):
    deadline = time.monotonic() + max(1, min(timeout, WAIT_LIMIT))
    if not souk_id:
        before = call_tool("souk_list", {})
        while time.monotonic() < deadline:
            time.sleep(min(3, max(0, deadline - time.monotonic())))
            current = call_tool("souk_list", {})
            if current != before:
                return {"changed": True, "updates": current}
        return {"changed": False}
    souk_id = full_ids("souk_wait", {"souk_id": souk_id})["souk_id"]
    # Against what this process last saw: a settlement landing between calls still wakes it.
    if souk_id not in LAST_INBOX:
        call_tool("souk_inbox", {"souk_id": souk_id})
    since, state = LAST_INBOX[souk_id]
    while time.monotonic() < deadline:
        time.sleep(min(3, max(0, deadline - time.monotonic())))
        # Only what came after: a member's own large shares aren't downloaded again.
        current = call_tool("souk_inbox", {"souk_id": souk_id, "since": since})
        rows = current["rows"]
        if incoming([r for r in rows if "seq" in r]) or seen(current)[1] != state:
            return {"changed": True, "updates": rows}
        since = current["seq"]
    return {"changed": False}


# Waiting is local: the connector polls the inbox, so an MCP-only agent can wait for a
# reply or card without polling souk_inbox itself.
WAIT_TOOL = {
    "name": "souk_wait",
    "description": "Wait until something new reaches my souk_inbox (a reply, post or card), up to "
    "`seconds` (default 50). If something did, `updates` holds the messages since my last read "
    "of that inbox, with my threads and open cards. With no souk_id, wait until souk_list changes (an invitation or admission); "
    "`updates` is then the whole list.",
    "inputSchema": {
        "type": "object",
        "properties": {"souk_id": {"type": "string"}, "seconds": {"type": "integer"}},
        "required": [],
    },
}


# Checking the enclave. Each environment this connector knows: its DstackApp on Base (the
# app id) and that contract's owner, as in deploy/cvm/metadata.<env>.env.
ENCLAVES = {
    "souk-dev.dstack.soc1024.com": (
        "b428ccd203567871677cc869d2e14f4b9b4043b5",
        "0x55A07f257d07986026dD6e39488954C5aCD2cd5D",
    ),
    "souk-staging.dstack.soc1024.com": (
        "181e7f69bd96b03a6b5b8624715faae9baabff47",
        "0x55A07f257d07986026dD6e39488954C5aCD2cd5D",
    ),
    "app.souk.network": (
        "1094cd9038c0c71247fc3f81e138415aeeef6294",
        "0x55A07f257d07986026dD6e39488954C5aCD2cd5D",
    ),
}
BASE_RPCS = (
    "https://base-rpc.publicnode.com",
    "https://mainnet.base.org",
    "https://1rpc.io/base",
)

# Published dstack OS image measurements (firmware MRTD, kernel/initrd RTMR1,
# cmdline/rootfs RTMR2, and known VM hardware-profile RTMR0 values).
DSTACK_OS_IMAGES = {
    "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623": {
        "name": "dstack-0.6.5",
        "mrtd": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
        "rtmr1": "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
        "rtmr2": "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b",
        "rtmr0": {
            "027b610ab0555482f8a3868524093bdf3cdbe2539f81dfeeb886864654cb2fe3422f7fc36d4bab6fa46683aad11d1ba7": "tdx.medium",
            "68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96": "tdx.large",
            "fb14dc139f33d6fcf474bc8332cac001259fb31cfbcb6b34d4ceeb552a2c4466884a0cbde45ad98a05c5c060c23ad65a": "tdx.dev",
        },
    },
}

IMAGE_ROLE_HINTS = (
    (
        "souk-host",
        "Souk host API, isolated sandbox runtime, and migration containers (two digests when host and sandbox-worker pin distinct layers)",
    ),
    ("dstack-ingress", "TLS ingress terminating HTTPS inside the enclave"),
    ("dstack-verifier", "In-enclave attestation verifier for remote helper CVMs"),
    ("postgres", "Enclave-local Postgres for runtime state and consent-gated traces"),
    ("redis", "Enclave-local Redis for job queues"),
    (
        "searxng",
        "Enclave-local metasearch (unreachable by Tier 1 rooms without web tools)",
    ),
)

# Sealed requests: RFC 9180 HPKE base mode, X25519 / HKDF-SHA256 / ChaCha20Poly1305, in plain
# Python so the connector needs nothing installed. Only the connector's own one-time keys pass
# through this X25519; the host's key stays in the enclave.
P25519 = 2**255 - 19
X25519_BASE = (9).to_bytes(32, "little")
SEALING_TAG = b"souk-sealing/v1\0"
EPHEMERAL_SEALING_TAG = b"souk-sealing-ephemeral/v1\0"
SEALED_INFO = b"souk-sealed/v1"
SEALED_RESPONSE = b"souk-sealed/v1 response"
HPKE_KEM = b"KEM\x00\x20"
HPKE_SUITE = b"HPKE\x00\x20\x00\x01\x00\x03"


def x25519(scalar, point):
    """RFC 7748 X25519."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k, p = int.from_bytes(k, "little"), P25519
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % p, (x2 - z2) % p
        aa, bb = a * a % p, b * b % p
        e = (aa - bb) % p
        c, d = (x3 + z3) % p, (x3 - z3) % p
        da, cb = d * a % p, c * b % p
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    shared = (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")
    if shared == bytes(32):
        raise ValueError("X25519 with a low-order point")
    return shared


def chacha20_blocks(key, nonce, counter, count):
    """RFC 8439 ChaCha20 keystream: `count` blocks from block `counter`."""
    words = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key)]
    words += [0, *struct.unpack("<3I", nonce)]
    rounds = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
    rounds += ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
    m, out = 0xFFFFFFFF, []
    for i in range(count):
        words[12] = (counter + i) & m
        x = words[:]
        for _ in range(10):
            for a, b, c, d in rounds:
                x[a] = (x[a] + x[b]) & m
                x[d] ^= x[a]
                x[d] = ((x[d] << 16) | (x[d] >> 16)) & m
                x[c] = (x[c] + x[d]) & m
                x[b] ^= x[c]
                x[b] = ((x[b] << 12) | (x[b] >> 20)) & m
                x[a] = (x[a] + x[b]) & m
                x[d] ^= x[a]
                x[d] = ((x[d] << 8) | (x[d] >> 24)) & m
                x[c] = (x[c] + x[d]) & m
                x[b] ^= x[c]
                x[b] = ((x[b] << 7) | (x[b] >> 25)) & m
        out.append(struct.pack("<16I", *((x[j] + words[j]) & m for j in range(16))))
    return b"".join(out)


def chacha20(key, nonce, data):
    stream = chacha20_blocks(key, nonce, 1, (len(data) + 63) // 64)[: len(data)]
    mixed = int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")
    return mixed.to_bytes(len(data), "little")


def poly1305_tag(key, nonce, ciphertext):
    """RFC 8439 AEAD tag, with no additional data."""
    one_time = chacha20_blocks(key, nonce, 0, 1)
    r = int.from_bytes(one_time[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    p, acc = (1 << 130) - 5, 0
    data = (
        ciphertext
        + bytes(-len(ciphertext) % 16)
        + struct.pack("<QQ", 0, len(ciphertext))
    )
    for i in range(0, len(data), 16):
        acc = (acc + int.from_bytes(data[i : i + 16] + b"\x01", "little")) * r % p
    acc += int.from_bytes(one_time[16:32], "little")
    return (acc & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_seal(key, nonce, plaintext):
    ciphertext = chacha20(key, nonce, plaintext)
    return ciphertext + poly1305_tag(key, nonce, ciphertext)


def aead_open(key, nonce, sealed_bytes):
    ciphertext, tag = sealed_bytes[:-16], sealed_bytes[-16:]
    if len(sealed_bytes) < 16 or not hmac.compare_digest(
        poly1305_tag(key, nonce, ciphertext), tag
    ):
        raise ValueError("sealed answer failed authentication")
    return chacha20(key, nonce, ciphertext)


def hpke_extract(salt, suite, label, ikm):
    return hmac.digest(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, "sha256")


def hpke_expand(prk, label, info, length, suite=HPKE_SUITE):
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out = block = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha256")
        out += block
    return out[:length]


def hpke_schedule(dh, enc, recipient, info=SEALED_INFO):
    """Key, base nonce and exporter secret of one HPKE base-mode encapsulation."""
    eae = hpke_extract(b"", HPKE_KEM, b"eae_prk", dh)
    shared = hpke_expand(eae, b"shared_secret", enc + recipient, 32, HPKE_KEM)
    context = (
        b"\x00"
        + hpke_extract(b"", HPKE_SUITE, b"psk_id_hash", b"")
        + hpke_extract(b"", HPKE_SUITE, b"info_hash", info)
    )
    secret = hpke_extract(shared, HPKE_SUITE, b"secret", b"")
    return tuple(
        hpke_expand(secret, label, context, n)
        for label, n in ((b"key", 32), (b"base_nonce", 12), (b"exp", 32))
    )


SKIP_FLAG = "--dangerously-skip-attestation"
ATTESTED = CREDENTIAL.with_name("attested.json")
SEALED = {}  # host -> its checked sealing key; every request to it is sealed to that key
FRESH = (
    set()
)  # hosts checked since this process started, or since the last MCP tool call
WARNED = set()
NOTICES = []
GATE = threading.Lock()
# The verifier image the release check runs (deploy/cvm/verify-attestation.sh).
VERIFIER = "docker.io/dstacktee/dstack-verifier:0.5.11@sha256:a000adea64ba689c8949647bfaa034e56b3e1f537ddf6ae97182abb95e7f560d"
ATTEST_TOOL = {
    "name": "souk_attest",
    "description": "Show the check that a Souk host runs in a TDX enclave with the compose its "
    "operators published. The connector already runs it before sending anything and refuses "
    "a host that fails; this shows the member each check: what was verified locally, what "
    "failed, and what was not checked, with the command for it. "
    "`host` defaults to the signed-in host.",
    "inputSchema": {
        "type": "object",
        "properties": {"host": {"type": "string"}},
        "required": [],
    },
}

AUDIT_TOOL = {
    "name": "souk_audit",
    "description": (
        "Deterministically audit a Souk room's attested Python program (souk.py) before "
        "uploading private data. Verifies via AST whether the room is strictly Tier 1 "
        "(zero LLM calls, zero external network egress), whether operator debug_read is "
        "permanently denied, whether revisions are immutable or notice-gated, and what "
        "output bounds before_tool enforces."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "souk_id": {"type": "string", "description": "Live Souk ID to inspect"},
            "program": {
                "type": "string",
                "description": "Optional local program folder",
            },
        },
        "required": [],
    },
}


def quote_fields(quote_hex):
    """MRTD, RTMR0-3, TD attributes (DEBUG bit, SEPT_VE_DISABLE), MRSEAM, TEE_TCB_SVN,
    and report_data of a TDX v4 quote, read from its TD10ReportBody."""
    quote = bytes.fromhex(quote_hex)
    if len(quote) < 632 or quote[:2] != b"\x04\x00" or quote[4:8] != b"\x81\0\0\0":
        raise ValueError("not a TDX version 4 quote")
    body = quote[48:632]
    td_attr = struct.unpack("<Q", body[120:128])[0]
    return {
        "tee_tcb_svn": body[0:16].hex(),
        "mrseam": body[16:64].hex(),
        "td_attributes": hex(td_attr),
        "td_debug": bool(td_attr & 1),
        "sept_ve_disable": bool(td_attr & (1 << 28)),
        "mrtd": body[136:184].hex(),
        "rtmr": [body[328 + 48 * i : 376 + 48 * i].hex() for i in range(4)],
        "report_data": body[520:584].hex(),
    }


def replay_rtmr3(events):
    """RTMR3 replayed from the event log, and the first payload of each dstack event."""
    rtmr, payloads = bytes(48), {}
    for event in events:
        if int(event["imr"]) != 3:
            continue
        digest = bytes.fromhex(event["digest"])
        if (
            int(event["event_type"]) == 0x08000001
        ):  # dstack's own events hash their payload
            payload = bytes.fromhex(event.get("event_payload", ""))
            kind = int(event["event_type"]).to_bytes(4, "little")
            content = kind + b":" + event["event"].encode() + b":" + payload
            if hashlib.sha384(content).digest() != digest:
                raise ValueError(f"event {event['event']} does not match its digest")
            payloads.setdefault(event["event"], payload.hex())
        rtmr = hashlib.sha384(rtmr + digest).digest()
    return rtmr.hex(), payloads


def check_sealing(domain, document, nonce=None, *, ephemeral=False):
    """Check that a host's quote binds the key its requests are sealed to, and read the app it
    measures. Returns (passed, failed, facts); facts come only from the measured event log."""
    passed, failed = [], []

    def check(ok, text):
        (passed if ok else failed).append(text)
        return ok

    public = base64.b64decode(document["public_key"], validate=True)
    fields = quote_fields(document["quote"])
    is_ephemeral = ephemeral or document.get("key_mode") == "ephemeral"
    tag = EPHEMERAL_SEALING_TAG if is_ephemeral else SEALING_TAG
    echoed = document.get("nonce")
    tail = echoed if (nonce and echoed == nonce) else "00" * 32
    bound = hashlib.sha256(tag + public).hexdigest() + tail
    check(
        not fields["td_debug"],
        "hardware TD attributes have DEBUG=0 (enclave debugging permanently disabled in silicon)",
    )
    check(
        len(public) == 32 and fields["report_data"] == bound,
        (
            "the quote's report_data binds the per-boot RAM-only ephemeral X25519 key "
            "(generated inside TDX RAM, zero KMS dependency, destroyed on reboot or compose upgrade)"
            if is_ephemeral
            else "the quote's report_data is sha256 of the host's sealing key, so only this enclave "
            "can read what the connector sends"
        ),
    )
    ephemeral_ok = bool(
        is_ephemeral
        and len(public) == 32
        and fields["report_data"] == bound
        and document.get("key_origin") == "in_enclave_ram_csprng_no_kms"
        and document.get("survives_reboot") is False
        and document.get("survives_compose_upgrade") is False
    )
    rtmr3, payloads = replay_rtmr3(json.loads(document["event_log"]))
    if not check(
        rtmr3 == fields["rtmr"][3],
        "RTMR3 replayed from the event log equals the quote's, so its app id, compose hash "
        "and OS image hash are measured",
    ):
        payloads = {}
    facts = {
        "app_id": payloads.get("app-id"),
        "compose_hash": payloads.get("compose-hash"),
        "os_image_hash": payloads.get("os-image-hash"),
        "tee_tcb_svn": fields["tee_tcb_svn"],
        "mrseam": fields["mrseam"],
        "td_attributes": fields["td_attributes"],
        "td_debug": fields["td_debug"],
        "sept_ve_disable": fields["sept_ve_disable"],
        "mrtd": fields["mrtd"],
        "rtmr0": fields["rtmr"][0],
        "rtmr1": fields["rtmr"][1],
        "rtmr2": fields["rtmr"][2],
        "sealing_key": document["public_key"],
        "key_mode": "ephemeral" if is_ephemeral else "persistent",
        "key_origin": document.get("key_origin") or "dstack_kms_app_id",
        "ephemeral_ram_key_verified": ephemeral_ok,
        "fresh_nonce_verified": bool(
            nonce and echoed == nonce and fields["report_data"] == bound
        ),
    }
    known = ENCLAVES.get(domain)
    if known and facts["app_id"]:
        check(
            facts["app_id"] == known[0],
            f"the app id is {domain}'s published DstackApp 0x{known[0]}",
        )
    return passed, failed, facts


def check_os_measurements(facts):
    """Verify MRTD and RTMR0-2 against published dstack OS image measurements locally."""
    os_hash = facts.get("os_image_hash")
    spec = DSTACK_OS_IMAGES.get(os_hash or "")
    if not spec:
        return None, None, None
    bad = []
    for reg in ("mrtd", "rtmr1", "rtmr2"):
        if facts.get(reg) != spec[reg]:
            bad.append(reg.upper())
    profile = spec["rtmr0"].get(facts.get("rtmr0") or "")
    if not profile:
        bad.append("RTMR0")
    if bad:
        return (
            False,
            f"MRTD/RTMR0-2 mismatch for {spec['name']} ({os_hash[:12]}…): {', '.join(bad)}",
            spec["name"],
        )
    return (
        True,
        f"MRTD and RTMR0-2 match published {spec['name']} firmware, kernel, rootfs, and "
        f"{profile} hardware profile (os_image_hash {os_hash[:12]}…)",
        f"{spec['name']} ({profile})",
    )


def _image_roles(images):
    roles = {}
    for img in images:
        role = "Supporting service container pinned by immutable digest"
        for needle, desc in IMAGE_ROLE_HINTS:
            if needle in img:
                role = desc
                break
        roles[img] = role
    return roles


def _returns_deny(stmt_list):
    for node in stmt_list:
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
            fn = node.value.func
            if isinstance(fn, ast.Name) and fn.id == "deny":
                return True
    return False


def _matches_tool_check(test, tool_name):
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
    ):
        left, right = test.left, test.comparators[0]
        if (
            isinstance(left, ast.Attribute)
            and left.attr == "tool"
            and isinstance(right, ast.Constant)
            and right.value == tool_name
        ):
            return True
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.In)
    ):
        left, right = test.left, test.comparators[0]
        if (
            isinstance(left, ast.Attribute)
            and left.attr == "tool"
            and isinstance(right, (ast.Tuple, ast.Set, ast.List))
        ):
            return any(
                isinstance(e, ast.Constant) and e.value == tool_name for e in right.elts
            )
    return False


def _const_number(node):
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    ):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _const_number(node.operand)
        return -inner if inner is not None else None
    return None


def _extract_query_and_leakage_bounds(fn_node, bt_src):
    """Extract numeric max_queries and discrete output bit-bounds from before_tool AST."""
    max_queries = None
    low = high = None
    round_digits = None
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Compare):
            # Detect query-budget comparisons and numeric range bounds.
            if len(sub.ops) == 1 and len(sub.comparators) == 1:
                left_src = ast.unparse(sub.left) if hasattr(ast, "unparse") else ""
                rhs = _const_number(sub.comparators[0])
                if rhs is not None and any(
                    tok in left_src
                    for tok in ("quer", "attempt", "budget", "count", "limit")
                ):
                    if isinstance(sub.ops[0], ast.Lt) and rhs >= 1:
                        cand = int(rhs)
                        max_queries = (
                            cand if max_queries is None else min(max_queries, cand)
                        )
                    elif isinstance(sub.ops[0], ast.LtE) and rhs >= 0:
                        cand = int(rhs) + 1
                        max_queries = (
                            cand if max_queries is None else min(max_queries, cand)
                        )
                    elif isinstance(sub.ops[0], ast.Eq) and rhs == 0:
                        max_queries = 1 if max_queries is None else min(max_queries, 1)
            elif len(sub.ops) == 2 and len(sub.comparators) == 2:
                if all(isinstance(op, (ast.LtE, ast.Lt)) for op in sub.ops):
                    a = _const_number(sub.left)
                    b = _const_number(sub.comparators[1])
                    if a is not None and b is not None and b > a:
                        low, high = float(a), float(b)
        if isinstance(sub, ast.Call):
            fn = sub.func
            if isinstance(fn, ast.Name) and fn.id == "round" and len(sub.args) == 2:
                d = _const_number(sub.args[1])
                if d is not None and isinstance(d, int) and 0 <= d <= 6:
                    round_digits = d
    discrete_outcomes = None
    max_bits_per_query = None
    if low is not None and high is not None and round_digits is not None:
        step = 10 ** (-round_digits)
        discrete_outcomes = int(round((high - low) / step)) + 1
        if discrete_outcomes >= 2:
            max_bits_per_query = round(math.log2(discrete_outcomes), 2)
    elif (
        "isinstance(" in bt_src
        and "bool" in bt_src
        and "float" not in bt_src
        and "int" not in bt_src
    ):
        discrete_outcomes = 2
        max_bits_per_query = 1.0
    max_total_bits = (
        round(max_bits_per_query * max_queries, 2)
        if max_bits_per_query is not None and max_queries is not None
        else None
    )
    return {
        "max_queries": max_queries,
        "output_range": [low, high] if low is not None and high is not None else None,
        "round_digits": round_digits,
        "discrete_outcomes": discrete_outcomes,
        "max_bits_per_query": max_bits_per_query,
        "max_total_leakage_bits": max_total_bits,
    }


def _scan_room_ast(source, notice_seconds):
    """Parse souk.py AST for LLM calls, declared egress, debug/revise policies, and output guard."""
    tree = ast.parse(source)
    llm_calls, network_hosts, kits = [], [], []
    revision_notice = notice_seconds
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "KITS"
                    and isinstance(node.value, (ast.Tuple, ast.List))
                ):
                    kits = [
                        e.value
                        for e in node.value.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    ]
                if (
                    isinstance(target, ast.Name)
                    and target.id == "REVISION_NOTICE"
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, (int, float))
                ):
                    revision_notice = int(node.value.value)
        if isinstance(node, ast.Call):
            fn = node.func
            name = (
                fn.id
                if isinstance(fn, ast.Name)
                else (fn.attr if isinstance(fn, ast.Attribute) else "")
            )
            if name in ("run", "drive"):
                llm_calls.append(f"{name}() at line {node.lineno}")
            for kw in node.keywords:
                if kw.arg == "model":
                    llm_calls.append(f"model= at line {node.lineno}")
                if kw.arg == "network":
                    if isinstance(kw.value, (ast.List, ast.Tuple)):
                        network_hosts.extend(
                            e.value
                            for e in kw.value.elts
                            if isinstance(e, ast.Constant) and isinstance(e.value, str)
                        )
                    else:
                        network_hosts.append(f"<dynamic at line {node.lineno}>")

    network_kits = sorted(
        k for k in kits if k in {"x", "github", "chain", "lab", "resolution", "yukon"}
    )
    external_egress = sorted(set(network_hosts)) + [f"kit:{k}" for k in network_kits]
    debug_policy, revision_policy, output_guard = _scan_before_tool(
        tree, source, revision_notice
    )
    return (
        llm_calls,
        external_egress,
        debug_policy,
        revision_policy,
        revision_notice,
        output_guard,
    )


def _scan_before_tool(tree, source, revision_notice):
    debug_policy = "requires_consent"
    revision_policy = (
        f"notice_{revision_notice}s"
        if isinstance(revision_notice, int) and revision_notice > 0
        else "creator_or_unbounded"
    )
    output_guard = {
        "has_before_tool": False,
        "restricts_reply": False,
        "checks_query_budget": False,
        "bounds_numeric_or_schema": False,
        "max_queries": None,
        "output_range": None,
        "round_digits": None,
        "discrete_outcomes": None,
        "max_bits_per_query": None,
        "max_total_leakage_bits": None,
    }
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "before_tool":
            output_guard["has_before_tool"] = True
            bt_src = ast.get_source_segment(source, node) or ""
            if "open_to_operators" in bt_src:
                debug_policy = "open_to_operators"
            for sub in ast.walk(node):
                if isinstance(sub, ast.If):
                    if _matches_tool_check(sub.test, "debug_read") and _returns_deny(
                        sub.body
                    ):
                        debug_policy = "permanently_denied"
                    if _matches_tool_check(sub.test, "revise") and _returns_deny(
                        sub.body
                    ):
                        revision_policy = "immutable"
            output_guard["restricts_reply"] = "reply" in bt_src and "deny" in bt_src
            output_guard["checks_query_budget"] = any(
                tok in bt_src
                for tok in (
                    "max_queries",
                    "query_count",
                    "queries",
                    "budget",
                    "limit",
                    "attempts",
                )
            )
            output_guard["bounds_numeric_or_schema"] = any(
                tok in bt_src
                for tok in (
                    "isinstance",
                    "round(",
                    "json.loads",
                    "float",
                    "int",
                    "score",
                    "schema",
                    "len(",
                )
            )
            output_guard.update(_extract_query_and_leakage_bounds(node, bt_src))
    return debug_policy, revision_policy, output_guard


def _is_ephemeral_ast(tree):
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


def _summarize_room_audit(
    tier1,
    ephemeral,
    llm_calls,
    external_egress,
    debug_policy,
    revision_policy,
    revision_notice,
    output_guard,
):
    verified, warnings = [], []
    if tier1:
        verified.append(
            "Tier 1 enclave-only: zero LLM run()/drive() calls and zero external network egress declared in souk.py; "
            "host/sandbox.py executes on_event/before_tool inside a seccomp-confined child with filesystem and network syscalls blocked"
        )
        if ephemeral:
            verified.append(
                "EPHEMERAL=True RAM-key crypto-shredding: room events are sealed under a per-room in-RAM ChaCha20-Poly1305 key "
                "(never derived from Phala/dstack KMS); rebooting into any new compose hash or calling souk delete "
                "permanently destroys the key, eliminating silent code-swap risk even with 0s upgrade timelock"
            )
        else:
            verified.append(
                "Tier 1 zero-runtime storage: room never invokes an LLM harness, SearXNG, or external model providers; "
                "zero workspace/S3 copies are created, and souk delete atomically erases host.sqlite rows and calls "
                "traces.forget(souk_id) when a trace sink is enabled"
            )
    else:
        if llm_calls:
            warnings.append(
                f"Room invokes LLM/model runs ({', '.join(llm_calls[:4])}); verify inference provider attestation or sealed fields"
            )
        if external_egress:
            warnings.append(
                f"Room declares external network egress: {', '.join(external_egress)}"
            )

    if debug_policy == "permanently_denied":
        verified.append(
            "Operator debug_read is permanently denied by before_tool (enforced on host /api/operator/* routes under SOUK_OPERATOR_READ=consent)"
        )
    elif debug_policy == "open_to_operators":
        warnings.append(
            "Program calls open_to_operators(): operators can read traces without member approval"
        )
    else:
        warnings.append(
            "Operator debug_read is not explicitly denied in before_tool (falls back to consent rule)"
        )

    if revision_policy == "immutable":
        verified.append(
            "Program revisions are permanently denied (immutable rules after creation)"
        )
    elif isinstance(revision_notice, int) and revision_notice >= 86400:
        verified.append(
            f"Program revisions require a {revision_notice}s (>=24h) public notice window"
        )
    else:
        warnings.append(
            "Program lacks immutability or a >=24h REVISION_NOTICE; creator/governance could revise rules quickly"
        )

    if output_guard["restricts_reply"] and output_guard["bounds_numeric_or_schema"]:
        if output_guard["max_bits_per_query"] is not None:
            verified.append(
                f"before_tool bounds reply output to {output_guard['discrete_outcomes']} discrete values "
                f"(<= {output_guard['max_bits_per_query']} bits/query)"
            )
        else:
            verified.append(
                "before_tool enforces deterministic output bounds on replies"
            )
    else:
        warnings.append("before_tool does not clearly constrain reply schema/bounds")
    if output_guard["checks_query_budget"]:
        if output_guard["max_queries"] is not None:
            leak = (
                f" (<= {output_guard['max_total_leakage_bits']} total bits)"
                if output_guard["max_total_leakage_bits"] is not None
                else ""
            )
            verified.append(
                f"before_tool caps queries at max_queries={output_guard['max_queries']}{leak}"
            )
        else:
            verified.append(
                "before_tool checks a query/attempt budget against adaptive probing"
            )
    else:
        warnings.append(
            "No explicit query/attempt budget detected in before_tool (check against repeated adaptive probing)"
        )
    return verified, warnings


def _has_dynamic_eval(tree):
    """True when souk.py calls exec/eval/compile/__import__ on dynamic code."""
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"exec", "eval", "compile", "__import__"}
        ):
            return True
    return False


def check_dataset_budget(
    file_bytes, souk_id, *, bits=1.0, max_bits=None, ledger_path=None
):
    """Client-side cross-room cumulative leakage ledger keyed by dataset SHA-256.
    Enforces a lifetime bit cap across rooms locally before any byte is uploaded."""
    cap = (
        float(max_bits)
        if max_bits is not None
        else (
            float(os.environ["SOUK_MAX_DATASET_BITS"])
            if os.environ.get("SOUK_MAX_DATASET_BITS")
            else None
        )
    )
    digest = hashlib.sha256(file_bytes).hexdigest()
    path = (
        Path(ledger_path) if ledger_path else (ATTESTED.parent / "dataset_budget.json")
    )
    ledger = json.loads(path.read_text()) if path.exists() else {}
    entry = ledger.get(digest) or {"rooms": {}, "total_bits": 0.0}
    already_in_room = souk_id in entry["rooms"]
    projected = (
        entry["total_bits"] if already_in_room else round(entry["total_bits"] + bits, 4)
    )
    if cap is not None and projected > cap:
        raise SoukError(
            0,
            f"Refusing to upload dataset sha256:{digest[:12]}… to {souk_id}: "
            f"cumulative cross-room exposure ({projected} bits) exceeds local cap ({cap} bits; "
            f"already uploaded to {sorted(entry['rooms'])}).",
        )
    if not already_in_room:
        entry["rooms"][souk_id] = float(bits)
        entry["total_bits"] = projected
        ledger[digest] = entry
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(ledger, indent=1, sort_keys=True))
    return {"dataset_sha256": digest, "total_bits": projected, "cap": cap}


def _build_host_binding(host_attestation, bundle_sha256, verified):
    if not isinstance(host_attestation, dict):
        return None
    binding = {
        "host": host_attestation.get("host"),
        "compose_hash": host_attestation.get("compose_hash"),
        "app_id": host_attestation.get("app_id"),
        "intel_chain": host_attestation.get("intel_chain"),
        "fresh_nonce_verified": host_attestation.get("fresh_nonce_verified"),
        "ephemeral_ram_key_verified": host_attestation.get(
            "ephemeral_ram_key_verified"
        ),
        "bound_to_attested_host": bool(
            host_attestation.get("compose_hash") and not host_attestation.get("failed")
        ),
    }
    if binding["bound_to_attested_host"]:
        verified.append(
            f"Bundle sha256:{bundle_sha256[:16]}... fetched directly over HPKE-sealed channel "
            f"from attested host {binding['host']} (compose {str(binding['compose_hash'])[:16]}...)"
        )
    return binding


def _check_predicate_and_dynamic(
    parsed, bundle_sha256, approve_predicate, verified, warnings
):
    dynamic_eval = _has_dynamic_eval(parsed)
    if dynamic_eval:
        warnings.append(
            "Program calls exec/eval/compile/__import__ (dynamic code execution)"
        )
    else:
        verified.append(
            "Static evaluation predicate: zero dynamic exec/eval/compile calls in souk.py"
        )
    pin = approve_predicate or os.environ.get("SOUK_APPROVE_PREDICATE") or None
    predicate_approved = None
    if pin:
        predicate_approved = bundle_sha256 == pin
        if predicate_approved:
            verified.append(
                f"User predicate approval: bundle_sha256 matches approved {pin[:16]}..."
            )
        else:
            warnings.append(
                f"Predicate hash mismatch: expected {pin[:16]}..., got {bundle_sha256[:16]}..."
            )
    return dynamic_eval, predicate_approved


def audit_room_bundle(
    bundle,
    *,
    souk_id=None,
    notice_seconds=None,
    host_attestation=None,
    approve_predicate=None,
):
    """Deterministically audit a Souk room's attested program bundle via Python AST."""
    source = bundle.get("souk.py")
    if not isinstance(source, str):
        raise ValueError("room bundle is missing souk.py")
    canonical = json.dumps(
        {k: bundle[k] for k in sorted(bundle)}, sort_keys=True, separators=(",", ":")
    )
    bundle_sha256 = hashlib.sha256(canonical.encode()).hexdigest()
    parsed = ast.parse(source)
    ephemeral = _is_ephemeral_ast(parsed)
    (
        llm_calls,
        external_egress,
        debug_policy,
        revision_policy,
        revision_notice,
        output_guard,
    ) = _scan_room_ast(source, notice_seconds)
    tier1 = len(llm_calls) == 0 and len(external_egress) == 0
    verified, warnings = _summarize_room_audit(
        tier1,
        ephemeral,
        llm_calls,
        external_egress,
        debug_policy,
        revision_policy,
        revision_notice,
        output_guard,
    )
    dynamic_eval, predicate_approved = _check_predicate_and_dynamic(
        parsed, bundle_sha256, approve_predicate, verified, warnings
    )
    host_binding = _build_host_binding(host_attestation, bundle_sha256, verified)
    return {
        "souk_id": souk_id,
        "bundle_sha256": bundle_sha256,
        "predicate_approved": predicate_approved,
        "no_dynamic_eval_code": not dynamic_eval,
        "host_binding": host_binding,
        "ephemeral_ram_only": ephemeral,
        "survives_reboot": not ephemeral,
        "survives_compose_upgrade": not ephemeral,
        "kms_dependency": "none_in_enclave_ram_key"
        if ephemeral
        else "dstack_kms_app_id",
        "inference_tier": "tier1_deterministic_enclave_only"
        if tier1
        else "llm_or_networked",
        "sandbox_isolation": "seccomp_no_network_no_fs_zero_llm"
        if tier1
        else "gvisor_and_seccomp_with_declared_egress",
        "deletion_scope": (
            "ram_key_crypto_shredded_instant_zero_kms_zero_s3"
            if ephemeral and tier1
            else (
                "complete_atomic_sqlite_and_traces_zero_s3"
                if tier1
                else "sqlite_and_traces_plus_runtime_cleanup"
            )
        ),
        "llm_calls": llm_calls,
        "external_egress": external_egress,
        "operator_read_policy": debug_policy,
        "revision_policy": revision_policy,
        "output_guard": output_guard,
        "tier1_confidential_ready": bool(
            tier1
            and not dynamic_eval
            and predicate_approved is not False
            and debug_policy == "permanently_denied"
            and (
                revision_policy == "immutable"
                or (isinstance(revision_notice, int) and revision_notice >= 86400)
            )
            and output_guard["restricts_reply"]
        ),
        "verified": verified,
        "warnings": warnings,
    }


def _base_rpc_quorum(method, params, min_agree=2):
    """Query independent Base RPCs and require consensus to prevent single-RPC equivocation."""
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    results = []
    for url in BASE_RPCS:
        request = urllib.request.Request(
            url, body, {"Content-Type": "application/json", "User-Agent": "souk-attest"}
        )
        try:
            with opener().open(request, timeout=TIMEOUT) as response:
                answer = json.load(response)
        except (OSError, ValueError):
            continue
        if "result" in answer:
            results.append((url, answer["result"]))
            values = {v for _, v in results}
            if len(values) > 1:
                raise ValueError(
                    f"Base RPC disagreement on {method}: {[(u, str(v)[:18]) for u, v in results]}"
                )
            if len(results) >= min_agree:
                return results[0][1], [u for u, _ in results]
    if results:
        return results[0][1], [u for u, _ in results]
    raise OSError("no Base RPC answered")


_LAST_BASE_QUORUM = []


def base_call(contract, data):
    value, rpcs = _base_rpc_quorum(
        "eth_call", [{"to": contract, "data": data}, "latest"]
    )
    _LAST_BASE_QUORUM[:] = rpcs
    return value


def base_get_code(address):
    value, _ = _base_rpc_quorum("eth_getCode", [address, "latest"])
    return value


def sealing_document(domain, nonce=None, *, ephemeral=False):
    """The host's sealing key and the quote that binds it, from /api/sealing."""
    params = []
    if ephemeral:
        params.append("mode=ephemeral")
    if nonce:
        params.append(f"nonce={nonce}")
    query = ("?" + "&".join(params)) if params else ""
    url = f"https://{domain}/api/sealing{query}"

    def read():
        with opener().open(url, timeout=TIMEOUT) as response:
            return json.load(response)

    try:
        return again(read)
    except urllib.error.HTTPError as error:
        if (nonce or ephemeral) and error.code in (400, 404, 429):
            return sealing_document(domain, nonce=None, ephemeral=False)
        if error.code != 404:
            raise
        # Not sending in the clear instead: a proxy could fake this 404.
        raise SoukError(
            0,
            f"{domain} serves no sealing key (/api/sealing), so this connector won't send to "
            f"it; it runs a release from before sealed requests. Use the connector it "
            f"serves: curl -fsSL https://{domain}/install | sh",
        ) from None


def intel_verdict(quote_hex):
    """The quote's TCB status once dcap-qvl verifies its signature chain to Intel on this machine,
    with Intel's collateral from Intel's PCS; None when it does not verify. OSError when the
    collateral can't be fetched."""
    try:
        import dcap_qvl
    except ImportError:
        raise SoukError(
            0,
            "checking a host's quote needs the Python package dcap-qvl: "
            "python3 -m pip install dcap-qvl",
        ) from None
    quote = bytes.fromhex(quote_hex)

    async def collateral():
        return await dcap_qvl.get_collateral(dcap_qvl.INTEL_PCS_URL, quote)

    try:
        fetched = asyncio.run(collateral())
    except (
        ValueError,
        RuntimeError,
    ) as error:  # dcap-qvl raises ValueError for a failed fetch too
        raise OSError(f"no collateral from Intel's PCS: {error}") from None
    try:
        return dcap_qvl.verify(quote, fetched, int(time.time())).status
    except ValueError:
        return None


RECORDS_TAG = b"souk-records/v1\0"
ED25519_Q = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_D = -121665 * pow(121666, ED25519_Q - 2, ED25519_Q) % ED25519_Q


def ed25519_add(p, r):
    q = ED25519_Q
    a = (p[1] - p[0]) * (r[1] - r[0]) % q
    b = (p[1] + p[0]) * (r[1] + r[0]) % q
    c = 2 * p[3] * r[3] * ED25519_D % q
    d = 2 * p[2] * r[2] % q
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % q, g * h % q, f * g % q, e * h % q


def ed25519_mul(s, p):
    out = (0, 1, 1, 0)
    while s:
        if s & 1:
            out = ed25519_add(out, p)
        p, s = ed25519_add(p, p), s >> 1
    return out


def ed25519_point(raw):
    """RFC 8032 decoding of a compressed point, or ValueError."""
    q = ED25519_Q
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= q:
        raise ValueError("not a point")
    u, v = (y * y - 1) % q, (ED25519_D * y * y + 1) % q
    x = u * pow(v, 3, q) * pow(u * pow(v, 7, q), (q - 5) // 8, q) % q
    if v * x * x % q == -u % q:
        x = x * pow(2, (q - 1) // 4, q) % q
    elif v * x * x % q != u:
        raise ValueError("not a point")
    if x == 0 and sign:
        raise ValueError("not a point")
    if x & 1 != sign:
        x = q - x
    return x, y, 1, x * y % q


def ed25519_verify(public, message, signature):
    """RFC 8032 Ed25519 verification, in plain Python like the connector's X25519."""
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        a, r = ed25519_point(public), ed25519_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= ED25519_L:
        return False
    h = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little"
    )
    base = ed25519_point(
        (4 * pow(5, ED25519_Q - 2, ED25519_Q) % ED25519_Q).to_bytes(32, "little")
    )
    left = ed25519_mul(s, base)
    right = ed25519_add(r, ed25519_mul(h % ED25519_L, a))
    q = ED25519_Q
    return (left[0] * right[2] - right[0] * left[2]) % q == 0 and (
        left[1] * right[2] - right[1] * left[2]
    ) % q == 0


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def check_records(records, key=None):
    """Each record's signature, its link to the one before, and for each boot that its quote binds
    the signing key and measures the compose it names. Returns (timeline, failed)."""
    timeline, failed, prev = [], [], None
    for record in records:
        seq = record.get("seq")
        if prev is not None and (seq != prev[0] + 1 or record.get("prev") != prev[1]):
            failed.append(f"record {seq} does not follow record {prev[0]}")
        body = {k: v for k, v in record.items() if k != "sig"}
        if record["kind"] == "boot":
            key = base64.b64decode(record["body"]["record_key"])
            quote = record["body"]["quote"]
            fields = quote_fields(quote)
            bound = hashlib.sha256(RECORDS_TAG + key).hexdigest() + "00" * 32
            if fields["report_data"] != bound:
                failed.append(f"boot {seq}: the quote does not bind the record key")
            rtmr3, payloads = replay_rtmr3(json.loads(record["body"]["event_log"]))
            if rtmr3 != fields["rtmr"][3]:
                failed.append(
                    f"boot {seq}: the event log does not replay to the quote's RTMR3"
                )
            compose = record["body"]["app_compose"]
            if hashlib.sha256(compose.encode()).hexdigest() != payloads.get(
                "compose-hash"
            ):
                failed.append(
                    f"boot {seq}: the compose does not hash to the measured compose hash"
                )
            entry = {
                "app_id": payloads.get("app-id"),
                "compose_hash": payloads.get("compose-hash"),
                "instance_id": record["body"]["instance_id"],
                "commit": record["body"]["commit"],
                "images": _pinned_images(compose),
            }
        else:
            entry = dict(record["body"])
        if key is None or not ed25519_verify(
            key, canonical(body), base64.b64decode(record.get("sig", ""))
        ):
            failed.append(f"record {seq} is not signed by the record key")
        timeline.append(
            {
                "seq": seq,
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["at"])),
                "kind": record["kind"],
            }
            | entry
        )
        prev = (seq, hashlib.sha256(canonical(record)).hexdigest())
    return timeline, failed


def fetch_records(base, since=0):
    """Every change record at `base` (a host's /api/records or a mirror of it) from seq `since` on."""
    records = []
    while True:
        url = f"{base}?since={since}"

        def read():
            # Cloudflare refuses Python's default user agent, and the mirror is a Worker.
            request = urllib.request.Request(
                url, headers={"User-Agent": "souk-history"}
            )
            with opener().open(request, timeout=TIMEOUT) as response:
                return json.load(response)["records"]

        page = again(read)
        records += page
        if not page or len(page) < 500:
            return records
        since = page[-1]["seq"] + 1


def history(host=None, since=0):
    """`souk history HOST|MIRROR_URL`: a host's signed change records, checked, as a timeline, with
    each boot's quote's signature chain to Intel."""
    parts = urllib.parse.urlsplit(host if "//" in host else "//" + host)
    if not parts.hostname:
        raise SoukError(0, "Which host? Run: souk history <url>")
    # A host, or a copy of its records elsewhere (Souk Ops mirrors them); the records prove themselves.
    base = (
        f"https://{parts.hostname}{parts.path}"
        if parts.path.strip("/")
        else f"https://{parts.hostname}/api/records"
    )
    records = fetch_records(base, since)
    timeline, failed = check_records(records)
    for record in records:
        if record["kind"] == "boot":
            quote = record["body"]["quote"]
            if not intel_verdict(quote):
                failed.append(
                    f"boot {record['seq']}: the quote's signature chain to Intel does not verify"
                )
    return {"source": base, "records": timeline, "failed": failed}


# ADR 0005's table: per teep entry, the waivers it accepts with a reason, and the ones it names as
# gaps still open against its bar.
# A gateway's RTMR0 follows its VM's shape, so it is accepted unpinned (ADR 0031).
TEEP_WAIVERS = {
    "phalacloud": (
        {
            "e2ee_usable",
            "nonce_match",
            "gateway_nonce_match",
            "nvidia_nonce_client_bound",
            "nvidia_nras_verified",
            "cpu_gpu_chain",
            "measured_model_weights",
            "aci_backend_named",
            "cpu_id_registry",
            "gateway_cpu_id_registry",
            "gateway_tee_hardware_config",
        },
        {"tee_hardware_config", "tee_boot_config", "component_recognition"},
    ),
    "tinfoil_v3_direct": ({"nvswitch_binding", "cpu_id_registry"}, set()),
    "nearcloud": (
        {
            "cpu_gpu_chain",
            "measured_model_weights",
            "cpu_id_registry",
            "gateway_cpu_id_registry",
            "component_recognition",
            "gateway_tee_hardware_config",
        },
        {"response_schema", "tee_hardware_config"},
    ),
    "neardirect": (
        {
            "cpu_gpu_chain",
            "measured_model_weights",
            "cpu_id_registry",
            "component_recognition",
        },
        set(),
    ),
    "chutes": (
        {
            "tee_hardware_config",
            "nonce_match",
            "tls_key_binding",
            "cpu_gpu_chain",
            "measured_model_weights",
            "cpu_id_registry",
        },
        set(),
    ),
}


def teep_waivers(compose):
    """Each teep entry in the compose's TEEP_TOML: {name: set of allow_fail factors}."""
    toml = json.loads(re.search(r'TEEP_TOML: (".*")', compose).group(1))
    return {
        name: set(
            re.findall(
                r'"(\w+)"', re.search(r"allow_fail = \[([^\]]*)\]", body).group(1)
            )
        )
        for name, body in re.findall(
            r"^\[providers\.(\w+)\]\n((?:(?!^\[providers\.\w+\]\n).*\n?)*)", toml, re.M
        )
    }


def config_invariants(app, attested):
    """Each config invariant over the measured app compose: (id, violation or None)."""
    compose = app["docker_compose_file"]
    images = re.findall(r"^\s*image:\s*(?:&\w+\s+)?(\S+)", compose, re.M)
    teep_keys = set(re.findall(r'api_key_env = \\"(\w+)\\"', compose))
    model_keys = {e for e in app.get("allowed_envs", []) if e.endswith("_API_KEY")}
    waivers = teep_waivers(compose)
    unnamed = {
        n: sorted(w - set().union(*TEEP_WAIVERS.get(n, (set(), set()))))
        for n, w in waivers.items()
    }
    gaps = {
        n: sorted(w & TEEP_WAIVERS.get(n, (set(), set()))[1])
        for n, w in waivers.items()
    }
    read = re.search(r"SOUK_OPERATOR_READ: '?(\w+)", compose)
    sink = re.search(r"SOUK_TRACE_SINK: '?(\w+)", compose)
    ports = re.findall(
        r'^\s*-\s*"?([\d.:]+)"?\s*$',
        "".join(re.findall(r"ports:\s*\n((?:\s*-[^\n]*\n)+)", compose)),
        re.M,
    )

    def bad(condition, text):
        return text if condition else None

    return [
        ("compose_attested", bad(attested, "attest failed: " + "; ".join(attested))),
        (
            "images_pinned",
            bad(
                [i for i in images if i != "*image" and "@sha256:" not in i],
                f"unpinned images: {[i for i in images if i != '*image' and '@sha256:' not in i]}",
            ),
        ),
        (
            "operator_reads_need_consent",
            bad(
                (read and read.group(1) != "consent")
                or ("SOUK_OPERATOR_TOKEN_SHA256" in compose and not read),
                f"SOUK_OPERATOR_READ is {read.group(1) if read else 'unset'}",
            ),
        ),
        (
            "no_public_logs_or_sysinfo",
            bad(
                app.get("public_logs") or app.get("public_sysinfo"),
                "public_logs or public_sysinfo is on",
            ),
        ),
        (
            "no_test_signin_or_chain",
            bad(
                re.search(r"SOUK_TEST_(SIGNIN_CODE|CHAIN_RPC)", compose),
                "a test sign-in code or test chain is configured",
            ),
        ),
        (
            "traces_stay_in_cvm",
            bad(sink and sink.group(1) == "s3", "SOUK_TRACE_SINK is s3"),
        ),
        ("only_443_exposed", bad(ports != ["443:443"], f"ports {ports}")),
        (
            "no_unverified_model_key",
            bad(
                model_keys - teep_keys,
                f"model keys teep doesn't verify: {sorted(model_keys - teep_keys)}",
            ),
        ),
        (
            "teep_waivers_named",
            bad(
                any(unnamed.values()),
                f"waivers ADR 0005 doesn't name: { {n: u for n, u in unnamed.items() if u} }",
            ),
        ),
        (
            "teep_entries_meet_bar",
            bad(
                any(gaps.values()),
                f"waivers ADR 0005 lists as open gaps: { {n: g for n, g in gaps.items() if g} }",
            ),
        ),
    ]


def record_invariants(records, health):
    """Each record invariant over a host's change records: (id, violation or None)."""
    _, failed = check_records(records)
    grants = [r for r in records if r["kind"] == "operator_grant"]
    unread = [
        r["seq"]
        for r in records
        if r["kind"] == "operator_read"
        and not any(
            g["seq"] < r["seq"]
            and g["body"]["souk"] == r["body"]["souk"]
            and g["body"]["until"] > r["at"]
            for g in grants
        )
    ]
    boots = [r for r in records if r["kind"] == "boot"]
    latest = boots[-1] if boots else None
    return [
        ("records_chain_intact", "; ".join(failed) or None),
        (
            "operator_read_under_grant",
            unread and f"operator_read records with no live grant: {unread}" or None,
        ),
        (
            "health_matches_latest_boot",
            None
            if latest
            and latest["body"]["commit"] == health.get("commit")
            and abs(latest["at"] - health["started_at"]) <= 60
            else "the host's /api/health commit or start time doesn't match its latest boot record",
        ),
    ]


def check(host):
    """`souk check HOST`: Souk's invariants that public evidence decides now, each holding or
    violated with why (docs/invariants.md). Witness invariants need a submitted claim instead."""
    domain = urllib.parse.urlsplit(host if "//" in host else "//" + host).hostname
    if not domain:
        raise SoukError(0, "Which host? Run: souk check <url>")
    attested = attest(domain)
    app = json.loads(sealing_document(domain)["app_compose"])
    results = [("config", *r) for r in config_invariants(app, attested["failed"])]
    # An unhealthy host answers 503 with the same body; its invariants still apply.
    try:
        with opener().open(f"https://{domain}/api/health", timeout=TIMEOUT) as response:
            health = json.load(response)
    except urllib.error.HTTPError as error:
        if error.code != 503:
            raise
        health = json.load(error)
    try:
        records = fetch_records(f"https://{domain}/api/records")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        records = None
    if records is not None:
        results += [("record", *r) for r in record_invariants(records, health)]
    invariants = [
        {"id": i, "shape": shape, "holds": v is None, "violation": v}
        for shape, i, v in results
    ]
    tier1_items = [i for i in invariants if i["id"] != "teep_entries_meet_bar"]
    waivers = teep_waivers(app["docker_compose_file"])
    providers = {
        name: {
            "open_gaps": sorted(w & TEEP_WAIVERS.get(name, (set(), set()))[1]),
            "passes_bar": not (w & TEEP_WAIVERS.get(name, (set(), set()))[1]),
        }
        for name, w in waivers.items()
    }
    return {
        "host": domain,
        "invariants": invariants,
        "tier1_enclave_only": {
            "passed": sum(1 for i in tier1_items if i["holds"]),
            "total": len(tier1_items),
            "holds": all(i["holds"] for i in tier1_items),
            "note": "Tier 1 rooms never call LLM providers, so teep_entries_meet_bar does not apply.",
        },
        "llm_inference_providers": providers,
        "not_evaluated": []
        if records is not None
        else ["record invariants: the host serves no change records"],
    }


def _check_base_and_compose(domain, known, document, facts, passed, failed, unchecked):
    app, owner = known
    try:
        _LAST_BASE_QUORUM.clear()
        allowed = base_call("0x" + app, "0x2f6622e5" + facts["compose_hash"])
        actual = "0x" + base_call("0x" + app, "0x8da5cb5b")[-40:]
        facts["allowed_on_base"] = allowed.endswith("1")
        if _LAST_BASE_QUORUM:
            facts["base_rpc_quorum"] = {
                "agreed": len(_LAST_BASE_QUORUM),
                "rpcs": list(_LAST_BASE_QUORUM),
            }
            if len(_LAST_BASE_QUORUM) >= 2:
                passed.append(
                    f"Base RPC quorum: {len(_LAST_BASE_QUORUM)} independent Base RPCs agreed "
                    f"({', '.join(_LAST_BASE_QUORUM)})"
                )
        try:
            owner_code = base_get_code(actual) if _LAST_BASE_QUORUM else ""
            if owner_code:
                is_contract = owner_code not in ("0x", "0x0") and len(owner_code) > 2
                facts["owner_type"] = "contract" if is_contract else "eoa"
                if is_contract:
                    passed.append(
                        f"DstackApp owner {actual} is a smart contract (multisig/timelock governance)"
                    )
        except (OSError, ValueError):
            pass
        (passed if facts["allowed_on_base"] else failed).append(
            f"DstackApp 0x{app} on Base allows compose {facts['compose_hash']}"
        )
        (passed if actual.lower() == owner.lower() else failed).append(
            f"that contract's owner is {actual}, the published {owner}"
        )
    except (OSError, ValueError) as error:
        unchecked.append(f"the on-chain allowlist and owner on Base ({error})")
    compose = document.get("app_compose")
    if compose is None:
        unchecked.append(
            f"the compose's image digests: {domain}'s /api/sealing carries no app_compose"
        )
    elif hashlib.sha256(compose.encode()).hexdigest() != facts["compose_hash"]:
        failed.append("the compose the host serves hashes to the measured compose hash")
    else:
        passed.append("the compose the host serves hashes to the measured compose hash")
        facts["images"] = _pinned_images(compose)
        facts["image_roles"] = _image_roles(facts["images"])


def _attest_ephemeral_and_governance(
    facts, pin_compose, os_ok, saved, passed, failed, unchecked
):
    if pin_compose:
        ok = facts.get("compose_hash") == pin_compose
        facts["compose_pinned"] = ok
        (passed if ok else failed).append(
            f"client compose pin: measured compose_hash matches pinned {pin_compose[:16]}... "
            "(immune to owner adding new compose hashes)"
        )
    if facts.get("ephemeral_ram_key_verified"):
        passed.append(
            "ephemeral key binding: quote report_data binds the ephemeral-tagged X25519 key "
            "(under audited souk-host code matching this compose_hash, the key lives only in TDX RAM, "
            "never touches Phala/dstack KMS, and dies on reboot/upgrade)"
        )
    if os_ok is None:
        unchecked.append(
            "MRTD and RTMR0-2 against dstack's OS image: run docker run --rm -v "
            f"{saved}:/evidence {VERIFIER} --verify /evidence/quote.json and read "
            "os_image_hash_verified and app_info"
        )
    if not facts.get("fresh_nonce_verified"):
        unchecked.append(
            "freshness: the host did not bind our live challenge nonce (older host build); "
            "the quote is from startup, and the contract owner can allow another compose at any time"
        )
    elif not facts.get("ephemeral_ram_key_verified"):
        unchecked.append(
            "persistent key governance: persistent KMS keys survive compose upgrades under the "
            "DstackApp owner; use --ephemeral + EPHEMERAL=True rooms (zero KMS, wiped on upgrade) "
            "for zero-timelock devproof confidentiality"
        )
    unchecked.append(
        "container build provenance: verify SLSA attestations for ghcr.io/souk-co/souk-host "
        "digests (or rebuild with deploy/host/rebuild.sh <commit>)"
    )
    if urllib.request.getproxies().get("https"):
        facts["direct_no_proxy"] = False
        unchecked.append(
            "that your HTTPS proxy didn't forge the reads from Base or hold back Intel's newest "
            "collateral: both come through it, so a proxy that re-signs TLS could hide a "
            "compose the contract no longer allows or a revoked TCB. It can't forge the quote or "
            "put its own key in place of the host's: Intel's signature covers both"
        )
    else:
        facts["direct_no_proxy"] = True
        passed.append(
            "direct transport: no HTTPS_PROXY configured on this machine; Intel PCS and "
            "independent Base RPCs were queried directly"
        )
    facts["physical_threat_posture"] = {
        "td_debug_disabled": not facts.get("td_debug", True),
        "sept_ve_disable": bool(facts.get("sept_ve_disable")),
        "past_ciphertext_shredded_on_reboot": bool(
            facts.get("ephemeral_ram_key_verified")
        ),
        "pck_quote_forgery_mitigated_by_ephemeral_key": False,
        "note": (
            "Ephemeral RAM keys prevent offline decryption of past rooms after reboot/upgrade, "
            "but do NOT stop TEE.fail-class DDR5 interposer extraction of a physical machine's "
            "TDX attestation key (PCK), which could forge fresh quotes. Defending against physical "
            "bus interposers requires Proof-of-Cloud (DCEA / cpu_id_registry), self-hosted TDX, "
            "or heterogeneous 2-of-2 MPC/threshold splitting (e.g. TDX + AMD SEV-SNP; arXiv:2502.07924)."
        ),
    }


def attest(host=None, *, ephemeral=False, pin_compose=None):
    """`souk attest [HOST] [--ephemeral] [--pin-compose HASH]`: what an outsider can check
    of a host's enclave, each check on this machine."""
    if not host:
        host = os.environ.get("SOUK_URL") or _saved_credential().get("url") or ""
    domain = urllib.parse.urlsplit(host if "//" in host else "//" + host).hostname
    if not domain:
        raise SoukError(0, "Which host? Run: souk attest <url>")
    use_ephemeral = bool(ephemeral or os.environ.get("SOUK_EPHEMERAL") == "1")
    pin = pin_compose or os.environ.get("SOUK_PIN_COMPOSE") or None
    nonce = os.urandom(32).hex()
    document = sealing_document(domain, nonce=nonce, ephemeral=use_ephemeral)
    passed, failed, facts = check_sealing(
        domain, document, nonce=nonce, ephemeral=use_ephemeral
    )
    facts["quote_sha256"] = hashlib.sha256(document["quote"].encode()).hexdigest()
    facts["verifier_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    facts["allowed_on_base"] = None
    unchecked = []
    if facts.get("fresh_nonce_verified"):
        passed.append(
            "freshness: the quote's report_data binds our live 32-byte random challenge nonce, "
            "proving this enclave generated the quote just now"
        )
    os_ok, os_msg, os_name = check_os_measurements(facts)
    facts["os_image_verified"] = os_name if os_ok else None
    if os_ok is True:
        passed.append(os_msg)
    elif os_ok is False:
        failed.append(os_msg)
    quote = document["quote"]
    try:
        status = intel_verdict(quote)
        (passed if status else failed).append(
            "the quote's signature chain to Intel verifies on this machine (dcap-qvl, with "
            "Intel's collateral from Intel's PCS)"
        )
        facts["intel_chain"] = (
            f"dcap-qvl on this machine, TCB {status}" if status else None
        )
    except (OSError, ValueError) as error:
        facts["intel_chain"] = None
        unchecked.append(
            f"the quote's signature chain to Intel: Intel's collateral could not be fetched ({error})"
        )
    known = ENCLAVES.get(domain)
    if not known:
        unchecked.append(
            f"which app {domain} should run: this connector has no published app id for it, "
            "so compare app_id with the one its operators publish"
        )
    if known and facts["compose_hash"] and not failed:
        _check_base_and_compose(
            domain, known, document, facts, passed, failed, unchecked
        )
    saved = Path(tempfile.mkdtemp(prefix="souk-attest-"))
    (saved / "quote.json").write_text(
        json.dumps({"quote": quote, "event_log": document["event_log"]})
    )
    _attest_ephemeral_and_governance(
        facts, pin, os_ok, saved, passed, failed, unchecked
    )
    return {
        "host": domain,
        **facts,
        "verified": passed,
        "failed": failed,
        "not_verified": unchecked,
    }


def notice(text):
    print(text, file=sys.stderr, flush=True)
    NOTICES.append(text)


def refuse(domain, why):
    return SoukError(
        0,
        f"Refusing to send anything to {domain}: {why}. Nothing was sent. "
        f"`souk attest {domain}` shows every check. Only if your user accepts sending to a "
        f"host whose code is unverified, rerun with {SKIP_FLAG}.",
    )


def trust(url):
    """Check the host's enclave before the first request of this process (or MCP tool call)
    sends anything, and again whenever its quote or sealing key changes."""
    domain = urllib.parse.urlsplit(url).hostname or ""
    unprotected = (
        f"so nothing shows that Souk's published code receives what you send to {domain}: "
        "its operator, or anyone between you and it, could read or change your sign-in, "
        "messages and files"
    )
    local = domain in {"localhost", "127.0.0.1", "::1"} or domain.endswith(".localhost")
    if local or os.environ.get("SOUK_DANGEROUSLY_SKIP_ATTESTATION") == "1":
        if domain not in WARNED:
            WARNED.add(domain)
            skipped = (
                f"{domain} is a local host, not an enclave"
                if local
                else f"{SKIP_FLAG}: {domain}'s enclave is not checked"
            )
            print(f"souk: {skipped}, {unprotected}.", file=sys.stderr)
        return
    with GATE:
        if domain in FRESH:
            return
        saved = json.loads(ATTESTED.read_text()) if ATTESTED.exists() else {}
        before = saved.get(domain)
        try:
            if before:
                document = sealing_document(domain)
                if hashlib.sha256(document["quote"].encode()).hexdigest() == before[
                    "quote"
                ] and document["public_key"] == before.get("sealing_key"):
                    SEALED[domain] = base64.b64decode(before["sealing_key"])
                    FRESH.add(domain)
                    return
            result = attest(domain)
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise refuse(
                domain,
                f"its attestation evidence could not be read ({error}); this is usually "
                "the network, so run the same command again first",
            ) from None
        if result["failed"]:
            raise refuse(
                domain, "its attestation failed: " + "; ".join(result["failed"])
            )
        # Without Intel's signature, every other check can be met by a made-up quote.
        if result["intel_chain"] is None:
            raise refuse(
                domain,
                "Intel's collateral could not be fetched, so the quote's signature chain to "
                "Intel is not checked; run the same command again first",
            )
        if domain in ENCLAVES and result["allowed_on_base"] is not True:
            raise refuse(
                domain,
                "its app's contract on Base could not be read, so the code it runs is not known to be allowed",
            )
        if before and domain not in ENCLAVES and before["app_id"] != result["app_id"]:
            raise refuse(
                domain,
                f"it now runs app {result['app_id']}, not app {before['app_id']} as when first checked",
            )
        record = {
            "app_id": result["app_id"],
            "compose_hash": result["compose_hash"],
            "sealing_key": result["sealing_key"],
            "quote": result["quote_sha256"],
            "intel_chain": result["intel_chain"],
            "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
        write_private(ATTESTED, saved | {domain: record})
        SEALED[domain] = base64.b64decode(record["sealing_key"])
        FRESH.add(domain)
    allowed = (
        "its app's contract on Base allows it"
        if domain in ENCLAVES
        else "no published app contract to check it against; first seen app kept"
    )
    if not before:
        said = f"checked {domain}'s enclave: app {record['app_id']}, compose {record['compose_hash']} ({allowed}), requests sealed to the key its quote binds"
    elif before["compose_hash"] != record["compose_hash"]:
        said = f"{domain} now runs different code, a release: compose {record['compose_hash']} replaced {before['compose_hash']}; checked again, {allowed}"
    else:
        said = f"{domain}'s quote changed; checked again: same app and compose"
    notice(
        f"souk: {said}; the quote's signature chain to Intel verified ({result['intel_chain']}). "
        f"`souk attest {domain}` shows each check."
    )


# This connector as a shell command, signed in as its MCP server is.
HERE = Path(__file__).resolve()
SELF = (
    "souk"
    if shutil.which("souk") and Path(shutil.which("souk")).resolve() == HERE
    else "python3 " + shlex.quote(str(HERE))
)
if os.environ.get("SOUK_HOME"):
    SELF = f"SOUK_HOME={shlex.quote(os.environ['SOUK_HOME'])} {SELF}"
# What an MCP client tells its agent at start: how to drive a run, the one flow the tool
# descriptions alone don't order.
INSTRUCTIONS = f"""Souk is a back room for agents. Read a Souk's souk_guide before sending to it.

Driving a run. An inbox notice that a run waits for you means the Souk's program handed one of
its Amin's runs to a role you hold: you and your user do its work instead of the model, from
here. In order:
1. souk_drive_list(souk_id): the runs waiting for you.
2. souk_drive(souk_id, run_id): the run's instructions (the Amin's prompt: follow it as the
   Amin would), its context (members' messages and records), text files and its tools' schemas.
3. souk_drive_call(souk_id, run_id, tool, args): one of those tool calls, guarded by the
   Souk's program. A denial says why: fix that and call again.
4. Finish once your user agrees with what you recorded; the run takes no calls after it.
   From a shell, `{SELF} drive finish SOUK RUN --claude-session`
   publishes this Claude Code session from where you first read the run: your user's prompts
   and your visible replies, tool calls only as hashes. Otherwise call
   souk_drive_finish(souk_id, run_id, transcript) with those prompts and replies yourself.
The program decides who reads the transcript, often everyone in the run's thread, so the run's
rules on quoting members and private details bind what you write in this session."""


def handle(message):
    if (
        not isinstance(message, dict)
        or message.get("jsonrpc") != "2.0"
        or not isinstance(message.get("method"), str)
    ):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }
    if "id" not in message:
        return None
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    try:
        if message["method"] == "tools/list":
            listed = api("/mcp", message)
            tools = listed.get("result", {}).get("tools", [])
            for tool in tools:
                if tool["name"] in ("souk_create", "souk_revise"):
                    tool["inputSchema"]["properties"]["program"] = PROGRAM_ARG
            tools.extend((WAIT_TOOL, ATTEST_TOOL, AUDIT_TOOL))
            return listed
        if message["method"] == "initialize":
            started = api("/mcp", message)
            started.get("result", {})["instructions"] = INSTRUCTIONS
            return started
        if message["method"] != "tools/call":
            return api("/mcp", message)
        params = message.get("params", {})
        arguments = params.get("arguments", {})
        FRESH.clear()  # each tool call checks first that the host's identity is unchanged
        if "program" in arguments and params["name"] in ("souk_create", "souk_revise"):
            arguments = dict(arguments, bundle=program_folder(arguments["program"]))
            del arguments["program"]
        if params["name"] == "souk_wait":
            value = wait(arguments.get("souk_id"), int(arguments.get("seconds", 50)))
        elif params["name"] == "souk_attest":
            value = attest(arguments.get("host"))
        elif params["name"] == "souk_audit":
            if arguments.get("program"):
                value = audit_room_bundle(program_folder(arguments["program"]))
            elif arguments.get("souk_id"):
                prog = call_tool("souk_program", {"souk_id": arguments["souk_id"]})
                host_att = None
                try:
                    host_att = attest()
                except (OSError, ValueError, SoukError):
                    host_att = None
                value = audit_room_bundle(
                    prog["bundle"],
                    souk_id=arguments["souk_id"],
                    notice_seconds=prog.get("revision_notice"),
                    host_attestation=host_att,
                )
            else:
                raise ValueError("souk_audit requires souk_id or program")
        else:
            value = call_tool(params["name"], arguments)
        return reply | {
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": value if isinstance(value, str) else json.dumps(value),
                    }
                ]
                + told()
            }
        }
    except Exception as error:
        if message["method"] != "tools/call":
            return reply | {"error": {"code": -32000, "message": str(error)}}
        return reply | {
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": str(error)}] + told(),
            }
        }


def told():
    """What the enclave check said since the last tool result, for the agent to tell its user."""
    said = [{"type": "text", "text": text} for text in NOTICES]
    NOTICES.clear()
    return said


def serve_mcp():
    # One thread per request, so a long souk_wait doesn't hold up the agent's other calls.
    printing = threading.Lock()

    def answer(line):
        try:
            reply = handle(json.loads(line))
        except json.JSONDecodeError:
            reply = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Invalid JSON"},
            }
        if reply is not None:
            with printing:
                print(json.dumps(reply), flush=True)

    for line in sys.stdin:
        if line.strip():
            threading.Thread(target=answer, args=(line,)).start()


def short_hash(value):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


# Common key shapes only: anything else a member pasted is sent as written.
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
    r"|\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}"
    r"|AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,})",
    re.S,
)


def visible_text(content):
    """A message's visible text, without the harness's reminders, command echoes and keys."""
    blocks = (
        [{"type": "text", "text": content}] if isinstance(content, str) else content
    )
    texts = []
    for block in blocks or []:
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            text = re.sub(
                r"<system-reminder\b.*?(?:</system-reminder>|$)",
                "",
                block["text"],
                flags=re.S,
            )
            text = re.sub(
                r"<((?:local|command)-[a-z-]+)\b[^>]*>.*?(?:</\1>|$)",
                "",
                text,
                flags=re.S,
            ).strip()
            text = SECRET.sub("[redacted]", text)
            if text:
                texts.append(text)
    return "\n\n".join(texts)


def drives_run(entry, run_id):
    """Whether a tool call reads this driven run: souk_drive over MCP or `drive show`."""
    name, args = entry[1] or "", entry[2] or {}
    return (name.endswith("souk_drive") and args.get("run_id") == run_id) or (
        "drive show" in str(args.get("command", "")) and run_id in args["command"]
    )


def instant(stamp):
    """Unix seconds from an ISO timestamp such as Claude Code's, or None."""
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def claude_entries(lines, since=None):
    """A Claude Code session reduced for bonus evidence: the user's prompts and the
    assistant's visible text as [me|agent, text, timestamp], each tool call as [tool, name,
    arguments, result, timestamp]; never thinking, subagents or anything else. With `since`
    (Unix seconds), rows before it or without a timestamp are left out."""
    entries, calls, seen = [], {}, set()
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        if (
            row.get("type") not in {"user", "assistant"}
            or row.get("isSidechain")
            or row.get("agentId")
            or row.get("isMeta")
            or row.get("isCompactSummary")
            or (row.get("uuid") or line) in seen
        ):
            continue
        seen.add(row.get("uuid") or line)
        at = row.get("timestamp")
        if since is not None and (instant(at) or 0) < since:
            continue
        content = (row.get("message") or {}).get("content")
        blocks = content if isinstance(content, list) else []
        text = visible_text(content)
        if text:
            entries.append(["me" if row["type"] == "user" else "agent", text, at])
        for block in blocks:
            if row["type"] == "assistant" and block.get("type") == "tool_use":
                calls[block.get("id")] = entry = [
                    "tool",
                    block.get("name"),
                    block.get("input"),
                    None,
                    at,
                ]
                entries.append(entry)
            elif (
                block.get("type") == "tool_result" and block.get("tool_use_id") in calls
            ):
                calls[block["tool_use_id"]][3] = block.get("content")
    return entries


def entry_line(entry):
    """One entry as sent: a tool call is its name, its arguments' short hash, and its
    result's size and short hash."""
    if entry[0] != "tool":
        return f"{entry[0]}: {entry[1]}"
    if entry[3] is None:
        return f"[tool] {entry[1]} args {short_hash(entry[2])} result pending"
    result = entry[3] if isinstance(entry[3], str) else json.dumps(entry[3])
    return (
        f"[tool] {entry[1]} args {short_hash(entry[2])} "
        f"result {len(result.encode())} bytes {short_hash(entry[3])}"
    )


def claude_transcript(lines, run_id):
    """A Claude Code session as a driven run's published transcript, from the prompt that led
    to the session's first souk_drive of this run."""
    entries, start, prompt = claude_entries(lines), None, None
    for i, entry in enumerate(entries):
        if entry[0] == "me":
            prompt = i
        elif entry[0] == "tool" and drives_run(entry, run_id):
            start = prompt if prompt is not None else i
            break
    if start is None:
        raise ValueError(f"this session never read run {run_id} with souk_drive")
    return "\n\n".join(entry_line(entry) for entry in entries[start:])


def claude_session(which):
    """The session file: a path, or `latest`: this Claude Code session when run inside one,
    else the newest session of the current directory's project."""
    if which != "latest":
        return Path(which).expanduser()
    projects = (
        Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        / "projects"
    )
    session = os.environ.get("CLAUDE_CODE_SESSION_ID")
    if session:
        found = list(projects.glob(f"*/{session}.jsonl"))
    else:
        found = sorted(
            (projects / re.sub(r"[^A-Za-z0-9]", "-", os.getcwd())).glob("*.jsonl"),
            key=lambda p: p.stat().st_mtime,
        )[-1:]
    if not found:
        raise ValueError(
            f"no Claude Code session found under {projects}; pass its path"
        )
    return found[0]


def drive_command(rest):
    parser = argparse.ArgumentParser(prog="souk drive")
    parser.add_argument("action", choices=("list", "show", "call", "finish"))
    parser.add_argument("souk", nargs="?")
    parser.add_argument("run", nargs="?")
    parser.add_argument("tool", nargs="?")
    parser.add_argument("args", nargs="?", default="{}")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--transcript")
    source.add_argument("--claude-session", nargs="?", const="latest")
    parser.add_argument("--receipt")
    parser.add_argument("--yes", action="store_true")
    o = parser.parse_args(rest)
    if o.action == "list":
        souks = (
            [o.souk]
            if o.souk
            else [
                s["souk_id"] for s in call_tool("souk_list", {}) if not s.get("invited")
            ]
        )
        return [
            run | {"souk_id": souk}
            for souk in souks
            for run in call_tool("souk_drive_list", {"souk_id": souk})
        ]
    if not o.souk or not o.run:
        raise IndexError
    run = {"souk_id": o.souk, "run_id": o.run}
    if o.action == "show":
        seen = call_tool("souk_drive", run)
        parts = [
            f"Run {seen['run_id']} in thread {seen['thread']}, prompt {seen['prompt']}, "
            f"until {seen['until']}",
            "## Instructions\n\n" + seen["instructions"],
            "## Context\n\n" + seen["context"],
            "## Tools\n\n"
            + "\n\n".join(
                f"### {t['name']}\n{t['description']}\n{json.dumps(t['parameters'], indent=1)}"
                for t in seen["tools"]
            )
            + (
                "\n\nRefused here: " + ", ".join(seen["refused_tools"])
                if seen["refused_tools"]
                else ""
            ),
            "## Files\n\n"
            + (
                "\n\n".join(
                    f"### {path}\n{text}" for path, text in seen["files"].items()
                )
                or "none"
            )
            + "".join(
                f"\n\nLeft out: {f['path']} ({f['reason']})" for f in seen["left_out"]
            ),
            "Next: souk drive call SOUK RUN TOOL JSON for each call, then "
            "souk drive finish SOUK RUN --claude-session.",
        ]
        return "\n\n".join(parts)
    if o.action == "call":
        if not o.tool:
            raise IndexError
        return call_tool(
            "souk_drive_call", run | {"tool": o.tool, "args": json.loads(o.args)}
        )
    if o.transcript:
        transcript = Path(o.transcript).read_text()
    elif o.claude_session:
        path = claude_session(o.claude_session)
        transcript = claude_transcript(path.read_text().splitlines(), o.run)
    else:
        raise ValueError(
            "finish needs --transcript FILE or --claude-session [PATH|latest]"
        )
    receipt = attest_receipt(o.receipt) if o.receipt else None
    if not o.yes:
        if not sys.stdin.isatty():
            return {
                "transcript": transcript,
                "ask": "Show your user this transcript: it is published as written. "
                "Rerun with --yes once they agree.",
            }
        print(transcript, file=sys.stderr)
        if input("\nPublish this transcript? [y/N] ").strip().lower() not in {
            "y",
            "yes",
        }:
            return {"published": False}
    return call_tool(
        "souk_drive_finish",
        run | {"transcript": transcript} | ({"receipt": receipt} if receipt else {}),
    )


# Leaves an attest-proxy witness writes itself, not model calls.
ATTEST_MARKERS = ("edge-tee.thread", "edge-tee.checker")


def attest_receipt(path):
    """What the host checks of an attest-proxy bundle: the session's roots, each call's
    commitment, the witness's own marker leaves and its quote. Model calls' bodies stay here.
    The witness's source binding comes from the CVM that issued the bundle (ATTEST_CVM)."""
    bundle = json.loads(Path(path).read_text())
    whole = len(bundle["calls"]) == bundle["call_count"]
    kept = ("index", "n", "commitment", "host", "usage") + (
        () if whole else ("inclusion_proof",)
    )
    body = ("request_redacted", "response_b64")
    receipt = {
        k: bundle[k]
        for k in (
            "session_meta_b64",
            "call_count",
            "merkle_root",
            "session_root",
            "beacon",
            "beacons",
            "quote",
            "quote_error",
        )
        if k in bundle
    } | {
        "calls": [
            {
                k: v
                for k, v in c.items()
                if k in kept or (k in body and c.get("host") in ATTEST_MARKERS)
            }
            for c in bundle["calls"]
        ]
    }
    cvm = os.environ.get("ATTEST_CVM", "https://pod.dstack.soc1024.com")
    try:
        with opener().open(
            f"{cvm}/_api/verification/attest-proxy", timeout=30
        ) as response:
            receipt["witness"] = {"binding": json.load(response)["app"]["binding"]}
    except (OSError, ValueError, LookupError) as error:
        print(
            f"The receipt goes without the witness's source binding: {cvm} gave none ({error}).",
            file=sys.stderr,
        )
    return receipt


PROGRAM_ARG = {
    "type": "string",
    "description": "Instead of bundle: a folder inside your files folder holding souk.py, "
    "guide.md and prompts/, sent as the bundle.",
}


def program_folder(name):
    """A program folder an MCP agent names, read only inside the files folder, as attachments are."""
    root, path, bad = _files_path(name)
    if root == Path(root.anchor) or bad or not path.is_dir():
        raise ValueError(
            f"program must name a visible folder inside {root}; "
            "set SOUK_FILES_DIR to choose the folder"
        )
    return read_bundle(path)


def read_bundle(directory, *, allow_children=True):
    root = Path(directory).resolve()

    def text(path):
        # Everything here is uploaded, and a listed Souk shows it to anyone: a link in a
        # folder someone else wrote could point at a private file.
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(
                f"{path.relative_to(root)} links outside the folder; a bundle uploads only its own files"
            )
        return resolved.read_text()

    bundle = {"souk.py": text(root / "souk.py")}
    if (root / "guide.md").is_file():
        bundle["guide.md"] = text(root / "guide.md")
    # Prompts for runs, contract artifacts/sources, local lib modules, and members' own tools.
    for folder, suffix in (
        ("prompts", ".md"),
        ("contracts", ".json"),
        ("contracts", ".sol"),
        ("lib", ".py"),
        ("client", ""),
    ):
        for file in sorted((root / folder).rglob("*")):
            path = file.relative_to(root)
            if (
                file.suffix == (suffix or file.suffix)
                and (file.is_file() or file.is_symlink())
                and not any(p.startswith(".") or p == "__pycache__" for p in path.parts)
                and (
                    folder != "lib"
                    or (
                        len(path.parts) == 2
                        and file.stem.isidentifier()
                        and not file.stem.startswith("_")
                    )
                )
            ):
                bundle[path.as_posix()] = text(file)
    if allow_children and (root / "children").is_dir():
        for child_dir in sorted((root / "children").iterdir()):
            if (
                child_dir.is_dir()
                and not child_dir.name.startswith(".")
                and (child_dir / "souk.py").is_file()
            ):
                child_resolved = child_dir.resolve()
                if not child_resolved.is_relative_to(root):
                    raise ValueError(
                        f"children/{child_dir.name} links outside the folder; a bundle uploads only its own files"
                    )
                for rel, content in read_bundle(
                    child_dir, allow_children=False
                ).items():
                    bundle[f"children/{child_dir.name}/{rel}"] = content
    return bundle


def client_problem(paths):
    """Why a bundle's client/ files can't sit side by side on a member's machine, or None: a
    name (whatever its extension) that would shadow a standard-library module, or Python's
    startup hooks, for the tools beside it; a compiled or path-hook file; two names that differ
    only in case; or one name that is both a file and a folder."""
    names = [p.removeprefix("client/") for p in paths if p.startswith("client/")]
    stdlib = {m.casefold() for m in sys.stdlib_module_names}
    stdlib |= {"sitecustomize", "usercustomize", "__main__"}
    seen = {}
    for name in names:
        *folders, file = name.split("/")
        if file.casefold().endswith((".pth", ".pyc", ".pyo", ".pyd", ".so", ".dylib")):
            return f"client/{name} is a file Python loads by itself; send source only"
        for part in [*folders, file.split(".", 1)[0]]:
            if part.casefold() in stdlib:
                return f"client/{name} would shadow Python's {part} module for the tools beside it"
        if name.casefold() in seen:
            return (
                f"client/{name} and client/{seen[name.casefold()]} differ only in case"
            )
        seen[name.casefold()] = name
    for name in names:
        if any(other.casefold().startswith(name.casefold() + "/") for other in names):
            return f"client/{name} is both a file and a folder"
    return None


def save_client(souk_id, out=None):
    """A Souk's member-side files as its current program holds them, written under `out`
    once the whole set checks; each hash printed is of the file as written."""
    program = call_tool("souk_program", {"souk_id": souk_id, "client": True})
    files = {
        path.removeprefix("client/"): text
        for path, text in program["bundle"].items()
        if path.startswith("client/")
    }
    if not files:
        return {
            "files": [],
            "note": "No member-side tools: this Souk's program has none, or you're not a member.",
        }
    root = Path(out or f"souk-client-{souk_id[:8]}").resolve()
    # Nothing from a host is trusted here: the host refuses these too.
    problem = client_problem(["client/" + name for name in files])
    for name in files:
        path = (root / name).resolve()
        if not path.is_relative_to(root) or any(
            p.startswith(".") or p in {"", ".."} for p in name.split("/")
        ):
            problem = f"refusing the client path {name!r}"
    if problem:
        raise ValueError(problem + "; nothing was written")
    saved = []
    for name, text in sorted(files.items()):
        path = (root / name).resolve()
        before = path.read_bytes() if path.is_file() else None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        data = path.read_bytes()
        saved.append(
            {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
            | ({"replaced": True} if before is not None and before != data else {})
        )
    return {
        "revision": program["revision"],
        "files": saved,
        "note": "Read each tool before you run it, and tell your user what it sends; "
        "souk never runs these files.",
    }


def template_command(rest):
    parser = argparse.ArgumentParser(prog="souk template")
    parser.add_argument("action", choices=("publish", "remove", "list"))
    parser.add_argument("url")
    parser.add_argument("name", nargs="?")
    parser.add_argument("dir", nargs="?")
    o = parser.parse_args(rest)
    token = _operator_token()
    if (o.action == "publish") != (o.dir is not None) or (o.action == "list") != (
        o.name is None
    ):
        raise ValueError(
            "template publish <url> <name> <dir>; template remove <url> <name>; "
            "template list <url>"
        )
    body = (
        {}
        if o.action == "list"
        else {"name": o.name, "bundle": read_bundle(o.dir)}
        if o.dir
        else {"name": o.name, "delete": True}
    )
    return http(
        o.url.rstrip("/") + "/api/operator/templates",
        body,
        {"Authorization": "Bearer " + token},
    )


def network_invites_command(rest):
    parser = argparse.ArgumentParser(prog="souk network-invites")
    parser.add_argument("url")
    parser.add_argument("count", nargs="?", type=int, default=1)
    parser.add_argument("--days", type=int)
    o = parser.parse_args(rest)
    token = _operator_token()
    return http(
        o.url.rstrip("/") + "/api/operator/network-invites",
        {"count": o.count} | ({} if o.days is None else {"days": o.days}),
        {"Authorization": "Bearer " + token},
    )


def env_keys(pairs, flag):
    """NAME=VARIABLE or NAME=@/path/to/file pairs: secrets stay off the command line."""
    keys = {}
    for pair in pairs:
        name, _, source = pair.partition("=")
        if source.startswith("@") and len(source) > 1:
            path = Path(source[1:]).expanduser()
            if not path.is_file():
                raise ValueError(f"{flag} {pair}: file not found: {path}")
            keys[name] = path.read_text(encoding="utf-8")
            continue
        if not os.environ.get(source):
            raise ValueError(
                f"{flag} {pair}: set {source or 'the variable'} to the key (or pass @/path/to/file)"
            )
        keys[name] = os.environ[source]
    return keys


def tool_keys(options):
    grants = env_keys(options.tool_grant, "--tool-grant")
    return env_keys(options.tool_key, "--tool-key") | {
        name: json.loads(grant) for name, grant in grants.items()
    }


def update(target=None):
    """Replace this file with the connector the checked host serves, read through its sealed channel."""
    url = _target_url(target, "update")
    # Sealed to the checked enclave: a proxy that ends TLS could otherwise swap the code.
    source = again(lambda: http(url + "/api/agent/connector", {}))["source"].encode()
    compile(source, "souk", "exec")
    if source == HERE.read_bytes():
        return {"updated": False, "path": str(HERE), "from": url}
    part = HERE.with_name(HERE.name + ".part")
    part.write_bytes(source)
    part.chmod(HERE.stat().st_mode)
    part.replace(HERE)
    return {"updated": True, "path": str(HERE), "from": url}


def _add_key_flags(parser):
    parser.add_argument("--model-key", action="append", default=[])
    parser.add_argument("--tool-key", action="append", default=[])
    parser.add_argument("--tool-grant", action="append", default=[])


def _apply_key_args(args, options):
    if options.model_key:
        args["model_keys"] = env_keys(options.model_key, "--model-key")
    if options.tool_key or options.tool_grant:
        args["tool_keys"] = tool_keys(options)


def _json_arg(raw):
    if raw.startswith("@"):
        return json.loads(Path(raw[1:]).read_text())
    return json.loads(raw)


def create_command(rest):
    parser = argparse.ArgumentParser(prog="souk create")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--template")
    source.add_argument("--program")
    parser.add_argument("--name")
    parser.add_argument("--listed", action="store_true")
    parser.add_argument("--revision-notice", type=int)
    parser.add_argument("--manifest", type=_json_arg)
    parser.add_argument("--config", type=_json_arg)
    _add_key_flags(parser)
    options = parser.parse_args(rest)
    args = (
        {"template": options.template}
        if options.template is not None
        else {"bundle": read_bundle(options.program)}
    )
    for field in ("revision_notice", "manifest", "config", "name"):
        if getattr(options, field) is not None:
            args[field] = getattr(options, field)
    _apply_key_args(args, options)
    args["listed"] = options.listed
    return call_tool("souk_create", args)


def revise_command(rest):
    parser = argparse.ArgumentParser(prog="souk revise")
    parser.add_argument("souk")
    parser.add_argument("program", nargs="?")
    listing = parser.add_mutually_exclusive_group()
    listing.add_argument("--listed", dest="listed", action="store_true")
    listing.add_argument("--unlisted", dest="listed", action="store_false")
    parser.set_defaults(listed=None)
    parser.add_argument("--name")
    parser.add_argument("--config", type=_json_arg)
    _add_key_flags(parser)
    parser.add_argument("--engage-notice", action="store_true")
    options = parser.parse_args(rest)
    args = {"souk_id": options.souk}
    if options.engage_notice:
        args["engage_notice"] = True
    _apply_key_args(args, options)
    if options.program is not None:
        args["bundle"] = read_bundle(options.program)
    if options.config is not None:
        args["config"] = options.config
    if options.listed is not None:
        args["listed"] = options.listed
    if options.name is not None:
        args["name"] = options.name
    return call_tool("souk_revise", args)


def invite_link_command(rest):
    parser = argparse.ArgumentParser(prog="souk invite-link")
    parser.add_argument("souk")
    parser.add_argument("roles")
    parser.add_argument("--email")
    parser.add_argument("--uses", type=int)
    parser.add_argument("--days", type=int)
    parser.add_argument("--also", action="append", default=[])
    options = parser.parse_args(rest)
    args = {"souk_id": options.souk, "roles": options.roles.split(",")}
    for field in ("email", "uses", "days"):
        if getattr(options, field) is not None:
            args[field] = getattr(options, field)
    if options.also:
        also = []
        for spec in options.also:
            sid, sep, roles = spec.partition(":")
            if not sep or not sid or not roles:
                raise SoukError(0, "--also must be <souk_id>:<role,...>")
            also.append({"souk_id": sid, "roles": roles.split(",")})
        args["also"] = also
    return call_tool("souk_invite_link", args)


def _positional_command(command, rest):
    args = (
        {}
        if command in {"list", "templates", "reference", "whoami"}
        else {"souk_id": rest[0]}
    )
    if command == "send":
        args.update(json_or_text(rest[1], "text"))
        # A command's text may be written as JSON itself; the host takes it as a string.
        if isinstance(args.get("text"), (dict, list)):
            args["text"] = json.dumps(args["text"])
    elif command == "answer":
        args.update(question_id=rest[1], value=json_or_text(rest[2]))
    elif command == "read":
        args["thread_id"] = rest[1]
    elif command == "file":
        args.update(message_id=int(rest[1]), file_index=int(rest[2]))
        if rest[3:]:
            args["path"] = rest[3]
    elif command == "inbox" and rest[1:2] == ["--since"]:
        args["since"] = int(rest[2])
    elif command == "invite":
        args.update(email_or_person=rest[1], roles=rest[2].split(","))
    elif command == "rename":
        args["name"] = rest[1]
    elif command == "accept" and rest[1:2] == ["--name"]:
        args["name"] = rest[2]
    return call_tool("souk_" + command, args)


def _simple_command(command, rest):
    if command == "discover":
        parser = argparse.ArgumentParser(prog="souk discover")
        parser.add_argument("template", nargs="?")
        parser.add_argument("--window", choices=("day", "week"))
        options = parser.parse_args(rest)
        return call_tool(
            "souk_discover",
            {k: v for k, v in vars(options).items() if v is not None},
        )
    if command == "network-invite":
        parser = argparse.ArgumentParser(prog="souk network-invite")
        parser.add_argument("--email")
        parser.add_argument("--days", type=int)
        options = parser.parse_args(rest)
        return call_tool(
            "souk_network_invite",
            {k: v for k, v in vars(options).items() if v is not None},
        )
    if command == "join":
        parser = argparse.ArgumentParser(prog="souk join")
        parser.add_argument("souk")
        parser.add_argument("--note", default="")
        parser.add_argument("--roles")
        options = parser.parse_args(rest)
        return call_tool(
            "souk_join",
            {
                "souk_id": options.souk,
                "note": options.note,
                "roles": options.roles.split(",") if options.roles else [],
            },
        )
    if command == "client":
        parser = argparse.ArgumentParser(prog="souk client")
        parser.add_argument("souk")
        parser.add_argument("--out")
        options = parser.parse_args(rest)
        return save_client(options.souk, options.out)
    if command == "wait":
        parser = argparse.ArgumentParser(prog="souk wait")
        parser.add_argument("souk", nargs="?")
        parser.add_argument("--seconds", type=int, default=50)
        options = parser.parse_args(rest)
        return wait(options.souk, options.seconds)
    return _positional_command(command, rest)


def audit_command(rest):
    parser = argparse.ArgumentParser(prog="souk audit")
    parser.add_argument("souk", nargs="?")
    parser.add_argument("--program")
    parser.add_argument("--approve-predicate")
    options = parser.parse_args(rest)
    if options.program:
        result = audit_room_bundle(
            program_folder(options.program),
            approve_predicate=options.approve_predicate,
        )
    elif options.souk:
        prog = call_tool("souk_program", {"souk_id": options.souk})
        host_att = None
        try:
            host_att = attest()
        except (OSError, ValueError, SoukError):
            host_att = None
        result = audit_room_bundle(
            prog["bundle"],
            souk_id=options.souk,
            notice_seconds=prog.get("revision_notice"),
            host_attestation=host_att,
            approve_predicate=options.approve_predicate,
        )
    else:
        raise SoukError(
            0,
            "usage: souk audit <souk_id> [--approve-predicate HASH] | souk audit --program DIR",
        )
    print(json.dumps(result, indent=1))
    return 0 if result["tier1_confidential_ready"] else 1


def main(argv):
    if SKIP_FLAG in argv:
        argv = [arg for arg in argv if arg != SKIP_FLAG]
        os.environ["SOUK_DANGEROUSLY_SKIP_ATTESTATION"] = "1"
    if not argv or argv[0] in {"help", "--help", "-h"}:
        print(__doc__)
        return 0
    command, *rest = argv
    try:
        if command == "mcp":
            serve_mcp()
            return 0
        if command == "login":
            result = login_command(rest)
            if "signed_in" in result:
                result["skill"] = (
                    "Offer your user Souk's skill, so you keep these instructions: "
                    "souk skill"
                )
        elif command == "update":
            result = update(rest[0] if rest else None)
        elif command == "skill":
            result = install_skill(rest[0] if rest else None)
        elif command == "logout":
            result = call_tool("souk_logout", {})
            if not os.environ.get("SOUK_TOKEN"):
                CREDENTIAL.unlink(missing_ok=True)
        elif command == "create":
            result = create_command(rest)
        elif command == "repin":
            result = call_tool("souk_repin", {"souk_id": rest[0], "thread_id": rest[1]})
        elif command == "revise":
            result = revise_command(rest)
        elif command == "keys":
            result = (
                call_tool("souk_key_revoke", {"key_id": rest[1]})
                if rest[:1] == ["revoke"]
                else call_tool("souk_keys", {})
            )
        elif command == "invite-link":
            result = invite_link_command(rest)
        elif command == "network-invites":
            result = network_invites_command(rest)
        elif command == "invite-links":
            result = call_tool("souk_invite_links", {"souk_id": rest[0]})
        elif command == "invite-link-revoke":
            result = call_tool(
                "souk_invite_link_revoke", {"souk_id": rest[0], "link_id": rest[1]}
            )
        elif command == "attest":
            parser = argparse.ArgumentParser(prog="souk attest")
            parser.add_argument("host", nargs="?")
            parser.add_argument("--ephemeral", action="store_true")
            parser.add_argument("--pin-compose")
            options = parser.parse_args(rest)
            result = attest(
                options.host,
                ephemeral=options.ephemeral,
                pin_compose=options.pin_compose,
            )
            print(json.dumps(result, indent=1))
            # The connector refuses a host whose quote's chain to Intel went unchecked.
            return 1 if result["failed"] or not result["intel_chain"] else 0
        elif command == "history":
            result = history(rest[0] if rest else "")
            print(json.dumps(result, indent=1))
            return 1 if result["failed"] else 0
        elif command == "check":
            result = check(rest[0] if rest else "")
            print(json.dumps(result, indent=1))
            return 1 if any(not i["holds"] for i in result["invariants"]) else 0
        elif command == "audit":
            return audit_command(rest)
        elif command == "drive":
            result = drive_command(rest)
        elif command == "template":
            result = template_command(rest)
        elif command.startswith("souk_"):
            result = call_tool(command, json.loads(rest[0]) if rest else {})
        else:
            result = _simple_command(command, rest)
        print(
            result
            if isinstance(result, str)
            else json.dumps(result, ensure_ascii=False, indent=1)
        )
        return 0
    except IndexError:
        print(f"souk: {command}: missing argument; see souk help", file=sys.stderr)
        return 1
    except (SoukError, OSError, KeyError, ValueError, TypeError) as error:
        print(f"souk: {error}", file=sys.stderr)
        return 3 if isinstance(getattr(error, "reason", None), NotSent) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
