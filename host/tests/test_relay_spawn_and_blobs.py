"""Tests for relay.spawn, zero-copy cross-Souk FastCDC blob grants, and ephemeral upload sealing."""

import base64
import hashlib

from runtime_session import workspace_files
from test_relay import _clock, _host, _settle, _user
from uploads import chunk_bytes


def _upload_chunked(host, token, souk_id, filename, mime_type, raw: bytes) -> str:
    pieces = list(chunk_bytes(raw))
    hashes = [h for h, _ in pieces]
    missing = set(
        host.call(
            token,
            "souk_upload_check",
            {"souk_id": souk_id, "chunk_hashes": hashes},
        )["missing"]
    )
    for digest, data in pieces:
        if digest in missing:
            host.call(
                token,
                "souk_upload_chunk",
                {
                    "souk_id": souk_id,
                    "sha256": digest,
                    "data_base64": base64.b64encode(data).decode("ascii"),
                },
            )
    committed = host.call(
        token,
        "souk_upload_commit",
        {
            "souk_id": souk_id,
            "filename": filename,
            "mime_type": mime_type,
            "chunk_hashes": hashes,
            "total_size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )
    return str(committed["upload_id"])


PARENT_SOUK = """
import souk_relay as relay
from souk import Invite, Message, ToolDone, admit, allow, creator_only, deny, reply, store

KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("sponsor", "contributor")
CREATOR_ROLES = ("sponsor",)
RELAY_PEERS = ("@children",)


def on_event(e, s):
    if isinstance(e, Invite):
        return [admit(e.invitee, e.roles)]
    if isinstance(e, Message) and e.kind == "drop" and "contributor" in e.sender.roles:
        return [
            store(e, resident=True, key="latest_drop"),
            reply(e.sender, "drop stored"),
        ]
    if isinstance(e, Message) and e.kind == "open_vault" and "sponsor" in e.sender.roles:
        return [
            relay.spawn(
                name="alpha-vault-trial",
                prefix="children/vault/",
                ref="trial-1",
                admit={e.sender.person: ["sponsor"]},
                payload={"trial_id": "trial-1"},
            )
        ]
    if isinstance(e, ToolDone) and e.tool == "relay.spawn" and e.state == "done":
        res = e.result
        drop = s.resident("latest_drop") or {}
        files = drop.get("files") or []
        return [
            store(
                {
                    "kind": "vault_info",
                    "vault_id": res["souk_id"],
                    "vault_sha": res["program_sha"],
                    "ephemeral": res["ephemeral"],
                },
                resident=True,
                key="vault",
            ),
            relay.send(
                res["souk_id"],
                "contributor_drop",
                "drop-1",
                {"drop_id": "drop-1", "note": drop.get("text", "")},
                files=files,
                target_revision=res["program_sha"],
                target_ephemeral=True,
            ),
        ]
    if relay.is_relay(e, "vault_score"):
        return [store({"kind": "score", **e.data["payload"]}, resident=True, key="last_score")]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        return creator_only(c)
    return allow()
"""

VAULT_SOUK = """
import souk_relay as relay
from souk import WORKSPACE_TOOLS, Message, allow, creator_only, deny, open_thread, reply, run, store

EPHEMERAL = True
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("sponsor",)
CREATOR_ROLES = ()
RELAY_PEERS = ("@parent",)


def on_event(e, s):
    if relay.is_relay(e, "contributor_drop"):
        return [store(e, resident=True, key="contrib_drop")]
    if isinstance(e, Message) and e.kind == "baseline" and "sponsor" in e.sender.roles:
        drop = s.resident("contrib_drop") or {}
        files_map = {}
        if e.files:
            files_map["sponsor/y_base.csv"] = e.files[0]
        drop_files = drop.get("files") or []
        if drop_files:
            files_map["contributors/drop.csv"] = drop_files[0]
        return [
            store(e, resident=True, sealed=("text",), key="sponsor_base"),
            open_thread(members=[e.sender], key="research"),
            run(
                "prompts/research.md",
                see=("resident",),
                tools=WORKSPACE_TOOLS,
                files=files_map,
                network={"deny_out": ["0.0.0.0/0"]},
                thread="new",
            ),
            relay.send("@parent", "vault_score", "trial-1", {"loo_bps": 42}),
            reply(e.sender, "research queued"),
        ]
    if isinstance(e, Message) and e.kind == "try_exfil_ephemeral":
        base = s.resident("sponsor_base") or {}
        return [
            relay.send(
                "@parent",
                "leak",
                "leak-1",
                {},
                files=base.get("files") or [],
            )
        ]
    if isinstance(e, Message) and e.kind == "try_grandchild":
        return [relay.spawn(name="grandchild", prefix="children/vault/")]
    return []


def before_tool(c, s):
    if c.tool in {"revise", "delete"}:
        return creator_only(c)
    return allow()
"""


def test_spawn_ephemeral_vault_zero_copy_blob_grant_and_shred(tmp_path):
    now, now_fn = _clock()
    captured_workspaces: list[dict[str, bytes]] = []

    def runner_for(engine):
        class CaptureRunner:
            def run(self, req, tool_executor):
                captured_workspaces.append(workspace_files(engine, req))
                return "ok"

        return CaptureRunner()

    host, _, problems = _host(tmp_path, now_fn, runner_for)
    try:
        sponsor, sponsor_tok = _user(host, "sponsor@example.com")
        contrib, contrib_tok = _user(host, "contrib@example.com")
        rogue, rogue_tok = _user(host, "rogue@example.com")

        forge_id = host.call(
            sponsor_tok,
            "souk_create",
            {
                "name": "Alpha-Forge",
                "bundle": {
                    "souk.py": PARENT_SOUK,
                    "guide.md": "Persistent Alpha-Forge",
                    "children/vault/souk.py": VAULT_SOUK,
                    "children/vault/guide.md": "Ephemeral Alpha-Vault",
                    "children/vault/prompts/research.md": "Compare sponsor and contributor data.",
                },
            },
        )["souk_id"]

        # Guide discloses embedded attested child bundle prefix.
        guide = host.call(sponsor_tok, "souk_guide", {"souk_id": forge_id})
        assert "children/vault/" in guide and "relay.spawn" in guide

        # Invite contributor into persistent Alpha-Forge.
        link = host.call(
            sponsor_tok,
            "souk_invite_link",
            {"souk_id": forge_id, "roles": ["contributor"]},
            origin="https://souk.test",
        )["url"]
        host.call(contrib_tok, "souk_invite_accept", {"link": link})
        _settle(host, now)

        # Contributor uploads raw CSV via FastCDC chunked upload into persistent Alpha-Forge.
        contrib_raw = b"ts,symbol,exotic_signal\n2026-02-01,BTCUSDT,-2.15\n" * 600
        contrib_uid = _upload_chunked(
            host, contrib_tok, forge_id, "exotic.csv", "text/csv", contrib_raw
        )
        host.call(
            contrib_tok,
            "souk_send",
            {
                "souk_id": forge_id,
                "kind": "drop",
                "text": "raw exotic alpha drop",
                "files": [{"upload_id": contrib_uid}],
            },
        )
        _settle(host, now)

        chunks_before = list(host.store.blobs.chunks_dir.rglob("*"))
        chunk_files_before = [p for p in chunks_before if p.is_file()]
        assert len(chunk_files_before) >= 1

        # Sponsor asks Alpha-Forge to spawn ephemeral Alpha-Vault.
        host.call(
            sponsor_tok,
            "souk_send",
            {"souk_id": forge_id, "kind": "open_vault", "text": "start trial"},
        )
        _settle(host, now)

        forge_engine = host.engines[forge_id]
        vault_info = forge_engine.store.events(forge_id)
        stored_vault = [
            ev["payload"]["event"]
            for ev in vault_info
            if ev["kind"] == "Stored" and ev["payload"].get("key") == "vault"
        ][-1]
        vault_id = stored_vault["vault_id"]
        assert stored_vault["ephemeral"] is True
        assert host.store.is_ephemeral(vault_id)

        # Zero-copy guarantee: no extra copy of persistent chunks created on disk.
        chunk_files_after = [
            p for p in host.store.blobs.chunks_dir.rglob("*") if p.is_file()
        ]
        assert len(chunk_files_after) == len(chunk_files_before)

        # Sponsor uploads ultra-sensitive baseline CSV into EPHEMERAL Alpha-Vault.
        sponsor_raw = b"SUPER_SECRET_Y_BASE_BTCUSDT_0.987654321\n" * 400
        sponsor_uid = _upload_chunked(
            host, sponsor_tok, vault_id, "y_base.csv", "text/csv", sponsor_raw
        )

        # Ephemeral blob chunks MUST be encrypted under RAM key, NEVER plaintext on disk.
        eph_chunks = [
            p
            for p in (host.store.blobs.ephemeral_dir / vault_id).rglob("*")
            if p.is_file()
        ]
        assert len(eph_chunks) >= 1
        for chunk_path in eph_chunks:
            assert b"SUPER_SECRET_Y_BASE" not in chunk_path.read_bytes()

        # Sponsor sends baseline into Alpha-Vault -> mounts BOTH raw files side-by-side!
        host.call(
            sponsor_tok,
            "souk_send",
            {
                "souk_id": vault_id,
                "kind": "baseline",
                "text": "my secret residuals",
                "files": [{"upload_id": sponsor_uid}],
            },
        )
        _settle(host, now)
        assert host._run_one(host.engines[vault_id])
        _settle(host, now)

        assert len(captured_workspaces) == 1
        ws = captured_workspaces[0]
        assert ws["sponsor/y_base.csv"] == sponsor_raw
        assert ws["contributors/drop.csv"] == contrib_raw

        # Child relayed scalar score back to @parent, accepted by @children peer rule.
        scores = [
            ev["payload"]["event"]
            for ev in host.store.events(forge_id)
            if ev["kind"] == "Stored" and ev["payload"].get("key") == "last_score"
        ]
        assert scores and scores[-1]["loo_bps"] == 42

        # Ephemeral vault CANNOT exfiltrate its own RAM-sealed upload back to parent.
        host.call(
            sponsor_tok,
            "souk_send",
            {"souk_id": vault_id, "kind": "try_exfil_ephemeral", "text": "exfil"},
        )
        # Child CANNOT spawn grandchildren (MAX_SPAWN_DEPTH = 1).
        host.call(
            sponsor_tok,
            "souk_send",
            {"souk_id": vault_id, "kind": "try_grandchild", "text": "fork"},
        )
        _settle(host, now)
        vault_errors = {
            r["tool"]: r["result"]["error"]
            for r in host.engines[vault_id].rows("tool_journal").values()
            if r["state"] == "failed"
        }
        assert (
            vault_errors["relay.send"]
            == "cannot grant an ephemeral upload to another Souk"
        )
        assert vault_errors["relay.spawn"] == "relay spawn depth limit reached"

        # Rogue third-party Souk is refused by @parent / @children peer rules.
        rogue_src = """
import souk_relay as relay
from souk import Message, allow, creator_only
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "attack":
        return [relay.send(e.text, "contributor_drop", "x", {})]
    return []
def before_tool(c, s):
    return creator_only(c) if c.tool == "revise" else allow()
"""
        rogue_id = host.call(
            rogue_tok,
            "souk_create",
            {"name": "Rogue", "bundle": {"souk.py": rogue_src, "guide.md": "r"}},
        )["souk_id"]
        host.call(
            rogue_tok,
            "souk_send",
            {"souk_id": rogue_id, "kind": "attack", "text": vault_id},
        )
        host.call(
            rogue_tok,
            "souk_send",
            {"souk_id": rogue_id, "kind": "attack", "text": forge_id},
        )
        _settle(host, now)
        rogue_errs = [
            r["result"]["error"]
            for r in host.engines[rogue_id].rows("tool_journal").values()
            if r["tool"] == "relay.send" and r["state"] == "failed"
        ]
        assert rogue_errs == [
            "target souk does not accept relays",
            "target souk does not accept relays",
        ]

        # Deleting ephemeral Alpha-Vault shreds its RAM key and encrypted chunks,
        # while persistent Alpha-Forge's contributor blob remains 100% intact!
        host.call(sponsor_tok, "souk_delete", {"souk_id": vault_id})
        _settle(host, now)
        assert not host.store.is_ephemeral(vault_id)
        assert not (host.store.blobs.ephemeral_dir / vault_id).exists()
        assert host.store.blobs.read_bytes(contrib_uid) == contrib_raw
        assert not problems
    finally:
        host.close()


def test_relay_target_revision_ephemeral_pin_and_stranger_admit_rejected(tmp_path):
    now, now_fn = _clock()
    host, _, problems = _host(tmp_path, now_fn)
    try:
        alice, alice_tok = _user(host, "alice@example.com")
        stranger, _ = _user(host, "stranger@example.com")

        parent_src = """
import souk_relay as relay
from souk import Message, allow, creator_only
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "bad_rev":
        return [relay.send(e.text, "ping", "r1", {}, target_revision="0" * 64)]
    if isinstance(e, Message) and e.kind == "bad_eph":
        return [relay.send(e.text, "ping", "r2", {}, target_ephemeral=True)]
    if isinstance(e, Message) and e.kind == "bad_admit":
        return [relay.spawn(name="child", prefix="children/child/", admit={e.text: ["member"]})]
    return []
def before_tool(c, s):
    return creator_only(c) if c.tool == "revise" else allow()
"""
        child_src = """
from souk import allow, creator_only
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("member",)
CREATOR_ROLES = ()
def on_event(e, s):
    return []
def before_tool(c, s):
    return creator_only(c) if c.tool == "revise" else allow()
"""
        s1 = host.call(
            alice_tok,
            "souk_create",
            {
                "name": "P1",
                "bundle": {
                    "souk.py": parent_src,
                    "guide.md": "p",
                    "children/child/souk.py": child_src,
                    "children/child/guide.md": "c",
                },
            },
        )["souk_id"]
        s2 = host.call(
            alice_tok,
            "souk_create",
            {"name": "P2", "bundle": {"souk.py": child_src, "guide.md": "c"}},
        )["souk_id"]

        host.call(
            alice_tok, "souk_send", {"souk_id": s1, "kind": "bad_rev", "text": s2}
        )
        host.call(
            alice_tok, "souk_send", {"souk_id": s1, "kind": "bad_eph", "text": s2}
        )
        host.call(
            alice_tok,
            "souk_send",
            {"souk_id": s1, "kind": "bad_admit", "text": stranger},
        )
        _settle(host, now)

        errs = [
            r["result"]["error"]
            for r in host.engines[s1].rows("tool_journal").values()
            if r["state"] == "failed"
        ]
        assert "target souk revision mismatch" in errs
        assert "target souk ephemeral mode mismatch" in errs
        assert "relay.spawn can admit only existing members of the parent Souk" in errs
        assert not problems
    finally:
        host.close()


def test_relay_spawn_forwards_declared_child_harness_tool_keys(tmp_path, monkeypatch):
    import os

    import tool_keys

    monkeypatch.setenv(
        tool_keys.ROOT, base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    )
    now, now_fn = _clock()
    host, _, problems = _host(tmp_path, now_fn)
    try:
        sponsor, sponsor_tok = _user(host, "sponsor@example.com")
        codex_vault_src = """
import souk_relay as relay
from souk import WORKSPACE_TOOLS, Message, allow, deny, open_thread, run
EPHEMERAL = True
KITS = ("relay",)
REVISION_NOTICE = 0
ROLES = ("sponsor",)
CREATOR_ROLES = ()
RELAY_PEERS = ("@parent",)
def on_event(e, s):
    if isinstance(e, Message) and e.kind == "go":
        return [
            open_thread(members=[e.sender], key="r"),
            run(
                "prompts/research.md",
                see=("resident",),
                tools=WORKSPACE_TOOLS,
                harness="codex",
                network={
                    "allow_out": ["colab.research.google.com", "colab.pa.googleapis.com", "oauth2.googleapis.com"],
                    "deny_out": ["0.0.0.0/0"],
                },
                thread="new",
            ),
        ]
    return []
def before_tool(c, s):
    if c.tool == "revise":
        return deny("immutable")
    if c.tool == "delete":
        return allow()
    return allow()
"""
        codex_secret = '{"auth_mode":"chatgpt","tokens":{"access_token":"tok-123"}}'
        colab_secret = (
            '{"refresh_token":"colab-rtok","client_id":"cid","client_secret":"csec"}'
        )
        forge_id = host.call(
            sponsor_tok,
            "souk_create",
            {
                "name": "Codex-Alpha-Forge",
                "bundle": {
                    "souk.py": PARENT_SOUK,
                    "guide.md": "Persistent Forge",
                    "children/vault/souk.py": codex_vault_src,
                    "children/vault/guide.md": "Codex Ephemeral Vault",
                    "children/vault/prompts/research.md": "Run quant research.",
                },
                "tool_keys": {"codex": codex_secret, "colab": colab_secret},
            },
        )["souk_id"]
        assert tool_keys.read(host.store, forge_id, "codex") == codex_secret
        assert tool_keys.read(host.store, forge_id, "colab") == colab_secret

        host.call(
            sponsor_tok,
            "souk_send",
            {"souk_id": forge_id, "kind": "open_vault", "text": "go"},
        )
        _settle(host, now)
        vault_id = [
            ev["payload"]["event"]["vault_id"]
            for ev in host.store.events(forge_id)
            if ev["kind"] == "Stored" and ev["payload"].get("key") == "vault"
        ][-1]
        assert tool_keys.read(host.store, vault_id, "codex") == codex_secret
        assert tool_keys.read(host.store, vault_id, "colab") == colab_secret

        # Deleting the ephemeral vault wipes the child's key copies while parent keeps its own.
        host.call(sponsor_tok, "souk_delete", {"souk_id": vault_id})
        _settle(host, now)
        assert tool_keys.read(host.store, vault_id, "codex") is None
        assert tool_keys.read(host.store, vault_id, "colab") is None
        assert tool_keys.read(host.store, forge_id, "codex") == codex_secret
        assert tool_keys.read(host.store, forge_id, "colab") == colab_secret
        assert not problems
    finally:
        host.close()
