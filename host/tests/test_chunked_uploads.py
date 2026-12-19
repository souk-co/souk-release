"""Tests for FastCDC chunked large-file uploads (up to 1 GiB) and per-Souk CLI harness keys."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import textwrap
from pathlib import Path

import pytest
import tool_keys
import uploads
import views
from cli_harness import auth_env_for_secret
from helpers import managed_host, serve_host
from runtime_session import workspace_files
from souk_sdk import Joined, Member

ROOT = Path(__file__).resolve().parents[2]
SOUKS = ROOT / "templates"


def _load_connector():
    spec = importlib.util.spec_from_file_location(
        "souk_connector_chunk_test", ROOT / "connector" / "souk.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fastcdc_chunking_and_dedup_roundtrip(tmp_path: Path) -> None:
    store = uploads.BlobStore(tmp_path / "blobs")
    # Deterministic ~1.5 MiB synthetic trace payload (spans multiple FastCDC chunks).
    payload = b"".join(
        hashlib.sha256(f"trace-line-{i}".encode()).digest() for i in range(48_000)
    )
    chunks = list(uploads.chunk_bytes(payload))
    assert len(chunks) >= 2
    assert b"".join(data for _, data in chunks) == payload
    hashes = [h for h, _ in chunks]

    assert store.check(hashes) == hashes
    for digest, piece in chunks:
        assert store.put_chunk(digest, piece) == len(piece)
    # Second check sees 0 missing chunks (content-addressed dedup).
    assert store.check(hashes) == []

    # Tampered chunk hash rejected.
    with pytest.raises(ValueError, match="does not match"):
        store.put_chunk("0" * 64, b"bad")

    committed = store.commit(
        souk="s1",
        owner="alice",
        filename="agent-traces.jsonl",
        mime_type="application/x-ndjson",
        chunk_hashes=hashes,
        total_size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    uid = str(committed["upload_id"])
    assert store.read_bytes(uid) == payload
    h0, b0, count = store.read_chunk(uid, 0)
    assert count == len(chunks) and h0 == hashes[0] and b0 == chunks[0][1]


def test_host_chunked_upload_send_workspace_download_and_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Lower inline download threshold to test chunked souk_file -> souk_file_chunk path fast.
    monkeypatch.setattr("api.INLINE_DOWNLOAD_LIMIT", 512 * 1024)
    program = textwrap.dedent(
        """
        from souk import Message, allow, deny, open_thread, reply, run, store

        ROLES = ("seller", "buyer")

        def on_event(e, s):
            if isinstance(e, Message) and e.kind == "trace":
                raw = s.attachment(e.files[0])
                return [
                    open_thread(e, (e.sender,)),
                    store(e, resident=True, key="latest_trace"),
                    reply(e.sender, f"bytes={len(raw)}"),
                    run("prompts/eval.md", see=("thread",), tools=("record",), thread="new"),
                ]
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )
    payload = b"".join(
        hashlib.sha256(f"row-{i}".encode()).digest() for i in range(28_000)
    )  # ~896 KiB
    chunks = list(uploads.chunk_bytes(payload))
    hashes = [h for h, _ in chunks]

    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {
                "bundle": {
                    "souk.py": program,
                    "guide.md": "Trace market.",
                    "prompts/eval.md": "Inspect files.",
                }
            },
        )
        sid = created["souk_id"]
        engine = host.engines[sid]
        engine.receive(Joined(Member("seller", ("seller",)), souk=sid))
        engine.receive(Joined(Member("buyer", ("buyer",)), souk=sid))

        check = host.call(
            "seller", "souk_upload_check", {"souk_id": sid, "chunk_hashes": hashes}
        )
        assert check["missing"] == hashes
        for h, data in chunks:
            host.call(
                "seller",
                "souk_upload_chunk",
                {
                    "souk_id": sid,
                    "sha256": h,
                    "data_base64": base64.b64encode(data).decode("ascii"),
                },
            )
        assert host.call(
            "seller", "souk_upload_check", {"souk_id": sid, "chunk_hashes": hashes}
        ) == {"missing": []}
        commit = host.call(
            "seller",
            "souk_upload_commit",
            {
                "souk_id": sid,
                "filename": "traces.jsonl",
                "mime_type": "application/x-ndjson",
                "chunk_hashes": hashes,
                "total_size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            },
        )
        uid = commit["upload_id"]

        # Another member cannot attach seller's upload_id.
        with pytest.raises(PermissionError, match="does not belong"):
            host.call(
                "buyer",
                "souk_send",
                {"souk_id": sid, "text": "steal", "files": [{"upload_id": uid}]},
            )

        sent = host.call(
            "seller",
            "souk_send",
            {
                "souk_id": sid,
                "text": "batch 1",
                "kind": "trace",
                "files": [{"upload_id": uid}],
            },
        )
        msg_id = sent["event_id"]

        # SQLite event stores compact upload_id reference, never base64 bytes.
        stored_event = engine.store.event(sid, msg_id)
        assert stored_event is not None
        f0 = stored_event["payload"]["files"][0]
        assert "upload_id" in f0 and "data_base64" not in f0

        # Program read s.attachment(...) received exact byte count!
        inbox = host.call("seller", "souk_inbox", {"souk_id": sid})
        assert any(
            row["kind"] == "Output"
            and row["payload"]["text"] == f"bytes={len(payload)}"
            for row in inbox
        )

        # Workspace file seeding materializes exact bytes for the Amin.
        run_row = next(iter(engine.rows("runs").values()))
        req = {**run_row, "context": engine.agent_context(run_row)}
        ws = workspace_files(engine, req)  # type: ignore[arg-type]
        assert ws["files/1/traces.jsonl"] == payload
        assert views.attachment_bytes(engine.store, f0) == payload

        # Chunked download returns chunk metadata and serves verified chunks.
        meta = host.call(
            "seller",
            "souk_file",
            {"souk_id": sid, "message_id": msg_id, "file_index": 0},
        )
        assert meta["chunk_count"] == len(chunks)
        assert meta["sha256"] == hashlib.sha256(payload).hexdigest()
        rebuilt = b""
        for i in range(meta["chunk_count"]):
            part = host.call(
                "seller",
                "souk_file_chunk",
                {
                    "souk_id": sid,
                    "message_id": msg_id,
                    "file_index": 0,
                    "chunk_index": i,
                },
            )
            rebuilt += base64.b64decode(part["data_base64"])
        assert rebuilt == payload


def test_connector_auto_chunks_upload_and_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("api.INLINE_DOWNLOAD_LIMIT", 512 * 1024)
    monkeypatch.setenv("SOUK_CHUNK_THRESHOLD", str(512 * 1024))
    monkeypatch.setenv("SOUK_DANGEROUSLY_SKIP_ATTESTATION", "1")
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    monkeypatch.setenv("SOUK_FILES_DIR", str(files_dir))

    big_file = files_dir / "big_trace.jsonl"
    payload = b"".join(
        hashlib.sha256(f"conn-{i}".encode()).digest() for i in range(28_000)
    )
    big_file.write_bytes(payload)

    program = textwrap.dedent(
        """
        from souk import allow, deny

        ROLES = ("member",)
        CREATOR_ROLES = ("member",)

        def on_event(e, s):
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )

    with (
        managed_host(tmp_path, SOUKS, environment="dev") as host,
        serve_host(host) as server,
    ):
        created = host.create(
            "alice@example.com",
            {"bundle": {"souk.py": program, "guide.md": "Test."}},
        )
        sid = created["souk_id"]
        token = host.auth.issue("alice@example.com")
        monkeypatch.setenv("SOUK_URL", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("SOUK_TOKEN", token)

        conn = _load_connector()
        res = conn.call_tool(
            "souk_send",
            {"souk_id": sid, "text": "upload", "files": [{"path": "big_trace.jsonl"}]},
        )
        msg_id = res["event_id"]

        # Connector automatically downloads chunks and verifies SHA-256.
        dl = conn.call_tool(
            "souk_file",
            {
                "souk_id": sid,
                "message_id": msg_id,
                "file_index": 0,
                "path": "downloaded_trace.jsonl",
            },
        )
        assert dl["bytes"] == len(payload)
        assert (files_dir / "downloaded_trace.jsonl").read_bytes() == payload


def test_per_souk_sealed_cli_harness_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEY",
        base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
    )
    source = textwrap.dedent(
        """
        from souk import Message, allow, deny, open_thread, run

        ROLES = ("member",)

        def on_event(e, s):
            if isinstance(e, Message):
                return [
                    open_thread(e, (e.sender,)),
                    run("prompts/eval.md", tools=("record",), harness="claude-code", thread="new"),
                ]
            return []

        def before_tool(c, s):
            if c.tool == "revise":
                return deny("frozen")
            return allow()
        """
    )
    with managed_host(tmp_path, SOUKS, environment="dev") as host:
        created = host.create(
            "creator",
            {
                "bundle": {
                    "souk.py": source,
                    "guide.md": "Claude CLI room.",
                    "prompts/eval.md": "Run.",
                },
                "tool_keys": {"claude-code": "sk-ant-oat01-secret-token"},
            },
        )
        sid = created["souk_id"]
        secret = tool_keys.read(host.store, sid, "claude-code")
        assert secret == "sk-ant-oat01-secret-token"
        assert auth_env_for_secret("claude-code", secret) == {
            "CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-secret-token"
        }
        assert auth_env_for_secret("claude-code", "sk-ant-api03-key") == {
            "ANTHROPIC_API_KEY": "sk-ant-api03-key"
        }
