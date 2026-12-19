import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("souk_cli", ROOT / "connector/souk.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)


def test_attachments_stay_inside_the_files_folder(tmp_path, monkeypatch):
    folder = tmp_path / "files"
    (folder / "notes").mkdir(parents=True)
    (folder / "notes" / "log.txt").write_text("ok")
    (folder / ".config").mkdir()
    (folder / ".config" / "credential.json").write_text("{}")
    (tmp_path / "outside.txt").write_text("no")
    monkeypatch.setenv("SOUK_FILES_DIR", str(folder))
    assert connector.attachment("notes/log.txt").read_text() == "ok"
    for name in (
        "../outside.txt",
        str(tmp_path / "outside.txt"),
        ".config/credential.json",
        "/proc/self/environ",
        "notes",
    ):
        with pytest.raises(ValueError, match="must name a visible file inside"):
            connector.attachment(name)
    monkeypatch.setenv("SOUK_FILES_DIR", "/")
    with pytest.raises(ValueError, match="must name a visible file inside"):
        connector.attachment("etc/hosts")


def test_a_download_lands_as_a_new_file_inside_the_files_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_FILES_DIR", str(tmp_path))
    file = dict(filename="../../src.json", mime_type="text/plain", data_base64="aGk=")
    assert connector.downloaded(file)["path"] == str(tmp_path / "src.json")
    assert (tmp_path / "src.json").read_text() == "hi"
    with pytest.raises(FileExistsError):
        connector.downloaded(file)
    for name in ("../out.json", ".ssh/x", str(tmp_path.parent / "x")):
        with pytest.raises(ValueError, match="must name a visible file inside"):
            connector.downloaded(file, name)


def test_mcp_lists_and_serves_souk_wait(monkeypatch):
    old, new = dict(kind="Output", seq=1), dict(kind="Output", seq=4)
    mine = dict(kind="Message", seq=3)
    arrivals = iter([[old], [old, mine], [old, mine, new]])
    reads = []

    def inbox(body):
        rows = next(arrivals)
        reads.append(body.get("since"))
        if "since" not in body:
            return rows
        after = [r for r in rows if r["seq"] > body["since"]]
        return {"rows": after, "seq": max([body["since"]] + [r["seq"] for r in after])}

    monkeypatch.setattr(
        connector,
        "api",
        lambda path, body: (
            {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}}
            if path == "/mcp"
            else []
            if path == "/api/souk_list"
            else inbox(body)
        ),
    )
    monkeypatch.setattr(connector.time, "sleep", lambda seconds: None)
    listed = connector.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert [t["name"] for t in listed["result"]["tools"]] == [
        "souk_wait",
        "souk_attest",
        "souk_audit",
    ]
    waited = connector.handle(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "souk_wait",
                "arguments": {"souk_id": "s", "seconds": 5},
            },
        }
    )
    # My own message is no news; only what reached me ends the wait, and each poll reads
    # only what came after the last.
    assert json.loads(waited["result"]["content"][0]["text"]) == {
        "changed": True,
        "updates": [new],
    }
    assert reads == [None, 1, 3]
    # The next wait starts where that one ended, so nothing new means no change.
    arrivals = iter([[old, mine, new]] * 3)
    now = iter(range(0, 100, 3))
    monkeypatch.setattr(connector.time, "monotonic", lambda: next(now))
    assert connector.wait("s", 5) == {"changed": False}
    assert set(reads[3:]) == {4}


def test_a_failed_mcp_handshake_is_a_protocol_error_that_says_why(monkeypatch):
    def api(path, body):
        raise connector.SoukError(
            0, "Not signed in. Run: souk login <base-url> <email>"
        )

    monkeypatch.setattr(connector, "api", api)
    for method in ("initialize", "tools/list"):
        reply = connector.handle({"jsonrpc": "2.0", "id": 1, "method": method})
        assert "Not signed in" in reply["error"]["message"] and "result" not in reply


def test_a_gateway_error_on_a_write_is_an_unknown_outcome(monkeypatch):
    def api(path, body):
        raise connector.SoukError(502, "Bad Gateway")

    monkeypatch.setattr(connector, "api", api)
    assert connector.call_tool("souk_send", {})["outcome"] == "unknown"
    with pytest.raises(connector.SoukError):
        connector.call_tool("souk_inbox", {"souk_id": "s"})


def test_the_saved_token_goes_only_to_the_saved_host(tmp_path, monkeypatch):
    monkeypatch.setattr(connector, "CREDENTIAL", tmp_path / "credential.json")
    connector.write_private(
        connector.CREDENTIAL, dict(url="https://souk.example", token="secret")
    )
    monkeypatch.delenv("SOUK_TOKEN", raising=False)
    monkeypatch.setenv("SOUK_URL", "https://elsewhere.example")
    with pytest.raises(connector.SoukError, match="Not signed in"):
        connector.credential()


def test_a_program_folder_brings_its_guide(tmp_path):
    (tmp_path / "souk.py").write_text("source")
    (tmp_path / "guide.md").write_text("how to take part")
    assert connector.read_bundle(tmp_path)["guide.md"] == "how to take part"


def test_keys_and_credentials_cannot_be_attached(tmp_path, monkeypatch):
    monkeypatch.setattr(connector.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(connector, "CREDENTIAL", tmp_path / "credential.json")
    monkeypatch.setenv("SOUK_FILES_DIR", str(tmp_path))
    connector.CREDENTIAL.write_text("{}")
    hardlink = tmp_path / "innocent.txt"
    hardlink.hardlink_to(connector.CREDENTIAL)
    with pytest.raises(ValueError, match="must name a visible file inside"):
        connector.attachment(str(hardlink))
    paths = [connector.CREDENTIAL]
    for name in ("private.key", "private.pem", "id_rsa", "id_ed25519"):
        path = tmp_path / name
        path.write_text("secret")
        paths.append(path)
    for i, path in enumerate(paths):
        alias = tmp_path / f"alias{i}.txt"
        alias.symlink_to(path)
        for candidate in (path, alias):
            with pytest.raises(ValueError, match="must name a visible file inside"):
                connector.attachment(str(candidate))


def test_discover_join_and_listing_cli(monkeypatch):
    calls = []
    monkeypatch.setattr(
        connector, "call_tool", lambda name, args: calls.append((name, args))
    )
    assert connector.main(["discover"]) == 0
    assert connector.main(["discover", "gpu-prices"]) == 0
    assert (
        connector.main(["join", "s", "--note", "invoices", "--roles", "contributor"])
        == 0
    )
    assert connector.main(["create", "--template", "gpu-prices", "--listed"]) == 0
    assert connector.main(["revise", "s", "--unlisted", "--name", "Desk"]) == 0
    assert connector.main(["rename", "s", "Kim"]) == 0
    assert connector.main(["leave", "s"]) == 0
    assert connector.main(["accept", "s"]) == 0
    assert connector.main(["accept", "s", "--name", "Kim"]) == 0
    assert calls == [
        ("souk_discover", {}),
        ("souk_discover", {"template": "gpu-prices"}),
        ("souk_join", {"souk_id": "s", "note": "invoices", "roles": ["contributor"]}),
        ("souk_create", {"template": "gpu-prices", "listed": True}),
        ("souk_revise", {"souk_id": "s", "listed": False, "name": "Desk"}),
        ("souk_rename", {"souk_id": "s", "name": "Kim"}),
        ("souk_leave", {"souk_id": "s"}),
        ("souk_accept", {"souk_id": "s"}),
        ("souk_accept", {"souk_id": "s", "name": "Kim"}),
    ]


def test_login_with_a_link_joins_under_the_name_given(tmp_path, monkeypatch):
    monkeypatch.setattr(connector, "CREDENTIAL", tmp_path / "credential.json")
    monkeypatch.setattr(
        connector,
        "http",
        lambda url, body, headers=None: {"person": "p", "souks": [], "access": "act"},
    )
    calls = []

    def call_tool(name, args):
        calls.append((name, args))
        return {"souk_id": "s"}

    monkeypatch.setattr(connector, "call_tool", call_tool)
    link = "https://h/invite/0123456789abcdef.token"
    assert connector.main(["login", link, "--key", "k", "--name", "Kim"]) == 0
    assert calls == [("souk_invite_accept", {"link": link, "name": "Kim"})]


def test_login_forgets_a_challenge_the_host_no_longer_has(tmp_path, monkeypatch):
    credential = tmp_path / "credential.json"
    monkeypatch.setattr(connector, "CREDENTIAL", credential)
    pending = tmp_path / "pending.json"
    pending.write_text(
        json.dumps(dict(url="https://h", email="a@b.c", challenge_id="gone"))
    )

    def expired(url, body):
        raise connector.SoukError(401, "This sign-in code expired. Request a new one.")

    monkeypatch.setattr(connector, "http", expired)
    with pytest.raises(connector.SoukError):
        connector.login("https://h", "a@b.c", "123456")
    assert not pending.exists()


def test_a_program_folder_cant_upload_a_linked_file(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("private")
    bundle = tmp_path / "bundle"
    (bundle / "prompts").mkdir(parents=True)
    (bundle / "souk.py").write_text("ROLES = ()")
    (bundle / "prompts" / "shared.md").write_text("shared")
    (bundle / "prompts" / "assess.md").symlink_to(bundle / "prompts" / "shared.md")
    assert connector.read_bundle(bundle)["prompts/assess.md"] == "shared"
    (bundle / "prompts" / "leak.md").symlink_to(secret)
    with pytest.raises(ValueError, match="links outside the folder"):
        connector.read_bundle(bundle)


def test_credentials_never_travel_over_nonlocal_http(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("an unsafe URL must be refused before opening a connection")

    monkeypatch.setattr(connector.urllib.request, "build_opener", unexpected)
    for url in (
        "http://example.com",
        "http://127.0.0.1.example.com",
        "file:///tmp/key",
    ):
        with pytest.raises(connector.SoukError, match="https"):
            connector.http(url, {}, {"Authorization": "Bearer secret"})
        with pytest.raises(connector.SoukError, match="https"):
            connector.invite_parts(url)
    for url in (
        "https://example.com",
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]",
    ):
        assert connector.invite_parts(url) == (url, None)


def test_send_takes_a_json_text_as_a_string(monkeypatch):
    calls = []
    monkeypatch.setattr(
        connector, "call_tool", lambda name, args: calls.append((name, args))
    )
    assert connector.main(["send", "s", '{"kind":"grant","text":{"amount":100}}']) == 0
    assert connector.main(["send", "s", "hello"]) == 0
    assert calls == [
        ("souk_send", {"souk_id": "s", "kind": "grant", "text": '{"amount": 100}'}),
        ("souk_send", {"souk_id": "s", "text": "hello"}),
    ]


def test_an_mcp_agent_creates_from_a_program_folder_inside_its_files_folder(
    tmp_path, monkeypatch
):
    program = tmp_path / "files" / "dining"
    (program / "prompts").mkdir(parents=True)
    (program / "souk.py").write_text("ROLES = ()")
    (program / "guide.md").write_text("Guide.")
    (program / "prompts" / "match.md").write_text("Match.")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "souk.py").write_text("private")
    monkeypatch.setenv("SOUK_FILES_DIR", str(tmp_path / "files"))
    sent = []
    monkeypatch.setattr(
        connector,
        "api",
        lambda path, body: {
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "tools": [
                    {"name": "souk_create", "inputSchema": {"properties": {}}},
                    {"name": "souk_join", "inputSchema": {"properties": {}}},
                ]
            },
        },
    )
    listed = connector.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    schemas = {t["name"]: t.get("inputSchema") for t in listed["result"]["tools"]}
    assert "program" in schemas["souk_create"]["properties"]
    assert "program" not in schemas["souk_join"]["properties"]
    monkeypatch.setattr(
        connector, "call_tool", lambda name, args: sent.append(args) or {"souk_id": "s"}
    )

    def create(program):
        arguments = {"program": program, "listed": False}
        return connector.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "souk_create", "arguments": arguments},
            }
        )["result"]

    assert not create("dining").get("isError")
    assert sent == [
        {
            "listed": False,
            "bundle": {
                "souk.py": "ROLES = ()",
                "guide.md": "Guide.",
                "prompts/match.md": "Match.",
            },
        }
    ]
    for name in ("../outside", str(tmp_path / "outside"), "/"):
        assert create(name)["isError"]
    assert len(sent) == 1
