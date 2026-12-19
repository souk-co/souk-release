import base64
import json
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from api import Host
from helpers import ORDERS, ScriptedAgent
from sandbox import Sandbox
from souk_sdk import Joined, Member
from store import Store

pytestmark = pytest.mark.usefixtures("fake_chain_creation")


def plain(store):
    return Host(
        store,
        Path(__file__).resolve().parents[2] / "templates",
        lambda e: ScriptedAgent([]),
        sandbox=Sandbox(local_unconfined=True),
        interval=0.1,
    )


@pytest.fixture(params=["http", "direct"])
def service(tmp_path, request):
    transport = request.param
    store = Store(tmp_path / "api.sqlite")
    host = plain(store)
    tokens = {
        name + "-token": host.auth.issue(name)
        for name in ("buyer", "warehouse", "outsider")
    }
    id = host.call("creator", "souk_create", ORDERS)["souk_id"]
    e = host.engines[id]
    for person, role in (
        ("buyer", "buyer"),
        ("warehouse", "warehouse"),
        ("vendor", "vendor"),
    ):
        e.receive(Joined(Member(person, (role,)), souk=e.souk))
    server = None
    if transport == "http":
        try:
            server = host.server()
        except Exception:
            host.close()
            store.db.close()
            raise
        thread = Thread(target=server.serve_forever)
        thread.start()

    def request(payload, token="buyer-token", path="/mcp"):
        if transport == "direct":
            person = host.auth.authorize(tokens[token])
            if path == "/mcp":
                return host.mcp(person, payload)
            try:
                return 200, host.call(person, path.removeprefix("/api/"), payload)
            except PermissionError as error:
                return 403, {"error": str(error)}
        req = Request(
            f"http://127.0.0.1:{server.server_port}{path}",
            json.dumps(payload).encode(),
            {
                "Authorization": "Bearer " + tokens[token],
                "Content-Type": "application/json",
            },
        )
        try:
            response = urlopen(req, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            body = response.read()
            return response.status, json.loads(body) if body else None

    def call(name, token="buyer-token", **args):
        return request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            },
            token,
        )

    yield host, e, call, request
    if server is not None:
        server.shutdown()
        server.server_close()
        thread.join()
    host.close()
    store.db.close()


def refused(reply):
    status, body = reply
    assert status == 200, body
    assert body["result"]["isError"], body
    assert body["result"]["content"][0]["text"].startswith("Error: ")


def value(reply):
    status, body = reply
    assert status == 200, body
    assert not body["result"].get("isError"), str(body)
    text = body["result"]["content"][0]["text"]
    try:
        return json.loads(text)
    except ValueError:
        return text


def test_receipts_expose_only_declared_fields(service):
    from tools import Tool

    host, e, call, request = service
    e.install(
        "from souk import *\ndef on_event(e,s): return []\ndef before_tool(c,s): return allow()"
    )
    thread = e.open_thread(["buyer", "warehouse"])
    e.tools.register(
        Tool(
            "receipt",
            {},
            lambda a, c: dict(amount=100, private="secret result"),
            receipt_fields=("amount",),
        )
    )
    e.guarded(thread, "receipt", {"private": "secret argument"}, call_id="receipt")
    rows = value(call("souk_read", souk_id=e.souk, thread_id=thread))
    receipt = next(row["payload"] for row in rows if row["kind"] == "Receipt")
    assert receipt["result"] == {"amount": 100}
    assert "secret" not in json.dumps(rows)


def test_authority_and_question_privacy(service):
    host, e, call, request = service
    refused(call("souk_inbox", token="outsider-token", souk_id=e.souk))
    assert request({"souk_id": e.souk}, "outsider-token", "/api/souk_inbox")[0] == 403
    thread = e.open_thread(["buyer"])
    refused(
        call("souk_read", token="warehouse-token", souk_id=e.souk, thread_id=thread)
    )
    refused(
        call(
            "souk_send",
            token="warehouse-token",
            souk_id=e.souk,
            thread_id=thread,
            text="no",
        )
    )
    shared = e.open_thread(["buyer", "warehouse"])
    e.guarded(
        shared,
        "ask",
        {"members": ["buyer"], "question": "secret?", "options": ["yes"]},
        call_id="q",
    )
    refused(
        call(
            "souk_answer",
            token="warehouse-token",
            souk_id=e.souk,
            question_id="q",
            value="yes",
        )
    )
    assert value(call("souk_answer", souk_id=e.souk, question_id="q", value="yes"))[
        "event_id"
    ]
    e.guarded(
        shared,
        "ask",
        {
            "members": ["buyer", "warehouse"],
            "question": "private answers?",
            "free_text": True,
        },
        call_id="shared-q",
    )
    value(
        call(
            "souk_answer", souk_id=e.souk, question_id="shared-q", value="secret answer"
        )
    )
    assert "secret answer" not in json.dumps(
        value(call("souk_inbox", token="warehouse-token", souk_id=e.souk))
    )
    value(
        call(
            "souk_invite",
            souk_id=e.souk,
            email_or_person="outsider@example.com",
            roles=["buyer"],
        )
    )
    assert not any("outsider" in m for m in e.rows("members"))
    # A name is refused at the call instead of failing later inside the program's admit.
    with pytest.raises(Exception, match="email address, or the person ID"):
        value(
            call(
                "souk_invite",
                souk_id=e.souk,
                email_or_person="outsider",
                roles=["buyer"],
            )
        )


def test_addressed_output_outside_thread(service):
    host, e, call, request = service
    thread = e.open_thread(["buyer"])
    e.guarded(
        thread, "reply", {"member": "warehouse", "text": "contact"}, call_id="contact"
    )
    e.guarded(
        thread,
        "ask",
        {"members": ["warehouse"], "question": "accept?", "options": ["yes"]},
        call_id="outside-q",
    )
    inbox = value(call("souk_inbox", token="warehouse-token", souk_id=e.souk))
    assert [row["kind"] for row in inbox] == ["Output", "Question"]
    assert inbox[0]["payload"]["text"] == "contact"
    assert [r["kind"] for r in value(call("souk_inbox", souk_id=e.souk))] == ["Thread"]
    # They read what's addressed to them, as the inbox shows it, and nothing else of the thread.
    assert (
        value(
            call("souk_read", token="warehouse-token", souk_id=e.souk, thread_id=thread)
        )
        == inbox
    )
    refused(
        call("souk_read", token="warehouse-token", souk_id=e.souk, thread_id="no-such")
    )
    value(
        call(
            "souk_answer",
            token="warehouse-token",
            souk_id=e.souk,
            question_id="outside-q",
            value="yes",
        )
    )


@pytest.mark.parametrize("env", ["dev", "production"])
def test_root_serves_the_onboarding_page(tmp_path, monkeypatch, env):
    monkeypatch.setenv("SOUK_ENV", env)
    store = Store(tmp_path / "api.sqlite")
    host = Host(
        store,
        Path(__file__).resolve().parents[2] / "templates",
        lambda e: ScriptedAgent([]),
    )
    server = host.server()
    thread = Thread(target=server.serve_forever)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        with urlopen(origin + "/", timeout=5) as response:
            page = response.read().decode()
            assert response.headers["Content-Type"].startswith("text/html")
        assert f"curl -fsSL {origin}/install | sh" in page
        with urlopen(origin + "/install", timeout=5) as response:
            script = response.read().decode()
        assert script.startswith("#!/bin/sh") and "{{" not in script
        assert f'"{origin}/api/agent/connector"' in script
        connector = Request(origin + "/api/agent/connector", data=b"{}", method="POST")
        with urlopen(connector, timeout=5) as response:
            served = json.loads(response.read())["source"]
        assert served == (Path(__file__).parents[2] / "connector/souk.py").read_text()
        assert ("<code>000000</code>" in page) == (env == "dev")
        assert ("Use made-up data only" in page) == (env == "dev")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        host.close()
        store.db.close()


def test_members_send_file_bytes_not_references_into_the_log(service):
    host, e, call, request = service
    call(
        "souk_send",
        souk_id=e.souk,
        text="see attached",
        files=[{"message_id": 1, "file_index": 0}],
    )
    assert not any(x["kind"] == "Message" for x in e.store.events(e.souk))


def test_invites_carry_one_canonical_identity(service):
    host, e, call, request = service
    value(
        call(
            "souk_invite",
            souk_id=e.souk,
            email_or_person="Guest@Example.com",
            roles=["buyer"],
        )
    )
    e.store.db.execute(
        "INSERT INTO persons (id, email) VALUES (?, ?)",
        ("later-id", "later@example.com"),
    )
    # Without a join request, a person ID resolves to nothing: anyone sharing a thread sees IDs,
    # and their own program would otherwise be told the email behind one.
    with pytest.raises(Exception, match="person ID in a join request"):
        value(
            call(
                "souk_invite",
                souk_id=e.souk,
                email_or_person="later-id",
                roles=["buyer"],
            )
        )
    invitees = {
        x["payload"]["invitee"] for x in e.store.events(e.souk) if x["kind"] == "Invite"
    }
    assert invitees == {"guest@example.com"}
    # Another spelling of someone already invited stops here, before any program posts a
    # bond, and answers like any invite, so it can't be used to learn who's in a Souk.
    before = len(e.store.events(e.souk))
    assert value(
        call(
            "souk_invite",
            souk_id=e.souk,
            email_or_person=" guest@example.com ",
            roles=["buyer"],
        )
    )["received"]
    assert len(e.store.events(e.souk)) == before


def test_reference_serves_the_program_module(service):
    host, e, call, request = service
    reference = value(call("souk_reference"))
    # The module a program imports, so a creator writes against what actually runs.
    assert (
        reference["source"] == (Path(__file__).parents[1] / "souk_sdk.py").read_text()
    )


def test_bad_image_refused_before_message_is_logged(service):
    from io import BytesIO

    Image = pytest.importorskip("PIL.Image")
    host, e, _, _ = service
    buffer = BytesIO()
    Image.new("RGB", (2, 2), "red").save(buffer, format="PNG")
    data = buffer.getvalue()

    def logged():
        return list(e.store.events(e.souk))

    def png(data):
        encoded = base64.b64encode(data).decode()
        return [dict(filename="seal.png", mime_type="image/png", data_base64=encoded)]

    before = logged()
    for invalid in (data[:40], data[:55], b"not an image"):
        with pytest.raises(ValueError, match="image cannot be decoded"):
            host.call(
                "buyer",
                "souk_send",
                dict(souk_id=e.souk, text="inspect", files=png(invalid)),
            )
        assert logged() == before
    host.call(
        "buyer",
        "souk_send",
        dict(souk_id=e.souk, text="help", kind="help", files=png(data)),
    )
    assert any(
        r["kind"] == "Message" and r["payload"]["files"]
        for r in e.store.events(e.souk)[len(before) :]
    )


def test_a_send_with_a_kinds_fields_names_them_and_says_where_they_go(tmp_path):
    host = plain(Store(tmp_path / "api.sqlite"))
    id = host.call("creator", "souk_create", ORDERS)["souk_id"]
    with pytest.raises(ValueError, match="unsupported: question") as refused:
        host.call("creator", "souk_send", {"souk_id": id, "question": "H100?"})
    assert "JSON string in text" in str(refused.value)


def test_a_program_without_before_tool_is_told_so_without_a_traceback(tmp_path):
    host = plain(Store(tmp_path / "api.sqlite"))
    bundle = {
        "souk.py": 'from souk import *\nROLES = ("member",)\n'
        "def on_event(e, s):\n    return []\n",
        "guide.md": "A test.",
    }
    with pytest.raises(ValueError, match="must define before_tool") as refused:
        host.call("creator", "souk_create", {"bundle": bundle})
    assert "must define before_tool(c, s)" in str(refused.value)
    assert "Traceback" not in str(refused.value)


def test_answering_a_question_that_does_not_exist_says_where_cards_are(tmp_path):
    host = plain(Store(tmp_path / "api.sqlite"))
    id = host.call("creator", "souk_create", ORDERS)["souk_id"]
    with pytest.raises(ValueError, match="souk_inbox lists your open cards"):
        host.call(
            "creator",
            "souk_answer",
            {"souk_id": id, "question_id": "qry_1", "value": "1"},
        )


def test_a_files_bytes_dont_come_back_on_every_read(service):
    host, e, call, request = service
    thread = e.open_thread(["buyer"])
    data = base64.b64encode(b"a report").decode()
    value(
        call(
            "souk_send",
            souk_id=e.souk,
            text="see attached",
            thread_id=thread,
            files=[dict(filename="r.txt", mime_type="text/plain", data_base64=data)],
        )
    )
    rows = value(call("souk_inbox", souk_id=e.souk))
    assert "r.txt" in json.dumps(rows) and data not in json.dumps(rows)


def test_asking_for_help_inside_a_thread_reaches_the_help_agent(service):
    host, e, call, request = service
    thread = e.open_thread(["buyer"])
    value(call("souk_send", souk_id=e.souk, text="how?", thread_id=thread, kind="help"))
    rows = value(call("souk_inbox", souk_id=e.souk))
    assert any(
        r["kind"] == "Thread" and r["payload"].get("title") == "Help" for r in rows
    )


def test_file_media_type_is_checked_before_logging(service):
    host, e, call, _ = service
    before = len(host.store.events(e.souk))
    reply = call(
        "souk_send",
        souk_id=e.souk,
        text="report",
        files=[
            dict(filename="r.txt", mime_type="text/plain\nforged", data_base64="YQ==")
        ],
    )
    refused(reply)
    assert len(host.store.events(e.souk)) == before


def test_an_inbox_since_a_seq_skips_what_was_read_and_wait_uses_it(
    service, monkeypatch
):
    import importlib.util

    host, e, call, request = service
    share = "x" * 60_000
    value(call("souk_send", souk_id=e.souk, text=share))
    rows = value(call("souk_inbox", souk_id=e.souk))
    seq = max(r["seq"] for r in rows if "seq" in r)
    later = value(call("souk_inbox", souk_id=e.souk, since=seq))
    assert later["seq"] >= seq and share not in json.dumps(later["rows"])
    # A reply already read doesn't come back, and seq is the Souk's latest event.
    e.log("Output", dict(text="Read once.", recipients=["buyer"]))
    first = value(call("souk_inbox", souk_id=e.souk, since=later["seq"]))
    e.log("Output", dict(text="To someone else.", recipients=["warehouse"]))
    again = value(call("souk_inbox", souk_id=e.souk, since=first["seq"]))
    assert "Read once." in json.dumps(first["rows"])
    # Under load the host's own reply to the send can land between the two reads.
    assert "Read once." not in json.dumps(again["rows"])
    assert "To someone else." not in json.dumps(again["rows"])
    assert first["seq"] < again["seq"] <= e.store.events(e.souk)[-1]["seq"]
    # The connector's wait reads only what came after, and wakes on a reply.
    path = Path(__file__).resolve().parents[2] / "connector/souk.py"
    spec = importlib.util.spec_from_file_location("souk_cli_since", path)
    connector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(connector)
    fetched = []

    def api(path, args):
        status, body = request(args, path=path)
        assert status == 200, body
        fetched.append(json.dumps(body))
        return body

    def sleep(seconds):
        e.log("Output", dict(text="Received.", recipients=["buyer"]))

    monkeypatch.setattr(connector, "api", api)
    monkeypatch.setattr(connector.time, "sleep", sleep)
    connector.LAST_INBOX[e.souk] = connector.seen(rows)
    waited = connector.wait(e.souk, 5)
    assert waited["changed"]
    assert "Received." in [r["payload"].get("text") for r in waited["updates"]]
    assert not any(share in body for body in fetched)
