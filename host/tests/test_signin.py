"""Email proof, expiry, revocation and program admission."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from auth import Auth, AuthError
from helpers import ORDERS, SAMPLE_BUNDLE, lab, managed_host, serve_host
from mail import FileSender
from sandbox import Sandbox
from store import Store

pytestmark = pytest.mark.usefixtures("fake_chain_creation")

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def signed_host(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    with managed_host(
        tmp_path,
        ROOT / "templates",
        environment="dev",
        sender=FileSender(tmp_path / "notices"),
    ) as host:
        host.orders = host.engines[
            host.call("fixture-creator", "souk_create", ORDERS)["souk_id"]
        ]
        host.auth.add_invite(host.orders, "buyer@example.com", ["buyer"])
        yield host


def invited(host, email):
    return host.store.db.execute(
        "SELECT * FROM invites WHERE email=?", (email,)
    ).fetchall()


def signin(host, email):
    challenge = host.auth.request(email)
    return host.auth.verify(challenge["challenge_id"], "000000")


def test_email_proof_and_revocation(signed_host):
    host = signed_host
    challenge = host.auth.request(" Buyer@Example.com ")["challenge_id"]
    with pytest.raises(AuthError):
        host.auth.verify(challenge, "111111")
    result = host.auth.verify(challenge, "000000")
    assert host.auth.authorize(result["token"])["person"] == result["person"]
    with pytest.raises(AuthError):
        host.auth.verify(challenge, "000000")
    again = signin(host, "buyer@example.com")
    assert again["person"] == result["person"]
    assert host.call(result["person"], "souk_list", {})[0]["roles"] == ["buyer"]
    host.auth.revoke_key(
        result["person"], result["token"].removeprefix("souk_").split(".")[0]
    )
    assert host.auth.authorize(result["token"]) is None
    host.store.rebuild()
    fresh = Auth(host.store, environment="dev")
    assert fresh.authorize(result["token"]) is None
    assert fresh.authorize(again["token"])["person"] == result["person"]
    assert again["token"].split(".")[1] not in " ".join(host.store.db.iterdump())
    outsider = signin(host, "uninvited@example.com")
    assert host.call(outsider["person"], "souk_list", {}) == []
    with pytest.raises(ValueError, match="allowed only on Dev/Staging"):
        Auth(host.store, environment="prod")


def test_test_code_and_mailed_code_both_sign_in_any_address(signed_host, tmp_path):
    host = signed_host
    auth = Auth(host.store, environment="dev", sender=FileSender(tmp_path / "mail"))
    challenge = auth.request("person@acme.co")["challenge_id"]
    payload = json.loads(next((tmp_path / "mail").glob("*.json")).read_text())
    assert payload["to"] == "person@acme.co" and payload["code"] != "000000"
    assert auth.verify(challenge, payload["code"])["token"]
    challenge = auth.request("other@acme.co")["challenge_id"]
    assert auth.verify(challenge, "000000")["token"]
    for email in ("a@example.org", "b@team.test", "c@box.localhost"):
        assert auth.verify(auth.request(email)["challenge_id"], "000000")["token"]


def test_local_mailbox(signed_host, tmp_path, monkeypatch):
    host = signed_host
    monkeypatch.delenv("SOUK_TEST_SIGNIN_CODE")
    auth = Auth(host.store, sender=FileSender(tmp_path / "mail"))
    challenge = auth.request("buyer@example.com")["challenge_id"]
    mail = next((tmp_path / "mail").glob("*.json"))
    payload = json.loads(mail.read_text())
    assert payload["to"] == "buyer@example.com" and payload["expires_in_seconds"] == 600
    assert mail.stat().st_mode & 0o777 == 0o600
    assert auth.verify(challenge, payload["code"])["token"]


@pytest.mark.parametrize("known", [False, True])
def test_program_admission(signed_host, known):
    host = signed_host
    e = host.orders
    inviter = signin(host, "buyer@example.com")["person"]
    host.call(inviter, "souk_accept", {"souk_id": e.souk})
    person = signin(host, "guest@example.com")["person"] if known else None
    for roles in (["warehouse"], ["buyer"]):  # a buyer cannot appoint a warehouse
        host.call(
            inviter,
            "souk_invite",
            dict(
                souk_id=e.souk,
                email_or_person="guest@example.com",
                roles=roles,
            ),
        )
    # With or without an account, the program learns nothing until they accept (#839).
    seen = len(host.store.events(e.souk))
    if not known:
        person = signin(host, "guest@example.com")["person"]
    assert len(e.rows("members")) == 2
    assert not any(person in json.dumps(x) for x in host.store.events(e.souk))
    assert len(host.store.events(e.souk)) == seen
    assert host.call(person, "souk_list", {}) == [
        dict(
            souk_id=e.souk,
            name="orders",
            label="orders",
            template=None,
            roles=["buyer"],
            invited=True,
        )
    ]
    # They can read what they'd join, and nothing inside it.
    assert "souk.py" in host.call(person, "souk_program", {"souk_id": e.souk})["bundle"]
    assert "## ROLES" in host.call(person, "souk_guide", {"souk_id": e.souk})
    with pytest.raises(PermissionError):
        host.call(person, "souk_inbox", {"souk_id": e.souk})
    assert host.call(person, "souk_accept", {"souk_id": e.souk})["roles"] == ["buyer"]
    assert e.rows("members")[person]["roles"] == ["buyer"]
    assert e.rows("members")[person]["referred_by"] == inviter
    assert (
        sum(
            x["kind"] == "Joined" and x["payload"]["member"]["person"] == person
            for x in host.store.events(e.souk)
        )
        == 1
    )
    notices = [
        json.loads(p.read_text()) for p in host.auth.sender.directory.glob("*.json")
    ]
    # Invites send no email (Xyn, 11-10); only the codes people asked for went out.
    assert all("code" in n for n in notices)
    assert e.replay() == host.store.view(e.souk)


def test_admission_fails_closed_and_creator(signed_host):
    from engine import Engine

    host = signed_host
    person = signin(host, "creator@example.com")["person"]
    e = Engine(
        host.store, "closed", sandbox=Sandbox(local_unconfined=True), auth=host.auth
    )
    source = 'ROLES = ("lead", "member")\ndef on_event(e, s): return []\n'
    e.install(source, created_by=person)
    host.engines.built[e.souk] = e
    assert e.rows("members")[person]["roles"] == ["lead", "member"]
    e.install(source, created_by="someone-else")
    assert "someone-else" not in e.rows("members")
    host.call(
        person,
        "souk_invite",
        dict(souk_id=e.souk, email_or_person="guest@example.com", roles=["member"]),
    )
    assert not invited(host, "guest@example.com")
    assert "admitted nobody" in str(e.inbox(person))
    e.install(
        "from souk import Invite, admit\n"
        + source.replace(
            "return []",
            "return [admit(e.invitee, e.roles)] if isinstance(e, Invite) else []",
        )
    )
    with pytest.raises(ValueError, match="roles must be among"):
        host.call(
            person,
            "souk_invite",
            dict(
                souk_id=e.souk,
                email_or_person="guest@example.com",
                roles=["undeclared"],
            ),
        )
    assert not invited(host, "guest@example.com")
    assert e.replay() == host.store.view(e.souk)


def test_a_program_chooses_the_creators_roles(signed_host):
    from engine import Engine

    host = signed_host
    person = signin(host, "creator@example.com")["person"]
    e = Engine(
        host.store, "chosen", sandbox=Sandbox(local_unconfined=True), auth=host.auth
    )
    source = (
        'ROLES = ("member", "observer")\nCREATOR_ROLES = ("member",)\n'
        "def on_event(e, s): return []\n"
    )
    e.install(source, created_by=person)
    assert e.rows("members")[person]["roles"] == ["member"]
    other = Engine(
        host.store, "unknown", sandbox=Sandbox(local_unconfined=True), auth=host.auth
    )
    with pytest.raises(ValueError, match="CREATOR_ROLES must be among ROLES"):
        other.install(source.replace('("member",)', '("king",)'), created_by=person)


def test_dining_bond_controls_admission(signed_host):
    from souk_sdk import Invite, Joined, Member

    host = signed_host
    e = host.engines[
        host.call("fixture-creator", "souk_create", lab("dining-matching"))["souk_id"]
    ]
    person = signin(host, "voucher@example.com")["person"]
    e.receive(Joined(Member(person, ("companion",)), souk=e.souk))
    e.receive(Invite(Member(person), "guest@example.com", ("companion",), souk=e.souk))
    assert not invited(host, "guest@example.com")
    e.guarded(
        None, "credits.grant", dict(member=person, amount=300), call_id="fund-vouch"
    )
    e.receive(Invite(Member(person), "guest@example.com", ("companion",), souk=e.souk))
    invite = invited(host, "guest@example.com")[0]
    assert json.loads(invite["roles"]) == ["companion"]
    # The voucher is the invitee's sponsor in the network part.
    assert invite["inviter"] == person
    guest = signin(host, "guest@example.com")["person"]
    host.call(guest, "souk_accept", {"souk_id": e.souk})
    assert e.rows("members")[guest]["roles"] == ["companion"]
    assert e.rows("members")[guest]["referred_by"] == person
    assert e.replay() == host.store.view(e.souk)


def test_stranger_cannot_lock_out_the_owner():
    now = [0]
    auth = Auth(
        Store(),
        sender=SimpleNamespace(send_code=lambda *args: None),
        clock=lambda: now[0],
    )
    owner = auth.request("buyer@acme.co")["challenge_id"]
    now[0] += 61
    stranger = auth.request("BUYER@acme.co")["challenge_id"]
    for _ in range(5):
        with pytest.raises(AuthError) as error:
            auth.verify(stranger, "wrong")
        assert error.value.status == 401
    with pytest.raises(AuthError):  # five wrong codes end a challenge
        auth.verify(stranger, "000000")
    assert auth.verify(owner, auth.challenges[owner][1])["token"]


def test_code_requests_are_limited(monkeypatch):
    import auth as auth_module

    now, mails = [0], []
    sender = SimpleNamespace(send_code=lambda to, *args: mails.append(to))
    auth = Auth(Store(), sender=sender, clock=lambda: now[0])
    for _ in range(5):
        auth.request("buyer@acme.co")
        now[0] += 61
    with pytest.raises(AuthError) as error:
        auth.request("buyer@acme.co")
    assert error.value.status == 429 and len(mails) == 5
    monkeypatch.setattr(auth_module, "CODES_PER_HOUR", 8)
    for i in range(3):
        auth.request(f"person{i}@acme.co")
    with pytest.raises(AuthError) as error:
        auth.request("another@acme.co")
    assert error.value.status == 429 and len(mails) == 8
    # Codes mailed to strangers never use up a member's: an outsider can't lock members out.
    auth.store.db.execute(
        "INSERT INTO persons (id, email) VALUES ('m', 'member@acme.co')"
    )
    auth.request("member@acme.co")
    assert mails[-1] == "member@acme.co"
    now[0] += 3600
    auth.request("buyer@acme.co")
    assert len(mails) == 10 and len(auth.mailed["strangers"]) == 1
    # Dev/Staging keep signing people in with 000000 without mailing past the limits.
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    dev = Auth(Store(), sender=sender, environment="dev", clock=lambda: now[0])
    dev.mailed["strangers"] = [(now[0], "buyer@acme.co")] * 5
    challenge = dev.request("buyer@acme.co")["challenge_id"]
    assert len(mails) == 10
    assert dev.verify(challenge, "000000")["token"]


def test_tokens_expire_and_logout_revokes(signed_host):
    host = signed_host
    now = [1000]
    host.auth.clock = lambda: now[0]
    first = signin(host, "buyer@example.com")
    second = signin(host, "buyer@example.com")
    assert host.call(host.auth.authorize(first["token"]), "souk_logout", {})
    assert host.auth.authorize(first["token"]) is None
    assert host.auth.authorize(second["token"])["person"] == second["person"]
    now[0] += 30 * 24 * 3600
    assert host.auth.authorize(second["token"]) is None


def test_signin_code_expires():
    now = [0]
    auth = Auth(
        Store(),
        sender=SimpleNamespace(send_code=lambda *args: None),
        clock=lambda: now[0],
    )
    challenge = auth.request("buyer@example.com")["challenge_id"]
    code = auth.challenges[challenge][1]
    now[0] = 601
    with pytest.raises(AuthError):
        auth.verify(challenge, code)
    auth.store.db.close()


def test_agent_signs_in_with_a_mailed_code(signed_host, tmp_path):
    import subprocess
    import sys

    try:
        ctx = serve_host(signed_host, ("127.0.0.1", 0))
        server = ctx.__enter__()
    except PermissionError:
        pytest.skip("socket binding forbidden")
    url = f"http://127.0.0.1:{server.server_port}"

    def login(*code, command="login"):
        args = [command, url, *code] if command == "login" else [command]
        result = subprocess.run(
            [sys.executable, str(ROOT / "connector/souk.py"), *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env={"SOUK_HOME": str(tmp_path / "home"), "PATH": ""},
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    try:
        assert login("person@acme.co")["code_sent"] == "person@acme.co"
        mails = signed_host.auth.sender.directory.glob("*.json")
        code = next(
            m["code"]
            for m in map(json.loads, (p.read_text() for p in mails))
            if m["to"] == "person@acme.co"
        )
        assert login("person@acme.co", code)["signed_in"] == "person@acme.co"
        assert not (tmp_path / "home/pending.json").exists()
        token = json.loads((tmp_path / "home/credential.json").read_text())["token"]
        assert signed_host.auth.authorize(token)
        assert login(command="logout") == {"signed_out": True}
        assert signed_host.auth.authorize(token) is None
        assert not (tmp_path / "home/credential.json").exists()
    finally:
        ctx.__exit__(None, None, None)


def test_connector_keeps_the_token_off_redirects():
    import importlib.util
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    seen = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET

        def log_message(self, *args):
            pass

    try:
        target = HTTPServer(("127.0.0.1", 0), Target)
    except PermissionError:
        pytest.skip("socket binding forbidden")

    class Redirect(Target):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{target.server_port}/x")
            self.end_headers()

    origin = HTTPServer(("127.0.0.1", 0), Redirect)
    servers = [target, origin]
    for server in servers:
        Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location(
        "redirect_connector", ROOT / "connector/souk.py"
    )
    connector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(connector)
    try:
        with pytest.raises(connector.SoukError):
            connector.http(
                f"http://127.0.0.1:{origin.server_port}/api/souk_list",
                {},
                {"Authorization": "Bearer secret"},
            )
        assert seen == []
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def test_a_person_id_invite_works_for_someone_who_asked_to_join(signed_host):
    host = signed_host
    lead = signin(host, "lead@example.com")["person"]
    asker = signin(host, "asker@example.com")["person"]
    souk = host.call(lead, "souk_create", dict(bundle=SAMPLE_BUNDLE, listed=True))[
        "souk_id"
    ]
    invite = dict(souk_id=souk, email_or_person=asker, roles=["member"])
    with pytest.raises(ValueError, match="person ID in a join request"):
        host.call(lead, "souk_invite", invite)
    host.call(asker, "souk_join", dict(souk_id=souk, note="I'm on the team"))
    assert asker not in host.engines[souk].rows("members")
    assert host.call(lead, "souk_invite", invite)["received"]
    assert asker in host.engines[souk].rows("members")


def test_mail_relay_defaults_to_ses(monkeypatch):
    from mail import Sender

    for name, value in dict(
        SES_REGION="us-east-1",
        SES_SMTP_USERNAME="u",
        SES_SMTP_PASSWORD="p",
        SES_FROM="f",
    ).items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("SES_SMTP_HOST", raising=False)
    monkeypatch.delenv("SES_SMTP_PORT", raising=False)
    sender = Sender.from_env()
    assert (sender.host, sender.port) == ("email-smtp.us-east-1.amazonaws.com", 465)
    monkeypatch.setenv("SES_SMTP_HOST", "mail.example.test")
    monkeypatch.setenv("SES_SMTP_PORT", "2465")
    sender = Sender.from_env()
    assert (sender.host, sender.port) == ("mail.example.test", 2465)


def test_sealed_requests_reach_the_api_over_http(signed_host, tmp_path, monkeypatch):
    from sealing import SealingKey

    signed_host.sealing = SealingKey(bytes(range(32)))
    try:
        ctx = serve_host(signed_host, ("127.0.0.1", 0))
        server = ctx.__enter__()
    except PermissionError:
        pytest.skip("socket binding forbidden")
    url = f"http://127.0.0.1:{server.server_port}"
    spec = importlib.util.spec_from_file_location(
        "sealed_connector", ROOT / "connector/souk.py"
    )
    connector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(connector)
    monkeypatch.setattr(connector, "SEALED", {"127.0.0.1": signed_host.sealing.public})
    try:
        sent = connector.http(url + "/api/auth/code", {"email": "sealed@acme.co"})
        assert "challenge_id" in sent, sent
        token = signin(signed_host, "member@acme.co")["token"]
        monkeypatch.setenv("SOUK_URL", url)
        monkeypatch.setenv("SOUK_TOKEN", token)
        assert connector.call_tool("souk_list", {}) == signed_host.call(
            signed_host.auth.authorize(token), "souk_list", {}
        )
        monkeypatch.setenv("SOUK_TOKEN", "wrong")
        with pytest.raises(connector.SoukError, match="HTTP 401"):
            connector.call_tool("souk_list", {})
    finally:
        ctx.__exit__(None, None, None)
