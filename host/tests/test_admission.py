"""The host's admission to its own resources: creating a Souk and asking an Amin for help need
an invitation to the network, and the runs the host starts on one person's say-so are counted
by the day and share its slots. Inside a Souk the program alone decides who joins."""

import hashlib
import json
import sqlite3
from threading import Thread
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import auth as auth_module
import pytest
from auth import NETWORK_INVITES, RUN_SLOTS_PER_PERSON
from store import Store

DAY = 86400
# Admits whoever a member invites and whoever asks to join; "go" starts a run.
SOURCE = """from souk import *
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
def on_event(e, s):
    if isinstance(e, Invite):
        return [admit(e.invitee, e.roles)]
    if isinstance(e, JoinRequest):
        return [admit(e.requester, ("member",))]
    if isinstance(e, Message) and e.kind == "go":
        return [open_thread(members=[e.sender]), run("prompts/work.md", thread="new")]
    return []
"""
BUNDLE = {"souk.py": SOURCE, "guide.md": "A desk.", "prompts/work.md": "Work."}


@pytest.fixture
def host(tmp_path):
    from helpers import managed_host

    now = [1000 * DAY]
    with managed_host(
        tmp_path,
        sender=SimpleNamespace(send_code=lambda *args: None),
        environment="prod",
        concurrency=0,
        interval=3600,
        clock=lambda: now[0],
    ) as h:
        h.now = now
        # Someone with an account from before the host asked for an invitation.
        h.store.db.execute(
            "INSERT INTO persons (id, email) VALUES ('founder', 'f@acme.co')"
        )
        yield h


def signed(host, email):
    challenge = host.auth.request(email)["challenge_id"]
    return host.auth.verify(challenge, host.auth.challenges[challenge][1])["person"]


def created(host, person="founder", **args):
    return host.call(person, "souk_create", {"bundle": BUNDLE} | args)["souk_id"]


def inviter_of(host, person):
    return host.store.db.execute(
        "SELECT invited_by FROM persons WHERE id=?", (person,)
    )[0][0]


def link(host, person="founder", **args):
    return host.call(person, "souk_network_invite", args)["url"]


def go(host, person, souk):
    host.call(person, "souk_send", {"souk_id": souk, "text": "", "kind": "go"})


def invite(host, person, souk, email):
    args = {"souk_id": souk, "email_or_person": email, "roles": ["member"]}
    host.call(person, "souk_invite", args)


def ask_help(host, person, souk):
    host.call(person, "souk_send", {"souk_id": souk, "text": "how?", "kind": "help"})


def runs(host, souk):
    return list(host.engines[souk].rows("runs").values())


def told(host, souk, person):
    return [
        e["payload"]["text"]
        for e in host.store.events(souk)
        if e["kind"] == "Output" and person in e["payload"]["recipients"]
    ]


def test_a_stranger_signs_in_and_takes_part_but_creates_nothing_until_invited(host):
    stranger = signed(host, "s@else.co")
    assert host.call(stranger, "souk_whoami", {})["network_invited"] is False
    with pytest.raises(PermissionError, match="needs an invitation to this Souk host"):
        created(host, stranger)
    with pytest.raises(PermissionError, match="needs an invitation"):
        link(host, stranger)
    souk = created(host)
    invite(host, "founder", souk, "s@else.co")
    # The invitation alone lets nobody in: the person's own yes does.
    with pytest.raises(PermissionError):
        created(host, stranger)
    host.call(stranger, "souk_accept", {"souk_id": souk})
    go(host, stranger, souk)
    assert inviter_of(host, stranger) == "founder"
    assert created(host, stranger)


def test_a_network_link_lets_one_person_in_and_names_its_inviter(host):
    url = link(host)
    assert host.invite_preview(url)["souk_id"] is None
    first, second = signed(host, "a@else.co"), signed(host, "b@else.co")
    assert host.call(first, "souk_invite_accept", {"link": url})["joined"] is True
    assert inviter_of(host, first) == "founder" and created(host, first)
    with pytest.raises(PermissionError, match="isn't valid any more"):
        host.call(second, "souk_invite_accept", {"link": url})
    with pytest.raises(PermissionError):
        created(host, second)
    # Someone already in doesn't use a link up.
    other = link(host)
    assert (
        "wasn't used"
        in host.call(first, "souk_invite_accept", {"link": other})["answer"]
    )
    assert host.call(second, "souk_invite_accept", {"link": other})["joined"]
    # A link tied to an address lets nobody else in.
    tied = link(host, email="c@else.co")
    with pytest.raises(PermissionError, match="different email"):
        host.call(signed(host, "d@else.co"), "souk_invite_accept", {"link": tied})


def test_one_person_brings_in_a_few_by_link_and_an_unused_one_comes_back(host):
    urls = [link(host, days=1) for _ in range(NETWORK_INVITES)]
    assert host.call("founder", "souk_whoami", {})["network_invites_left"] == 0
    with pytest.raises(ValueError, match="have all been used or are still waiting"):
        link(host)
    host.call(signed(host, "a@else.co"), "souk_invite_accept", {"link": urls[0]})
    host.now[0] += 2 * DAY
    # The used one stays used; the four nobody took give their places back.
    assert (
        host.call("founder", "souk_whoami", {})["network_invites_left"]
        == NETWORK_INVITES - 1
    )
    with pytest.raises(PermissionError):
        host.call(signed(host, "b@else.co"), "souk_invite_accept", {"link": urls[1]})


def test_an_invitation_from_someone_nobody_invited_lets_nobody_in(host):
    souk = created(host, listed=True)
    first, second = signed(host, "a@else.co"), signed(host, "b@else.co")
    # Joining a listed Souk by asking is taking part, not an invitation.
    assert host.call(first, "souk_join", {"souk_id": souk})["admitted"] is True
    invite(host, first, souk, "b@else.co")
    host.call(second, "souk_accept", {"souk_id": souk})
    for person in (first, second):
        assert inviter_of(host, person) is None
        with pytest.raises(PermissionError):
            created(host, person)
        # A help question would start a run on the host's account, whatever the program says.
        ask_help(host, person, souk)
        assert any(
            "only for people invited" in text for text in told(host, souk, person)
        )
    assert runs(host, souk) == []
    # The Souk's own program still answers them.
    go(host, first, souk)
    assert len(runs(host, souk)) == 1


def test_each_account_an_invited_person_lets_in_names_them(host):
    attacker = signed(host, "a@else.co")
    host.call(attacker, "souk_invite_accept", {"link": link(host)})
    souk = created(host, attacker)
    invite(host, attacker, souk, "a2@else.co")
    second = signed(host, "a2@else.co")
    host.call(second, "souk_accept", {"souk_id": souk})
    assert inviter_of(host, second) == attacker and inviter_of(host, attacker) == (
        "founder"
    )


def test_an_operator_mints_the_first_links(host):
    host.operator_token_sha256 = hashlib.sha256(b"operator-token").hexdigest()
    server = host.server()
    Thread(target=server.serve_forever, daemon=True).start()

    def post(token):
        request = Request(
            f"http://127.0.0.1:{server.server_address[1]}/api/operator/network-invites",
            data=json.dumps({"count": 3}).encode(),
            headers={"Authorization": "Bearer " + token},
        )
        with urlopen(request) as response:
            return json.loads(response.read())

    try:
        with pytest.raises(HTTPError) as refused:
            post("x")
        assert refused.value.code == 401
        links = post("operator-token")
    finally:
        server.shutdown()
        server.server_close()
    assert len(links) == 3
    stranger = signed(host, "s@else.co")
    host.call(stranger, "souk_invite_accept", {"link": links[0]["url"]})
    assert inviter_of(host, stranger) == "operator" and created(host, stranger)


def test_accounts_from_before_keep_what_they_had(tmp_path):
    path = tmp_path / "old.sqlite"
    old = sqlite3.connect(path)
    old.execute(
        "CREATE TABLE persons (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE)"
    )
    old.execute("INSERT INTO persons VALUES ('old', 'old@acme.co')")
    old.commit()
    old.close()
    store = Store(path)
    assert auth_module.Auth(store, environment="prod").invited("old")
    store.db.close()


def test_journey_addresses_need_no_invitation_where_test_sign_in_is_on(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SOUK_TEST_SIGNIN_CODE", "1")
    store = Store(tmp_path / "host.sqlite")
    sender = SimpleNamespace(send_code=lambda *args: None)
    auth = auth_module.Auth(store, sender=sender, environment="dev")
    people = {}
    for email in ("journey@example.com", "real@else.co"):
        challenge = auth.request(email)["challenge_id"]
        people[email] = auth.verify(challenge, "000000")["person"]
    assert auth.invited(people["journey@example.com"])
    assert not auth.counted(people["journey@example.com"])
    assert not auth.invited(people["real@else.co"])
    store.db.close()


def test_runs_one_person_starts_alone_are_counted_by_the_day(host, monkeypatch):
    monkeypatch.setattr(auth_module, "RUNS_PER_DAY", 3)
    person = signed(host, "a@else.co")
    host.call(person, "souk_invite_accept", {"link": link(host)})
    souk = created(host, person)
    for _ in range(2):
        go(host, person, souk)
    # A help question counts too.
    ask_help(host, person, souk)
    assert len(runs(host, souk)) == 3
    go(host, person, souk)
    assert len(runs(host, souk)) == 3
    assert "resets at" in told(host, souk, person)[-1]
    # The program hears of it in the thread the run was for.
    refused = [e for e in host.store.events(souk) if e["kind"] == "RunInterrupted"]
    assert refused[-1]["thread"] and refused[-1]["payload"]["reason"] == "run budget"
    # Neither another Souk nor deleting this one gives the day back.
    while host.engines[souk].run_next(host.runners[souk]):
        pass
    host.call(person, "souk_delete", {"souk_id": souk})
    again = created(host, person)
    go(host, person, again)
    assert runs(host, again) == []
    host.now[0] += DAY
    go(host, person, again)
    assert len(runs(host, again)) == 1


def test_a_souk_people_share_is_its_programs_to_budget(host, monkeypatch):
    monkeypatch.setattr(auth_module, "RUNS_PER_DAY", 1)
    person, other = signed(host, "a@else.co"), signed(host, "b@else.co")
    for who in (person, other):
        host.call(who, "souk_invite_accept", {"link": link(host)})
    souk = created(host, person)
    invite(host, person, souk, "b@else.co")
    host.call(other, "souk_accept", {"souk_id": souk})
    for _ in range(3):
        go(host, person, souk)
    assert len(runs(host, souk)) == 3
    # A help question is still the asker's own: one a day here, then refused.
    for _ in range(2):
        ask_help(host, other, souk)
    assert len(runs(host, souk)) == 4
    assert "resets at" in told(host, souk, other)[-1]


def test_one_persons_own_runs_leave_slots_for_others(host):
    person, other = signed(host, "a@else.co"), signed(host, "b@else.co")
    for who in (person, other):
        host.call(who, "souk_invite_accept", {"link": link(host)})
    mine = [created(host, person) for _ in range(RUN_SLOTS_PER_PERSON + 1)]
    for souk in mine:
        go(host, person, souk)
    claimed = [host.engines[souk].claim_run() for souk in mine]
    assert [c is not None for c in claimed] == [True] * RUN_SLOTS_PER_PERSON + [False]
    # Someone else's run starts while the third waits.
    theirs = created(host, other)
    go(host, other, theirs)
    assert host.engines[theirs].claim_run() is not None
    # It starts once one of the first two ends.
    first = host.engines[mine[0]]
    first.finish_run(claimed[0][0] | {"state": "done"}, None, None, None, False)
    assert host.engines[mine[-1]].claim_run() is not None
