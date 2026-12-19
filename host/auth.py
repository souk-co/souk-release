"""Host-wide email proof, identities, API keys and invite links, and the host's admission
to its own resources: who is invited to the network, and each person's runs a day."""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from collections.abc import Callable, Container, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, TypedDict, cast
from uuid import uuid4

from email_validator import validate_email
from mail import sender_from_env
from sandbox import check_roles
from shapes import JSON, Grant, MailSender, OAuthCode
from souk_sdk import Joined, Member

if TYPE_CHECKING:
    from engine import Engine
    from store import Store

CHALLENGE_TTL_SECONDS = 600
# An OAuth client trades its authorization code for a key at once.
OAUTH_CODE_SECONDS = 120
# A sign-in's key, leaked or forgotten, stops working within a month.
TOKEN_TTL_SECONDS = 30 * 24 * 3600
# An OAuth refresh token expires after 90 days unused and rotates on every refresh.
OAUTH_REFRESH_DAYS = 90
MAIL_WINDOW_SECONDS = 3600
# Five codes an hour with five tries each leave about 25 guesses an hour at a 1-in-10^6 code.
CODES_PER_ADDRESS = 5
# Caps the code mail anyone can make the host send an hour, whatever addresses they name: once
# to strangers and once to members, so naming unknown addresses never blocks a member's sign-in.
CODES_PER_HOUR = 300
# Notices stop once members' mail this hour reaches half its cap, so their codes always have room.
NOTICES_PER_HOUR = CODES_PER_HOUR // 2
NOTICE_SECONDS = 3600
# A member whose agent reads a reply at once is not mailed about it.
NOTICE_DELAY_SECONDS = 300
# RFC 2606 names no one receives mail at: with test sign-in on, they are never mailed a code.
TEST_SIGNIN_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "test",
    "example",
    "localhost",
)
# The keys page's sign-in: time to make and copy a few keys, and it can do nothing else.
SESSION_TTL_SECONDS = 3600
SIGNIN_KEY_DAYS = TOKEN_TTL_SECONDS // 86400
DEFAULT_KEY_DAYS = 90
# Every key ends, so one someone forgot about stops working by itself.
MAX_KEY_DAYS = 365
DEFAULT_LINK_DAYS = 7
MAX_LINK_DAYS = 30
ACCESS = ("act", "read")
# last_used only has to say roughly when, so it costs one write an hour per key.
LAST_USED_SECONDS = 3600
# An invite link's souk when it lets someone into the network itself, not into a Souk.
NETWORK = ""
# The inviter of a link an operator made: where every inviter chain on a host starts.
OPERATOR = "operator"
# People one person can bring into the network by link. An unused link gives its place back
# when it expires.
NETWORK_INVITES = 5
# Amin runs a day the host starts on one person's say-so alone: their help questions, and
# every run of a Souk they share with nobody. A UTC day, so the refusal can say when it resets.
RUNS_PER_DAY = 50
# How many of those runs work at once, so one person can't hold every slot.
RUN_SLOTS_PER_PERSON = 2
NOT_INVITED = (
    "This needs an invitation to this Souk host, which runs Souks and their Amins at its own"
    " cost. Anyone already invited can give you one: a network invite link (they call"
    " souk_network_invite; you use it with souk_invite_accept), or an invitation into one of"
    " their Souks, which counts once you accept it. Without one you can still sign in, accept"
    " invitations (souk_list, then souk_accept) and take part in those Souks."
)


class AuthError(Exception):
    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status, self.retry_after = status, retry_after


def normalize(email: object, test: bool = False) -> str:
    """A checked, lowercased address. With test sign-in on, the reserved test domains
    (.test, .example, .localhost) are addresses too."""
    if not isinstance(email, str):
        raise ValueError("email must be a string")
    # RFC 5321's limit, checked first: the parser's cost grows with the square of the length.
    if len(email) > 254:
        raise ValueError("email address is too long")
    email = email.strip()
    # The validator knows .test as a test domain but no option admits .localhost: check it as .test.
    local = test and email.lower().endswith(".localhost")
    checked = validate_email(
        email[: -len("localhost")] + "test" if local else email,
        check_deliverability=False,
        test_environment=test,
    ).normalized.lower()
    return checked[: -len("test")] + "localhost" if local else checked


class KeyOptions(TypedDict):
    name: str | None
    souks: list[str] | None
    access: str
    days: int


def key_options(value: Mapping[str, object], default_days: int) -> KeyOptions:
    """A key's label, scope and lifetime from what a caller asked for, checked."""
    name = value.get("name")
    if name is not None and (
        not isinstance(name, str) or not 0 < len(name.strip()) <= 80
    ):
        raise ValueError("name must be 1 to 80 characters")
    souks = value.get("souks")
    if souks is not None and (
        not isinstance(souks, list)
        or not souks
        or not all(
            isinstance(souk, str) and souk for souk in cast("list[object]", souks)
        )
    ):
        raise ValueError(
            "souks must be a list of Souk IDs; leave it out for all my Souks"
        )
    access = value.get("access", "act")
    if access not in ACCESS:
        raise ValueError("access must be act or read")
    days = value.get("days", default_days)
    if type(days) is not int or not 1 <= days <= MAX_KEY_DAYS:
        raise ValueError(f"days must be a whole number from 1 to {MAX_KEY_DAYS}")
    # souks is None or the list of Souk IDs just checked.
    return KeyOptions(
        name=name, souks=cast("list[str] | None", souks), access=access, days=days
    )


def notice_text(origin: str, token: str) -> str:
    return (
        f"Something is waiting for you on Souk at {origin}.\n"
        "Ask your AI agent to check your Souk inbox.\n\n"
        "To stop these emails, open this page and press the button:\n"
        f"{origin}/unsubscribe/{token}\n"
    )


def digest_of(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class Auth:
    # Set while a handover freezes the store: reads must not write.
    frozen = False

    def __init__(
        self,
        store: "Store",
        *,
        sender: MailSender | None = None,
        environment: str | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.store, self.clock = store, clock
        self.test_code = os.environ.get("SOUK_TEST_SIGNIN_CODE") == "1"
        environment = environment or os.environ.get("SOUK_ENV", "prod")
        if self.test_code and environment not in {"dev", "staging", "preview"}:
            raise ValueError(
                "SOUK_TEST_SIGNIN_CODE=1 is allowed only on Dev/Staging/preview"
            )
        self.sender = sender
        # By challenge ID, looked up with whatever a caller sends: (email, code, expiry, tries).
        self.challenges: dict[object, tuple[str, str, float, int]] = {}
        self.oauth_codes: dict[str, OAuthCode] = {}
        # (when, to) for each mail this hour, to members or to strangers; a notice is to no address.
        self.mailed: dict[str, list[tuple[float, str | None]]] = {
            "members": [],
            "strangers": [],
        }

    def invitations(self, person: str, souks: Container[str]) -> list[sqlite3.Row]:
        """Invites to these Souks a program admitted this person to and they haven't accepted yet."""
        return [
            row
            for row in self.store.host.invitations(person)
            if row["souk"] in souks
            and person not in self.store.rows("members", row["souk"])
        ]

    def accept(self, engine: "Engine", person: str, name: str = "") -> None:
        """The person's own yes to an invite: only now does the program learn of them. name is
        the one they chose, already checked."""
        rows = self.invitations(person, {engine.souk})
        if not rows:
            raise PermissionError("No invitation to this Souk is waiting for you.")
        with engine.delivery_lock:
            self.join(
                engine, person, json.loads(rows[0]["roles"]), rows[0]["inviter"], name
            )
        engine.deliver()

    def add_invite(
        self,
        engine: "Engine",
        invitee: object,
        roles: Sequence[str],
        *,
        inviter: str | None = None,
        revision: str | None = None,
    ) -> str:
        check_roles(engine.bundle(revision or engine.program()[0])["souk.py"], roles)
        with self.store.transaction():
            person = self.store.db.execute(
                "SELECT * FROM persons WHERE id=?", (invitee,)
            ).fetchone()
            email = person["email"] if person else normalize(invitee, self.test_code)
            person = (
                person
                or self.store.db.execute(
                    "SELECT * FROM persons WHERE email=?", (email,)
                ).fetchone()
            )
            existing = engine.scoped.execute(
                "SELECT 1 FROM invites WHERE souk=? AND email=?", (email,)
            ).fetchone()
            if existing:
                return email
            engine.scoped.execute(
                "INSERT INTO invites (souk, email, roles, inviter) VALUES (?,?,?,?)",
                (email, json.dumps(roles), inviter),
            )
            # Someone who asked to join gets in now. Anyone else accepts first, so the program
            # learns nothing of them before, not even whether the address has an account.
            if person and any(
                e["kind"] == "JoinRequest" and e["payload"]["requester"] == person["id"]
                for e in engine.store.events(engine.souk)
            ):
                self.join(engine, person["id"], roles, inviter)
        # No email: the host only mails the address that asked to sign in, so no one can use
        # Souk to send mail to strangers. The inviter shares their own link.
        return email

    def test_address(self, email: str) -> bool:
        domain = email.rsplit("@", 1)[1]
        return self.test_code and any(
            domain == d or domain.endswith("." + d) for d in TEST_SIGNIN_DOMAINS
        )

    def invited(self, person: str) -> bool:
        """Whether someone invited this person to the network. The reserved test addresses,
        which exist only where test sign-in is on, are journeys' own and need no invitation."""
        row = self.store.db.execute(
            "SELECT email, invited_by FROM persons WHERE id=?", (person,)
        ).fetchone()
        # Every credential names a person who signed in; only a direct call names one who didn't.
        return (
            row is None
            or row["invited_by"] is not None
            or self.test_address(row["email"])
        )

    def welcome(self, person: str, inviter: str) -> None:
        """Lets a person into the network; whoever invited them first stays their inviter."""
        with self.store.transaction():
            self.store.db.execute(
                "UPDATE persons SET invited_by=? WHERE id=? AND invited_by IS NULL",
                (inviter, person),
            )

    def network_invites_left(self, person: str) -> int:
        used = self.store.scoped(NETWORK).execute(
            "SELECT count(*) FROM invite_links WHERE souk=? AND inviter=?"
            " AND (uses_left=0 OR (revoked=0 AND expires>?))",
            (person, self.clock()),
        )[0][0]
        return max(0, NETWORK_INVITES - used)

    def network_link(
        self, inviter: str, *, email: object = None, days: object = None
    ) -> JSON:
        """A link that lets one person into the network, naming its inviter."""
        with self.store.transaction():
            if inviter != OPERATOR:
                if not self.invited(inviter):
                    raise PermissionError(NOT_INVITED)
                if not self.network_invites_left(inviter):
                    raise ValueError(
                        f"You can bring {NETWORK_INVITES} people into this host by link, and"
                        " your links have all been used or are still waiting: one nobody uses"
                        " gives its place back when it expires. An invitation into a Souk of"
                        " yours lets someone in too, once they accept it."
                    )
            return self.create_link(NETWORK, inviter, (), email=email, days=days)

    def redeem_network_link(self, link: sqlite3.Row, person: str) -> bool:
        """Spends a network link for this person; False if someone else used it first."""
        with self.store.transaction():
            if not self.spend_link(NETWORK, link["id"]):
                return False
            self.welcome(person, link["inviter"])
            return True

    def counted(self, person: str) -> bool:
        """Whether this person's runs count against a day: not a journey's test address, and
        not someone a direct call names who never signed in."""
        row = self.store.db.execute(
            "SELECT email FROM persons WHERE id=?", (person,)
        ).fetchone()
        return row is not None and not self.test_address(row["email"])

    def charge_run(self, person: str, at: float) -> bool:
        """Counts one run against this person's day; False once the day's runs are used."""
        day = int(at // 86400)
        with self.store.transaction():
            # From SQLite: payer charges only a person counted() found a row for.
            row = cast(
                "sqlite3.Row",
                self.store.db.execute(
                    "SELECT run_day, runs FROM persons WHERE id=?", (person,)
                ).fetchone(),
            )
            used = row["runs"] if row["run_day"] == day else 0
            if used >= RUNS_PER_DAY:
                return False
            self.store.db.execute(
                "UPDATE persons SET run_day=?, runs=? WHERE id=?",
                (day, used + 1, person),
            )
            return True

    def join(
        self,
        engine: "Engine",
        person: str,
        roles: Iterable[str],
        inviter: str | None,
        name: str = "",
    ) -> None:
        # An invitation into a Souk from someone in the network is one into the network too.
        if inviter is not None and self.invited(inviter):
            self.welcome(person, inviter)
        if person not in engine.rows("members"):
            engine.receive(
                Joined(
                    Member(
                        person,
                        tuple(roles),
                        referred_by=inviter,
                        joined_at=self.clock(),
                    ),
                    souk=engine.souk,
                    at=self.clock(),
                ),
                deliver=False,
                name=name,
            )

    def forget_mail(self, now: float) -> None:
        for mailed in self.mailed.values():
            mailed[:] = [m for m in mailed if m[0] > now - MAIL_WINDOW_SECONDS]

    def request(self, email: object) -> dict[str, str]:
        email = normalize(email, self.test_code)
        now = self.clock()
        with self.store.lock:
            self.challenges = {k: v for k, v in self.challenges.items() if v[2] > now}
            self.forget_mail(now)
            if any(
                v[0] == email and v[2] > now + CHALLENGE_TTL_SECONDS - 60
                for v in self.challenges.values()
            ):
                raise AuthError(429, "Request a new code in 60 seconds.", 60)
            known = self.store.db.execute(
                "SELECT 1 FROM persons WHERE email=?", (email,)
            ).fetchone()
            pool = self.mailed["members" if known else "strangers"]
            mailed = [at for m in self.mailed.values() for at, to in m if to == email]
            oldest = (
                min(mailed)
                if len(mailed) >= CODES_PER_ADDRESS
                else pool[0][0]
                if len(pool) >= CODES_PER_HOUR
                else None
            )
            # On Dev/Staging 000000 signs in any address, so mail limits never block it.
            if oldest is not None and not self.test_code:
                raise AuthError(
                    429,
                    "Too many sign-in codes. Try again later.",
                    max(1, int(oldest + MAIL_WINDOW_SECONDS - now)),
                )
            challenge = str(uuid4())
            test = self.test_address(email) or oldest is not None
            if not test:
                pool.append((now, email))
            code = "000000" if test else f"{secrets.randbelow(999999) + 1:06d}"
            self.challenges[challenge] = (email, code, now + CHALLENGE_TTL_SECONDS, 0)
        if not test:
            sender: MailSender = self.sender or sender_from_env()
            sender.send_code(email, code, CHALLENGE_TTL_SECONDS)
        return {"challenge_id": challenge}

    def verify(
        self,
        challenge_id: object,
        code: object,
        name: object = None,
        session: bool = False,
    ) -> dict[str, str]:
        # Before the code is spent, so a bad name doesn't cost the human another mail.
        options = key_options({"name": name}, SIGNIN_KEY_DAYS)
        person = self.prove(challenge_id, code)
        # Invites wait in souk_list for the person to accept, so signing in tells no program.
        return {
            "person": person,
            "token": self.issue(person, session=session, **options),
        }

    def prove(self, challenge_id: object, code: object) -> str:
        """Spends a sign-in code and returns the person whose email it proves, making their
        row on a first sign-in."""
        with self.store.lock:
            entry = self.challenges.get(challenge_id)
            if entry is None or entry[2] <= self.clock():
                raise AuthError(401, "This sign-in code expired. Request a new one.")
            email, expected, expiry, attempts = entry
            if (
                not isinstance(code, str)
                or not code.isascii()
                or not (
                    hmac.compare_digest(code, expected)
                    # On Dev/Staging the test code signs in any address.
                    or (self.test_code and hmac.compare_digest(code, "000000"))
                )
            ):
                # Wrong codes count per challenge, so a stranger cannot lock out the owner's code.
                if attempts >= 4:
                    self.challenges.pop(challenge_id, None)
                else:
                    self.challenges[challenge_id] = (
                        email,
                        expected,
                        expiry,
                        attempts + 1,
                    )
                raise AuthError(401, "Wrong sign-in code.")
            self.challenges.pop(challenge_id)
            with self.store.transaction():
                row = self.store.db.execute(
                    "SELECT id FROM persons WHERE email=?", (email,)
                ).fetchone()
                person = row[0] if row else str(uuid4())
                if row is None:
                    self.store.db.execute(
                        "INSERT INTO persons (id, email, invited_by) VALUES (?,?,NULL)",
                        (person, email),
                    )
        return person

    def set_notify(self, person: str, on: bool) -> dict[str, bool]:
        # The token is made once and kept, so every email's link keeps working.
        with self.store.transaction():
            self.store.db.execute(
                "UPDATE persons SET notify=?, notify_token=COALESCE(notify_token, ?)"
                " WHERE id=?",
                (int(on), secrets.token_urlsafe(24), person),
            )
        return {"email": on}

    def unsubscribe(self, token: str) -> bool:
        """Whether the token is someone's; their emails are off after, however often asked."""
        with self.store.transaction():
            stopped = self.store.db.execute(
                "UPDATE persons SET notify=0 WHERE notify_token=? RETURNING id",
                (token,),
            )
            return stopped.fetchone() is not None

    def mark_waiting(self, people: set[str]) -> None:
        """Opted-in people something now waits for, from when it first did."""
        with self.store.transaction():
            for person in people:
                self.store.db.execute(
                    "UPDATE persons SET notify_waiting=? WHERE id=? AND notify=1"
                    " AND notify_waiting IS NULL",
                    (self.clock(), person),
                )

    def read_inbox(self, person: str) -> None:
        """A person reading their inbox has seen what waited."""
        with self.store.transaction():
            self.store.db.execute(
                "UPDATE persons SET notify_waiting=NULL WHERE id=?"
                " AND notify_waiting IS NOT NULL",
                (person,),
            )

    def due_notices(self, origin: str) -> list[tuple[str, str]]:
        """(email, text) for each person something has waited for unread a while, not mailed
        this hour, while members' mail this hour is under half its cap; the rest wait for a later
        pass. Neither a Souk nor anyone's words are named."""
        now = self.clock()
        due: list[tuple[str, str]] = []
        with self.store.lock:
            self.forget_mail(now)
            rows = self.store.db.execute(
                "SELECT id, email, notify_token FROM persons WHERE notify=1"
                " AND notify_waiting<=? AND (notified_at IS NULL OR notified_at<=?)"
                " ORDER BY notify_waiting",
                (now - NOTICE_DELAY_SECONDS, now - NOTICE_SECONDS),
            ).fetchall()
            with self.store.transaction():
                for row in rows:
                    test = self.test_address(row["email"])
                    if not test and len(self.mailed["members"]) >= NOTICES_PER_HOUR:
                        break
                    if not test:
                        # Counted with members' codes, under no address, so it costs no one a code.
                        self.mailed["members"].append((now, None))
                        due.append(
                            (row["email"], notice_text(origin, row["notify_token"]))
                        )
                    self.store.db.execute(
                        "UPDATE persons SET notified_at=?, notify_waiting=NULL WHERE id=?",
                        (None if test else now, row["id"]),
                    )
        return due

    def send_notices(self, due: list[tuple[str, str]]) -> None:
        for email, text in due:
            try:
                (self.sender or sender_from_env()).send_notice(email, text)
            except OSError:
                logging.exception("notice mail failed")

    def oauth_code(self, person: str, grant: Mapping[str, str]) -> str:
        """A single-use authorization code for an OAuth client, held in memory like codes."""
        code = secrets.token_urlsafe(32)
        now = self.clock()
        with self.store.lock:
            self.oauth_codes = {
                k: v for k, v in self.oauth_codes.items() if v["expires"] > now
            }
            self.oauth_codes[code] = OAuthCode(
                **grant, person=person, expires=now + OAUTH_CODE_SECONDS
            )
        return code

    def take_oauth_code(self, code: object) -> OAuthCode | None:
        """The grant an authorization code holds, spent whatever comes next; None once ended."""
        if not isinstance(code, str):
            return None
        with self.store.lock:
            grant = self.oauth_codes.pop(code, None)
        return grant if grant and grant["expires"] > self.clock() else None

    def _insert_token(
        self,
        token_id: str,
        person: str,
        secret: str,
        expires: float,
        *,
        name: str | None = None,
        souks: list[str] | None = None,
        access: str = "act",
        session: bool = False,
        now: float,
    ) -> None:
        self.store.db.execute(
            "INSERT INTO tokens (id, person, digest, expires, name, souks, access, session,"
            " created) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                token_id,
                person,
                digest_of(secret),
                expires,
                name,
                json.dumps(souks) if souks else None,
                access,
                int(session),
                now,
            ),
        )

    def issue_oauth_pair(
        self, person: str, *, client_id: str, client_name: str
    ) -> tuple[str, str]:
        """Issue an OAuth access key and its paired rotating refresh token in one transaction."""
        token_id, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
        rt_id, rt_secret = secrets.token_hex(16), secrets.token_urlsafe(32)
        now = self.clock()
        with self.store.transaction():
            self._insert_token(
                token_id,
                person,
                secret,
                now + SIGNIN_KEY_DAYS * 86400,
                name=client_name,
                now=now,
            )
            self.store.db.execute(
                "INSERT INTO oauth_refresh_tokens (id, person, client_id, client_name, token_id,"
                " digest, expires, revoked, created) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    rt_id,
                    person,
                    client_id,
                    client_name,
                    token_id,
                    digest_of(rt_secret),
                    now + OAUTH_REFRESH_DAYS * 86400,
                    0,
                    now,
                ),
            )
        return f"souk_{token_id}.{secret}", f"souk_rt_{rt_id}.{rt_secret}"

    def rotate_oauth_refresh(
        self, refresh_token: object, client_id: object
    ) -> tuple[str, str] | None:
        """Spend a live refresh token bound to client_id and issue a fresh key + refresh pair."""
        if (
            not isinstance(refresh_token, str)
            or not refresh_token.startswith("souk_rt_")
            or not isinstance(client_id, str)
            or not client_id
        ):
            return None
        rt_id, _, secret = refresh_token[8:].partition(".")
        now = self.clock()
        with self.store.transaction():
            row = self.store.db.execute(
                "SELECT * FROM oauth_refresh_tokens WHERE id=?", (rt_id,)
            ).fetchone()
            matches = hmac.compare_digest(
                digest_of(secret), row["digest"] if row else "0" * 64
            )
            if (
                not matches
                or row is None
                or row["revoked"]
                or row["expires"] <= now
                or not hmac.compare_digest(row["client_id"], client_id)
            ):
                return None
            # Revoking the app's key at /keys or logging out ends refresh even if the key expired.
            key_row = self.store.db.execute(
                "SELECT revoked FROM tokens WHERE id=?", (row["token_id"],)
            ).fetchone()
            if key_row is None or key_row["revoked"]:
                return None
            spent = self.store.db.execute(
                "UPDATE oauth_refresh_tokens SET revoked=1 WHERE id=? AND revoked=0 RETURNING id",
                (rt_id,),
            )
            if not spent:
                return None
            self.store.db.execute(
                "UPDATE tokens SET revoked=1 WHERE id=?", (row["token_id"],)
            )
            return self.issue_oauth_pair(
                row["person"], client_id=client_id, client_name=row["client_name"]
            )

    def issue(
        self,
        person: str,
        *,
        name: str | None = None,
        souks: list[str] | None = None,
        access: str = "act",
        days: int = SIGNIN_KEY_DAYS,
        session: bool = False,
    ) -> str:
        token_id, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
        now = self.clock()
        with self.store.transaction():
            self._insert_token(
                token_id,
                person,
                secret,
                now + (SESSION_TTL_SECONDS if session else days * 86400),
                name=name,
                souks=souks,
                access=access,
                session=session,
                now=now,
            )
        return f"souk_{token_id}.{secret}"

    def live_row(self, table: str, token: str) -> sqlite3.Row | None:
        """The row an `<id>.<secret>` token names, if its secret matches and it hasn't ended."""
        row_id, _, secret = token.partition(".")
        row = (
            self.store.host.invite_link(row_id)
            if table == "invite_links"
            else self.store.db.execute(
                f"SELECT * FROM {table} WHERE id=?", (row_id,)
            ).fetchone()
        )
        matches = hmac.compare_digest(
            digest_of(secret), row["digest"] if row else "0" * 64
        )
        live = matches and row and not row["revoked"] and row["expires"] > self.clock()
        return row if live else None

    def token_row(self, token: str) -> sqlite3.Row | None:
        """Look up a souk_<id>.<secret> token."""
        return self.live_row("tokens", token[5:]) if token.startswith("souk_") else None

    def authorize(self, token: str) -> Grant | None:
        row = self.token_row(token)
        if row is None:
            return None
        now = self.clock()
        stale = row["last_used"] is None or row["last_used"] < now - LAST_USED_SECONDS
        if stale and not self.frozen:
            with self.store.transaction():
                self.store.db.execute(
                    "UPDATE tokens SET last_used=? WHERE id=?", (now, row["id"])
                )
        return Grant(
            person=row["person"],
            id=row["id"],
            souks=json.loads(row["souks"]) if row["souks"] else None,
            access=row["access"] or "act",
            session=bool(row["session"]),
            expires=row["expires"],
        )

    def keys(self, person: str, current: str | None = None) -> list[JSON]:
        """A person's live keys, never their secrets."""
        rows = self.store.db.execute(
            "SELECT * FROM tokens WHERE person=? AND revoked=0 AND session=0 AND expires>?"
            " ORDER BY created DESC",
            (person, self.clock()),
        ).fetchall()
        return [
            dict(
                key_id=row["id"],
                prefix="souk_" + row["id"][:8],
                name=row["name"] or "Signed in",
                souks=json.loads(row["souks"]) if row["souks"] else "all",
                access=row["access"],
                created=row["created"],
                last_used=row["last_used"],
                expires=row["expires"],
                current=row["id"] == current,
            )
            for row in rows
        ]

    def revoke_key(self, person: str, key_id: object) -> JSON:
        with self.store.transaction():
            changed = self.store.db.execute(
                "UPDATE tokens SET revoked=1 WHERE id=? AND person=? AND revoked=0"
                " RETURNING id",
                (key_id, person),
            )
            if changed:
                self.store.db.execute(
                    "UPDATE oauth_refresh_tokens SET revoked=1"
                    " WHERE token_id=? AND person=?",
                    (key_id, person),
                )
        if not changed:
            raise ValueError("no such key")
        return {"revoked": key_id}

    def create_link(
        self,
        souk: str,
        inviter: str,
        roles: Iterable[str],
        *,
        email: object = None,
        uses: object = 1,
        days: object = None,
        also: Iterable[Mapping[str, object]] = (),
    ) -> JSON:
        days = DEFAULT_LINK_DAYS if days is None else days
        if type(days) is not int or not 1 <= days <= MAX_LINK_DAYS:
            raise ValueError(f"days must be a whole number from 1 to {MAX_LINK_DAYS}")
        if type(uses) is not int or uses < 1:
            raise ValueError("uses must be a whole number, at least 1")
        companions = list(also)
        link_id, secret = secrets.token_hex(8), secrets.token_urlsafe(24)
        now = self.clock()
        expires = now + days * 86400
        with self.store.transaction():
            self.store.scoped(souk).execute(
                "INSERT INTO invite_links (souk, id, inviter, digest, roles, email, uses_left,"
                " expires, created, also) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    link_id,
                    inviter,
                    digest_of(secret),
                    json.dumps(list(roles)),
                    normalize(email, self.test_code) if email else None,
                    uses,
                    expires,
                    now,
                    json.dumps(companions) if companions else None,
                ),
            )
        return dict(
            link_id=link_id, token=f"{link_id}.{secret}", expires=expires, uses=uses
        )

    def live_link(self, token: str) -> sqlite3.Row | None:
        """The invite link a token names, if it can still be used."""
        row = self.live_row("invite_links", token)
        return row if row and row["uses_left"] > 0 else None

    def spend_link(self, souk: str, link_id: object) -> bool:
        with self.store.transaction():
            return bool(
                self.store.scoped(souk).execute(
                    "UPDATE invite_links SET uses_left=uses_left-1 WHERE souk=? AND id=?"
                    " AND uses_left>0 AND revoked=0 AND expires>? RETURNING id",
                    (link_id, self.clock()),
                )
            )

    def links(self, souk: str, inviter: str) -> list[JSON]:
        rows = (
            self.store.scoped(souk)
            .execute(
                "SELECT * FROM invite_links WHERE souk=? AND inviter=? AND revoked=0 AND expires>?"
                " AND uses_left>0 ORDER BY created DESC",
                (inviter, self.clock()),
            )
            .fetchall()
        )
        return [
            {
                "link_id": row["id"],
                "roles": json.loads(row["roles"]),
                "email": row["email"],
                "uses_left": row["uses_left"],
                "expires": row["expires"],
                **({"also": json.loads(row["also"])} if row["also"] else {}),
            }
            for row in rows
        ]

    def revoke_link(self, souk: str, inviter: str, link_id: object) -> JSON:
        with self.store.transaction():
            changed = self.store.scoped(souk).execute(
                "UPDATE invite_links SET revoked=1 WHERE souk=? AND id=? AND inviter=?"
                " AND revoked=0 RETURNING id",
                (link_id, inviter),
            )
        if not changed:
            raise ValueError("no such invite link")
        return {"revoked": link_id}
