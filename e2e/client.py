"""Shared connector transport and the participants' own wallets for journeys."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class Journey:
    def __init__(self, url, directory, deadline=3600):
        self.url = url.rstrip("/")
        self.directory = Path(directory)
        self.end = time.monotonic() + deadline
        self.people = {}
        self.members = []
        self.souk = None
        self.souks = []
        self.finished = []
        self.waits = []
        self.responses = {}
        self.last_amin = "No post or question observed"
        self.observed = set()
        self.poll_inboxes = None
        self.connector = self.directory / "souk.py"

    def setup(self, template, program=None, **roles):
        if self.souk:
            # The previous case passed and its owner's sign-in is about to be replaced. Its Souk
            # goes at the end: deleting waits for a run no member waits for (its last report).
            self.finished.append((self.souk, self.owner_token()))
        self.members = ["owner", *(who for who, role in roles.items() if role)]
        self.observed.clear()
        self.last_amin = "No post or question observed"
        for who in ("owner", *roles):
            self.login(who)
        self.create(template, program)
        if template == "dining-matching":
            self.send(
                "owner",
                dict(member=self.people["owner"]["person"], amount=2000),
                kind="grant",
            )
        if template in {"recursive-souk", "souk-souk"}:
            # Released programs may name a member "work", or lead and member and an expert.
            named = self.member_role()
            old = (
                dict(member=named, drive="drive")
                if named
                else dict(member="lead,member", drive="expert")
            )
            roles = {who: old.get(role, role) for who, role in roles.items()}
        if template in {"recursive-souk", "souk-souk"} and self.invites_are_staked():
            # Each invite there locks the inviter's INVITE_BOND (10 credits); the owner, who
            # decides while nobody holds credits, approves the grant that covers them.
            self.owner_grant(10 * sum(1 for role in roles.values() if role))
        for who, role in roles.items():
            if role:
                self.invite(who, role)

    def member_role(self):
        """The role this Souk's program gives a member beside "drive": "member", or "work" in
        a released one; None for one that names lead, member and expert."""
        program = self.cli("owner", "souk_program", json.dumps({"souk_id": self.souk}))
        source = program["bundle"]["souk.py"]
        return next(
            (r for r in ("member", "work") if f'"{r}", "drive"' in source), None
        )

    def invites_are_staked(self):
        """Whether this Souk's program takes a stake for an invite; a released one may not."""
        program = self.cli("owner", "souk_program", json.dumps({"souk_id": self.souk}))
        return "INVITE_BOND" in program["bundle"]["souk.py"]

    def owner_grant(self, amount):
        self.send("owner", dict(amount=amount), kind="grant")
        owner = self.people["owner"]["person"]

        def granted():
            for r in self.inbox("owner"):
                if (
                    r["kind"] == "Question"
                    and r["thread"] is None
                    and owner not in r["payload"]["answers"]
                ):
                    self.answer("owner", r["payload"], "approve")
            return any(
                r["kind"] == "Credits" and r["payload"]["balance"] == amount
                for r in self.inbox("owner")
            )

        self.wait(granted, "the owner's grant for invite bonds")

    def visible(self, who, thread):
        rows = list(self.inbox(who))
        # Anyone else reads at most what's addressed to them, which the inbox already has.
        if thread in self.threads(who):
            rows += self.cli(who, "read", self.souk, thread)
        return json.dumps(rows)

    def remaining(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("journey deadline exceeded")
        return left

    def download(self):
        with urlopen(self.url + "/api/agent/connector", timeout=self.remaining()) as r:
            self.connector.write_bytes(r.read())

    def cli(self, who, *args, denied=False):
        env = dict(os.environ, SOUK_HOME=str(self.directory / who))
        for key in ("SOUK_TOKEN", "SOUK_URL"):
            env.pop(key, None)
        for attempt in range(4):
            result = subprocess.run(
                [sys.executable, str(self.connector), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=self.remaining(),
            )
            if result.returncode == 3 and attempt < 3:
                print(
                    f"resending {who} {args[0]}: {result.stderr.strip()}",
                    file=sys.stderr,
                )
                time.sleep(2)
                continue
            if denied:
                require(
                    result.returncode == 1 and "HTTP 403" in result.stderr,
                    "non-member read was not rejected with 403",
                )
                return None
            require(result.returncode == 0, result.stderr)
            try:
                value = json.loads(result.stdout)
            except ValueError:
                value = result.stdout.strip()
            outcome = value.get("outcome") if isinstance(value, dict) else None
            if outcome != "not_sent" or attempt == 3:
                break
            print(f"resending {who} {args[0]}: {value['error']}", file=sys.stderr)
            time.sleep(2)
        require(
            outcome not in {"unknown", "not_sent"},
            f"write outcome {outcome} ({value.get('error') if outcome else None})",
        )
        return value

    def login(self, who):
        email = f"journey-{uuid4().hex}-{who}@example.com"
        person = self.cli(who, "login", self.url, email, "000000")["person"]
        self.people[who] = dict(person=person, email=email)
        return person

    def create(self, template, program=None):
        # A template the host offers (published, or a preview's folder) is created by name;
        # otherwise from its folder in templates/ or a sibling souk-templates checkout.
        folder = ROOT / "templates" / template
        if not folder.is_dir():
            lab_root = Path(
                os.environ.get("SOUK_TEMPLATES_DIR", ROOT.parent / "souk-templates")
            )
            folder = lab_root / template
        if program is None and template not in {
            t["template"] for t in self.cli("owner", "templates")
        }:
            require(
                folder.is_dir(),
                f"{template} is no template here and {folder} is missing",
            )
            program = str(folder)
        source = (
            ("--program", program, "--name", template)
            if program
            else ("--template", template)
        )
        self.souk = self.cli("owner", "create", *source)["souk_id"]
        self.souks.append(self.souk)

    def owner_token(self):
        saved = json.loads((self.directory / "owner" / "credential.json").read_text())
        return saved["token"]

    def delete_all(self):
        """Removes every Souk this journey created, each as the owner who created it."""
        for souk, token in [*self.finished, (self.souk, self.owner_token())]:
            self.delete(souk, token)

    def delete(self, souk, token):
        """Removes a Souk its owner created, from Dev or Staging, once no run in it is active."""
        request = dict(
            data=json.dumps({"souk_id": souk}).encode(),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        while True:
            try:
                with urlopen(
                    Request(self.url + "/api/dev/delete", **request),
                    timeout=self.remaining(),
                ):
                    return
            except HTTPError as error:
                if b"active run" not in error.read():
                    raise
            time.sleep(min(10, self.remaining()))

    def listed(self, who="owner"):
        return next(
            (
                s
                for s in self.cli(who, "list")
                if s["souk_id"] == self.souk and not s.get("invited")
            ),
            None,
        )

    def accept(self, who):
        """An invitation waits in the invitee's souk_list until they accept it."""
        self.wait(
            lambda: any(
                s["souk_id"] == self.souk and s.get("invited")
                for s in self.cli(who, "list")
            ),
            f"invitation of {who}",
        )
        self.cli(who, "accept", self.souk)

    def invite(self, who, role):
        self.cli("owner", "invite", self.souk, self.people[who]["email"], role)
        # Where credit holders decide an invite (the Recursive Souk's `drive`), the owner,
        # holding every credit at setup, approves its card.
        for r in self.inbox("owner"):
            q = r["payload"]
            if (
                r["kind"] == "Question"
                and r["thread"] is None
                and "approve" in q["options"]
                and json.loads(q["prompt"]).get("tool") == "credits.bond"
            ):
                self.answer("owner", q, "approve")
        self.accept(who)
        self.wait(lambda: self.listed(who), f"admission of {who}")

    def send(self, who, text, thread=None, kind="message", files=()):
        args = dict(text=text if isinstance(text, str) else json.dumps(text), kind=kind)
        if files:
            args["files"] = list(files)
        if thread:
            args["thread_id"] = thread
        return self.cli(who, "send", self.souk, json.dumps(args))

    def inbox(self, who):
        if self.poll_inboxes is None:
            return self.cli(who, "inbox", self.souk)
        if who not in self.poll_inboxes:
            self.poll_inboxes[who] = self.cli(who, "inbox", self.souk)
        return self.poll_inboxes[who]

    def respond(self, thread, people=None):
        for who in people if people is not None else self.responses:
            person = self.people[who]["person"]
            for row in self.inbox(who):
                if row["thread"] != thread or row["kind"] != "Question":
                    continue
                q = row["payload"]
                if (
                    person not in q["members"]
                    or person in q["answers"]
                    or q["expired"]
                    or (q["until"] is not None and q["until"] <= time.time())
                ):
                    continue
                response = self.responses[who]
                value = response["value"]
                if not q["free_text"] and value not in q["options"]:
                    continue
                if response.get("files"):
                    self.send(who, value, thread, files=response["files"])
                self.answer(who, q, value)

    def observe(self, thread):
        for who in self.members:
            for row in self.inbox(who):
                if row["thread"] != thread or row["kind"] not in {"Output", "Question"}:
                    continue
                payload = row["payload"]
                key = (row["kind"], row.get("seq", payload.get("id")))
                if key not in self.observed:
                    self.observed.add(key)
                    self.last_amin = payload.get("text", payload.get("prompt", ""))

    def wait(self, read, description, thread=None, respond=True):
        start = time.monotonic()
        try:
            while True:
                self.poll_inboxes = {}
                try:
                    if thread:
                        self.observe(thread)
                    value = read()
                    if value:
                        # In the result, so a slow journey says which wait was slow.
                        self.waits.append(
                            [description, round(time.monotonic() - start, 1)]
                        )
                        return value
                    if thread and respond:
                        self.respond(thread, None if respond is True else respond)
                finally:
                    self.poll_inboxes = None
                time.sleep(min(0.2, self.remaining()))
        except (TimeoutError, subprocess.TimeoutExpired) as error:
            raise TimeoutError(
                f"deadline waiting for {description}; latest Amin post/ask: {self.last_amin}"
            ) from error

    def threads(self, who):
        return list(
            dict.fromkeys(r["thread"] for r in self.inbox(who) if r["kind"] == "Thread")
        )

    def thread(self, who, before=()):
        return self.wait(
            lambda: next((t for t in self.threads(who) if t not in before), None),
            "new participant-visible thread",
        )

    def question(self, who, thread=None):
        return self.wait(
            lambda: next(
                (
                    r["payload"]
                    for r in self.inbox(who)
                    if r["kind"] == "Question"
                    and (thread is None or r["thread"] == thread)
                ),
                None,
            ),
            "question card",
            thread=thread,
            # Others keep answering the Amin while `who` waits for its own card.
            respond=tuple(p for p in self.responses if p != who) or False,
        )

    def answer(self, who, q, value):
        self.cli(who, "answer", self.souk, q["id"], json.dumps(value))

    def approve(self, who, q):
        """Approve card q, unless others' answers already decided it since the inbox was read:
        by its short ID, a closed card is no longer found among the open ones."""
        try:
            self.answer(who, q, "approve")
        except AssertionError as error:
            if not any(
                x in str(error) for x in ("question expired", "no such question")
            ):
                raise

    def private(self, who, others, thread=None):
        marker = "private-" + uuid4().hex
        self.send(who, marker, thread)
        require(marker in json.dumps(self.inbox(who)), "sender cannot see own message")
        for other in others:
            require(
                marker not in json.dumps(self.inbox(other)),
                f"private message leaked to {other}",
            )
        return marker

    def week(self):
        rows = [
            r
            for r in self.inbox("owner")
            if r["kind"] == "Thread"
            and r["payload"].get("title", "").startswith("Week of ")
        ]
        require(
            rows,
            "connector does not expose the newly opened weekly thread or pool title",
        )
        return rows[-1]["thread"], rows[-1]["payload"]["title"]

    def credits(self, who):
        row = next(
            (r["payload"] for r in self.inbox(who) if r["kind"] == "Credits"), None
        )
        require(row is not None, f"{who} has no Credits row")
        return row

    def receipts(self, who, thread, tools):
        return [
            r["payload"]
            for r in self.cli(who, "read", self.souk, thread)
            if r["kind"] == "Receipt" and r["payload"]["tool"] in tools
        ]

    def dev(self, path, body, token=None):
        # The test chain's relay and faucet need no Souk sign-in; the clock needs the operator's.
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        request = Request(
            self.url + "/api/dev/" + path, json.dumps(body).encode(), headers
        )
        with urlopen(request, timeout=self.remaining()) as r:
            return json.load(r)

    def rpc(self, _who, method, *params):
        result = self.dev(
            "chain", dict(jsonrpc="2.0", id=1, method=method, params=params)
        )
        require("error" not in result, f"{method}: {result.get('error')}")
        return result["result"]

    def wallet(self, who):
        """A wallet of the participant's own, funded on the test chain and linked as the
        template's guide says: kind "wallet" with its signature of the program's text."""
        account = Account.create()
        self.people[who]["account"] = account
        self.people[who]["wallet"] = account.address
        self.dev("faucet", dict(address=account.address))
        text = f"Link this wallet to {self.people[who]['person']} in Souk {self.souk}"
        signature = account.sign_message(encode_defunct(text=text)).signature.hex()
        self.send(
            who,
            dict(signature="0x" + signature.removeprefix("0x")),
            kind="wallet",
        )
        self.wait(
            lambda: any(
                account.address in r["payload"].get("text", "")
                for r in self.inbox(who)
                if r["kind"] == "Output"
            ),
            f"{who}'s wallet link",
        )
        return account.address

    def chain(self, name):
        deployments = [
            r["payload"] for r in self.inbox("owner") if r["kind"] == "ChainDeployed"
        ]
        bound = next((d for d in deployments if d["contract"] == name), None)
        require(bound is not None, f"owner has no ChainDeployed row for {name}")
        require(
            bound["chain_id"] == int(self.rpc("owner", "eth_chainId"), 16),
            "wrong chain",
        )
        rpc = SimpleNamespace(
            call=lambda method, *params: self.rpc("owner", method, *params)
        )
        import importlib

        Contract = importlib.import_module("souk_chain.contracts").Contract

        return Contract(rpc, name, bound["address"]), Contract(
            rpc, "TestUSD", bound["token"]
        )

    def tx(self, who, name, method, *args):
        """Call one contract the way a guide's `cast send` does: integers, 0x addresses,
        0x bytes32 or text:<s> for keccak(s)."""
        main = next(
            (
                r["payload"]["contract"]
                for r in self.inbox("owner")
                if r["kind"] == "ChainDeployed"
            ),
            None,
        )
        require(main is not None, "owner has no ChainDeployed row")
        contract, token = self.chain(main)
        contract = token if name == "TestUSD" else contract
        item = next(
            (
                x
                for x in contract.artifact["abi"]
                if x.get("name") == method and len(x["inputs"]) == len(args)
            ),
            None,
        )
        require(
            item is not None,
            f"{name} has no ABI method {method} with {len(args)} inputs",
        )
        values = [
            keccak(text=v[5:])
            if t == "bytes32" and isinstance(v, str) and v.startswith("text:")
            else bytes.fromhex(v[2:])
            if t == "bytes32"
            else to_checksum_address(v)
            if t == "address"
            else int(v)
            for t, v in ((x["type"], a) for x, a in zip(item["inputs"], args))
        ]
        receipt = self.transact(who, contract, method, *values)
        return dict(
            tx_hash=receipt["transactionHash"],
            status="success",
            events=contract.events(receipt["logs"]),
        )

    def transact(self, who, contract, method, *args):
        return self.sign(
            who, to_checksum_address(contract.address), contract.data(method, *args)
        )

    def sign(self, who, to, data, value=0):
        """A legacy transaction from who's wallet; to=None deploys data."""
        account = self.people[who]["account"]
        call = dict(data=data, **({"to": to} if to else {}))
        tx = dict(
            call,
            value=value,
            chainId=int(self.rpc(who, "eth_chainId"), 16),
            nonce=int(
                self.rpc(who, "eth_getTransactionCount", account.address, "pending"), 16
            ),
            gasPrice=int(self.rpc(who, "eth_gasPrice"), 16),
        )
        estimate = dict(call, value=hex(value), **{"from": account.address})
        tx["gas"] = int(self.rpc(who, "eth_estimateGas", estimate), 16) * 12 // 10
        signed = account.sign_transaction(tx)
        tx_hash = self.rpc(
            who, "eth_sendRawTransaction", "0x" + signed.raw_transaction.hex()
        )
        receipt = self.wait(
            lambda: self.rpc(who, "eth_getTransactionReceipt", tx_hash),
            "transaction receipt",
        )
        require(int(receipt["status"], 16) == 1, f"{data[:10]} reverted")
        return receipt

    def clock(self, seconds):
        """Moves the host's clock and the test chain's forward, for every Souk on the host."""
        return self.dev(
            "clock", dict(advance=seconds), os.environ["SOUK_EVAL_CLOCK_TOKEN"]
        )
