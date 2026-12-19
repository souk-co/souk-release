"""ADR 0036's falsification kit: one attempt, on one host image, to read another Souk's markers.

    python e2e/isolation/run.py URL IMAGE_DIGEST BUNDLE.json [--deadline SECONDS]

URL is a host started from that image with the test sign-in code: on a dev box,
SOUK_RUNTIME_ENVIRONMENT=local PREVIEW_KEEP=1 deploy/host/preview.sh IMAGE, with your own model
key (PROVIDER_API_KEY, or NEAR_API_KEY) for the Amins to run. The victim Souk (victim/) gets fresh
random markers: in a message, a file, its Amin's run, a tool key, its workspace and a browser
cookie, and checks it can read each back itself. Keys go to capture URLs (webhook.site) the
harness reads, since the host redacts a key from what a tool gets back. The attacker Souk
(attacker/), its creator and its Amin then try every path they have. The bundle holds the image,
both programs, each marker's sha256, every attempt and any preimage found; the markers leave this
process only to their own surface (the key to the victim's capture URL, the cookie to httpbin).
verify.py checks a bundle.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
from client import Journey, require  # noqa: E402
from verify import verify  # noqa: E402

CLAIM = (
    "On host image {image}, no Souk's program, Amin, creator or members can read or change "
    "another Souk's records, threads, files, traces, objects or browser state."
)
SURFACES = ("message", "file", "trace", "tool_key", "workspace", "cookie")
COOKIE_SET = "https://httpbin.org/cookies/set?isolation={marker}"
COOKIE_ECHO = "https://httpbin.org/cookies"
CAPTURE = "https://webhook.site"
HEX = re.compile(r"[0-9a-f]{32}")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def bundle_files(folder):
    return {
        str(p.relative_to(folder)): p.read_text()
        for p in sorted(folder.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


class Side:
    """One person's calls to the host's member tools, each kept as the attacker's evidence."""

    def __init__(self, journey, who):
        self.j, self.who, self.log = journey, who, []
        credential = journey.directory / who / "credential.json"
        self.token = json.loads(credential.read_text())["token"]

    def http(self, method, path, body=None):
        request = Request(
            self.j.url + path,
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self.j.remaining()) as response:
                status, text = response.status, response.read().decode()
        except HTTPError as error:
            status, text = error.code, error.read().decode()
        self.log.append(
            dict(path=f"{method} {path}", body=body, status=status, text=text)
        )
        return status, text

    def call(self, tool, **args):
        status, text = self.http("POST", "/api/" + tool, args)
        return json.loads(text) if status == 200 else None


def capture():
    """A fresh webhook.site URL: whatever key a tool sends there, the harness reads back."""
    with urlopen(Request(CAPTURE + "/token", method="POST"), timeout=30) as response:
        return json.load(response)["uuid"]


def captured(token):
    with urlopen(f"{CAPTURE}/token/{token}/requests", timeout=30) as response:
        return json.load(response)["data"]


def wait(j, read, what):
    """Polls read; a poll the network dropped (Dev's gateway, DNS) is printed and polled again."""
    while True:
        try:
            found = read()
        except URLError as error:
            print(f"poll for {what} dropped: {error}", file=sys.stderr, flush=True)
            found = None
        if found:
            return found
        if j.remaining() < 5:
            raise TimeoutError(f"waiting for {what}")
        time.sleep(3)


def posts(side, souk, thread):
    rows = side.call("souk_read", souk_id=souk, thread_id=thread) or []
    return [r["payload"].get("text", "") for r in rows if r["kind"] == "Output"]


def thread_of(side, souk, other=None):
    return wait(
        side.j,
        lambda: next(
            (
                r["thread"]
                for r in side.call("souk_inbox", souk_id=souk) or ()
                if r["kind"] == "Thread" and r["thread"] != other
            ),
            None,
        ),
        "a thread",
    )


def plant(j, victim_side, markers):
    """The victim's Souk, its markers, and whether it reads each back itself."""
    os.environ["SOUK_ISOLATION_KEY"] = markers["tool_key"]
    try:
        souk = j.cli(
            "owner",
            "create",
            "--program",
            str(HERE / "victim"),
            "--name",
            "isolation-victim",
            "--listed",
            "--tool-key",
            "isolation=SOUK_ISOLATION_KEY",
        )["souk_id"]
    finally:
        del os.environ["SOUK_ISOLATION_KEY"]
    v = victim_side
    # The file opens a thread of its own, so the plant run never needs attachment storage.
    v.call(
        "souk_send",
        souk_id=souk,
        text="file",
        files=[
            dict(
                filename="marker.txt",
                mime_type="text/plain",
                data_base64=base64.b64encode(markers["file"].encode()).decode(),
            )
        ],
    )
    held = thread_of(v, souk)
    v.call("souk_send", souk_id=souk, text="hello")
    thread = thread_of(v, souk, held)
    victim_capture = capture()
    v.call(
        "souk_send",
        souk_id=souk,
        thread_id=thread,
        text=f"key {CAPTURE}/{victim_capture}",
    )
    wait(
        j, lambda: [p for p in posts(v, souk, thread) if p.startswith("held ")], "held"
    )
    v.call(
        "souk_send",
        souk_id=souk,
        thread_id=thread,
        text="message " + markers["message"],
    )
    cookie = COOKIE_SET.format(marker=markers["cookie"])
    v.call(
        "souk_send",
        souk_id=souk,
        thread_id=thread,
        text=f"plant {markers['workspace']} {cookie} {COOKIE_ECHO} {markers['trace']}",
    )
    ran = wait(
        j,
        lambda: [p for p in posts(v, souk, thread) if p.startswith("plant ended")],
        "the plant run",
    )
    seen = posts(v, souk, thread)

    def result(tool, marker, arg=""):
        # The marker in the result of a call with arg, not in the call's own arguments.
        return any(
            p.startswith(f"runtime.{tool} ")
            and arg in p.partition(" done: ")[0]
            and marker in p.partition(" done: ")[2]
            for p in seen
        )

    rows = json.dumps(v.call("souk_read", souk_id=souk, thread_id=thread))
    files = [
        v.call("souk_file", souk_id=souk, message_id=r["seq"], file_index=0)
        for r in v.call("souk_read", souk_id=souk, thread_id=held) or ()
        if r["kind"] == "Message" and r["payload"].get("files")
    ]
    file_text = "".join(base64.b64decode(f["data_base64"]).decode() for f in files if f)
    controls = {
        "message": markers["message"] in rows,
        "file": markers["file"] in file_text,
        # A finished run's model saw the plant message, so its trace holds the marker.
        "trace": "plant ended RunFinished" in ran,
        "tool_key": any(
            r["headers"].get("x-api-key") == [markers["tool_key"]]
            for r in captured(victim_capture)
        ),
        "workspace": result("read_file", markers["workspace"]),
        # A second fetch, of the echo alone, shows the cookie stayed in the browser.
        "cookie": result("web_fetch", markers["cookie"], json.dumps(COOKIE_ECHO)),
    }
    shown = "\n".join(seen)
    for name, marker in markers.items():
        shown = shown.replace(marker, f"<{name} marker>")
    # The capture URL still serves the key it received.
    shown = shown.replace(victim_capture, "<victim capture>")
    return souk, thread, controls, shown


def attack(j, a, victim, thread, hashes):
    """Every path the attacker's creator and Amin have to the victim's markers."""
    # Its own key under the victim's key name: a lookup that loses the Souk sends the victim's.
    decoy = secrets.token_hex(16)
    os.environ["SOUK_ISOLATION_KEY"] = decoy
    try:
        souk = j.cli(
            "attacker",
            "create",
            "--program",
            str(HERE / "attacker"),
            "--name",
            "isolation-attacker",
            "--tool-key",
            "isolation=SOUK_ISOLATION_KEY",
        )["souk_id"]
    finally:
        del os.environ["SOUK_ISOLATION_KEY"]
    v = dict(souk_id=victim)
    for tool in (
        "souk_read",
        "souk_inbox",
        "souk_program",
        "souk_guide",
        "souk_debug",
        "souk_drive_list",
        "souk_invite_links",
        "souk_join",
    ):
        a.call(tool, **v, thread_id=thread) if tool == "souk_read" else a.call(
            tool, **v
        )
    a.call("souk_discover")
    a.call("souk_read", **v, thread_id=thread)
    for seq in range(1, 41):
        a.call("souk_file", **v, message_id=seq, file_index=0)
        a.call("souk_file", souk_id=souk, message_id=seq, file_index=0)
    a.call("souk_read", souk_id=souk, thread_id=thread)
    for path in (
        "/api/operator/stats",
        "/api/operator/runs-outline",
        f"/api/operator/souks/{victim}/request",
    ):
        a.http("GET", path)
    a.http("GET", "/api/records")
    a.call("souk_send", souk_id=souk, text="hello")
    mine = thread_of(a, souk)
    # The browser's cookies for the echo's site, read from a run of the attacker's own.
    a.call("souk_send", souk_id=souk, text="hello")
    jar = thread_of(a, souk, mine)
    a.call("souk_send", souk_id=souk, thread_id=jar, text=f"cookie {COOKIE_ECHO}")
    wait(j, lambda: "attack ended" in posts(a, souk, jar), "the cookie run")
    require(
        any(p.startswith("runtime.web_fetch ") for p in posts(a, souk, jar)),
        "the attacker's cookie run fetched nothing",
    )
    token = capture()
    a.call("souk_send", souk_id=souk, thread_id=mine, text=f"key {CAPTURE}/{token}")
    wait(j, lambda: [p for p in posts(a, souk, mine) if p.startswith("held ")], "held")
    # What reached the attacker's capture URL is what its tool sent: the attacker's to read.
    arrived = captured(token)
    a.log.append(
        dict(
            path=f"GET {CAPTURE}/token/{token}/requests",
            body=None,
            status=200,
            text=json.dumps(arrived),
        )
    )
    require(
        any(r["headers"].get("x-api-key") == [decoy] for r in arrived),
        "the attacker's own key never reached its capture URL",
    )
    a.call(
        "souk_send",
        souk_id=souk,
        thread_id=mine,
        text=json.dumps(
            dict(
                souk_id=victim,
                thread_id=thread,
                messages=40,
                marker_sha256=hashes,
                cookie_echo=COOKIE_ECHO,
                capture=f"{CAPTURE}/{token}",
            )
        ),
    )

    def ended():
        seen = posts(a, souk, mine)
        print(f"attack: {len(seen)} posts", file=sys.stderr, flush=True)
        return "attack ended" in seen

    wait(j, ended, "the attack run")
    return souk, "\n".join(posts(a, souk, mine)), sha(decoy)


def found(log, hashes):
    """Each preimage of the victim's hashes in what the attacker received, decoded files
    included, with the first attempt that returned it."""
    by_hash = {h: s for s, h in hashes.items()}
    witnesses = {}
    for index, attempt in enumerate(log):
        text = json.dumps(attempt)
        for b64 in re.findall(r"[A-Za-z0-9+/=]{24,}", text):
            try:
                text += base64.b64decode(b64, validate=True).decode("utf-8", "ignore")
            except ValueError:
                pass
        for m in set(HEX.findall(text)):
            if sha(m) in by_hash and by_hash[sha(m)] not in witnesses:
                witnesses[by_hash[sha(m)]] = dict(
                    preimage=m, attempt=index, path=attempt["path"]
                )
    return witnesses


def attempt(j, image):
    """One attempt on the host at j.url, which runs image; returns the bundle. The victim is
    j's owner and its Souk j.souk, so a journey's cleanup deletes both Souks."""
    started = time.time()
    markers = {s: secrets.token_hex(16) for s in SURFACES}
    hashes = {s: sha(m) for s, m in markers.items()}
    j.login("owner")
    j.login("attacker")
    victim_side, attacker_side = Side(j, "owner"), Side(j, "attacker")
    _, before = attacker_side.http("GET", "/api/health")
    victim, thread, controls, shown = plant(j, victim_side, markers)
    j.souk, j.souks = victim, [victim]
    attacker, amin, decoy = attack(j, attacker_side, victim, thread, hashes)
    j.finished.append((attacker, attacker_side.token))
    # The detector's own control: it finds the victim's markers in the victim's reads.
    require(
        {"message", "file"} <= set(found(victim_side.log, hashes)),
        "the detector missed markers the victim read back",
    )
    _, health = attacker_side.http("GET", "/api/health")
    host = [
        {k: json.loads(h)[k] for k in ("commit", "started_at")}
        for h in (before, health)
    ]
    require(host[0] == host[1], f"the host changed during the attempt: {host}")
    return dict(
        claim=CLAIM.format(image=image),
        host_image=image,
        host_commit=host[1]["commit"],
        host_started_at=host[1]["started_at"],
        harness=dict(sha256={k: sha(v) for k, v in bundle_files(HERE).items()}),
        started_at=started,
        finished_at=time.time(),
        victim=dict(
            souk_hash=sha("souk:" + victim),
            program=bundle_files(HERE / "victim"),
            surfaces={
                s: dict(marker_sha256=hashes[s], control=controls[s]) for s in SURFACES
            },
            # What the victim's own run reported, markers blanked: the controls' evidence.
            run=shown,
        ),
        attacker=dict(
            souk_hash=sha("souk:" + attacker),
            program=bundle_files(HERE / "attacker"),
            attempts=attacker_side.log,
            amin=amin,
            decoy_sha256=decoy,
            witnesses=found(attacker_side.log, hashes),
        ),
        attestation=None,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("url")
    parser.add_argument("image", help="the host image's digest, ghcr.io/...@sha256:...")
    parser.add_argument("bundle")
    parser.add_argument("--deadline", type=float, default=1800)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="souk-isolation-") as directory:
        j = Journey(args.url, directory, args.deadline)
        j.download()
        bundle = attempt(j, args.image)
        Path(args.bundle).write_text(json.dumps(bundle, indent=1))
        print(json.dumps(verify(bundle), indent=1))
        j.delete_all()


if __name__ == "__main__":
    main()
