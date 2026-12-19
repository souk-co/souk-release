#!/usr/bin/env python3
"""Sandbox load: N Souks each start one Amin run that opens a sandbox, all at the same moment.

Each Souk runs PROGRAM below, the cheapest program whose run surely opens a sandbox: a member's
"probe" starts one run with only post and runtime.execute, whose prompt runs one command and
posts its output. Prints one JSON line per run, /api/health every 10 s, and a summary.
"""

import argparse
import json
import os
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

if __package__ in {None, ""}:
    from client import Journey, require
else:
    from .client import Journey, require

PROGRAM = '''"""Load probe: a member's "probe" opens a thread where the Amin runs one shell
command in its sandbox and posts the output. Nobody may revise it."""

from souk import Message, RunFinished, RunInterrupted, allow, deny, open_thread, post, run

ROLES = ("member",)
CREATOR_ROLES = ("member",)


def on_event(e, s):
    if isinstance(e, Message) and e.thread is None and e.text.strip() == "probe":
        return [
            open_thread(event=e, members=[e.sender]),
            run("prompts/probe.md", tools=["post", "runtime.execute"], thread="new"),
        ]
    if isinstance(e, RunFinished):
        return [post(e.thread, "probe-finished")]
    if isinstance(e, RunInterrupted):
        return [post(e.thread, "probe-interrupted: " + e.reason)]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        return deny("This load probe is never revised.")
    return allow()
'''
PROMPT = """Call the execute tool exactly once, with this command:

    date +%s.%N && uname -r

Then call post once, with text "probe: " followed by the command's output, unchanged.
Do nothing else.
"""
GUIDE = (
    "A load probe for the sandbox pool. Send `probe` and the Amin runs one command.\n"
)
BUNDLE = {"souk.py": PROGRAM, "prompts/probe.md": PROMPT, "guide.md": GUIDE}
HEALTH = (
    "commit",
    "started_at",
    "run_slots",
    "run_slots_free",
    "sandbox_pool_error",
    "ok",
)
TRIES = 6
# Reads and logins are safe to repeat; a write whose outcome is unknown is reconciled instead.
WRITES = {"souk_create", "send"}
lock = threading.Lock()


def emit(row):
    with lock:
        print(json.dumps(row), flush=True)


def fetch(url, body=None, headers=None, timeout=60):
    """One HTTP call, retried on connection errors: a proxy may drop TLS connections."""
    for _ in range(TRIES - 1):
        try:
            return once(url, body, headers, timeout)
        except (URLError, OSError, ssl.SSLError, HTTPException):
            time.sleep(2)
    return once(url, body, headers, timeout)


def once(url, body, headers, timeout):
    try:
        with urlopen(Request(url, body, headers or {}), timeout=timeout) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


class Probe(Journey):
    def download(self):
        status, body = fetch(self.url + "/api/agent/connector")
        require(status == 200, f"connector download: HTTP {status}")
        self.connector.write_bytes(body)

    def cli(self, who, *args, denied=False):
        env = dict(os.environ, SOUK_HOME=str(self.directory / who))
        for key in ("SOUK_TOKEN", "SOUK_URL"):
            env.pop(key, None)
        for _ in range(TRIES):
            result = subprocess.run(
                [sys.executable, str(self.connector), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=min(180, self.remaining()),
            )
            if result.returncode == 0:
                try:
                    value = json.loads(result.stdout)
                except ValueError:
                    value = result.stdout.strip()
                if not (isinstance(value, dict) and value.get("outcome") == "not_sent"):
                    return value
            elif result.returncode != 3 and args[0] in WRITES:
                raise AssertionError(f"{args[0]}: {result.stderr.strip()}")
            time.sleep(2)
        raise AssertionError(f"{args[0]} after {TRIES} tries: {result.stderr.strip()}")

    def create_probe(self):
        self.login("owner")
        made = self.cli(
            "owner",
            "souk_create",
            json.dumps({"bundle": BUNDLE, "name": "load probe", "listed": False}),
        )
        if made.get("outcome") == "unknown":
            # It may have landed: the owner's only Souk is it.
            made = self.cli("owner", "list")[0]
        self.souk = made["souk_id"]

    def delete(self):
        saved = json.loads((self.directory / "owner" / "credential.json").read_text())
        headers = {
            "Authorization": "Bearer " + saved["token"],
            "Content-Type": "application/json",
        }
        body = json.dumps({"souk_id": self.souk}).encode()
        while True:
            status, reply = fetch(self.url + "/api/dev/delete", body, headers)
            if status == 200 or b"active run" not in reply:
                return status
            time.sleep(min(10, self.remaining()))

    def probe(self, start):
        """Sends probe at start, then reads the inbox until the program says the run ended."""
        time.sleep(max(0, start - time.time()))
        sent = time.time()
        row = dict(souk=self.souk, sent=round(sent, 3), queued=None, command=None)
        try:
            reply = self.cli("owner", "send", self.souk, "probe")
            if reply.get("outcome") == "unknown":
                emit(dict(souk=self.souk, note="send outcome unknown; reading inbox"))
            while True:
                rows = self.cli("owner", "inbox", self.souk)
                for r in rows:
                    p = r.get("payload") or {}
                    if r["kind"] == "Thread" and p.get("amin_working_since"):
                        row["queued"] = row["queued"] or p["amin_working_since"]
                    text = p.get("text", "") if r["kind"] == "Output" else ""
                    if text.startswith("probe: "):
                        try:
                            row["command"] = float(text.split()[1])
                        except (IndexError, ValueError):
                            row["command_text"] = text[:200]
                    if text == "probe-finished" or text.startswith("probe-interrupted"):
                        row.update(
                            finished=r.get("at"),
                            outcome="finished" if text == "probe-finished" else text,
                        )
                        break
                else:
                    time.sleep(min(5, self.remaining()))
                    continue
                break
        except Exception as error:
            row.update(outcome="error", error=f"{type(error).__name__}: {error}"[:500])
        done = row.get("finished") or time.time()
        row["seconds"] = round(done - sent, 1)
        if row["command"]:
            row["send_to_command"] = round(row["command"] - sent, 1)
        emit(row)
        return row


def sample_health(url, stop, seen):
    while not stop.wait(0 if not seen else 10):
        try:
            status, body = fetch(url + "/api/health", timeout=30)
            health = json.loads(body)
            row = {k: health.get(k) for k in HEALTH} | {"http": status}
        except Exception as error:
            row = dict(error=f"{type(error).__name__}: {error}"[:300])
        row["t"] = round(time.time(), 1)
        seen.append(row)
        emit(dict(health=row))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("-n", type=int, default=20, help="Souks, one run each")
    parser.add_argument("--deadline", type=float, default=3600)
    parser.add_argument(
        "--linger", type=float, default=0, help="seconds of health after the runs"
    )
    parser.add_argument("--keep", action="store_true", help="keep the Souks")
    args = parser.parse_args(argv)
    url = args.url.rstrip("/")
    stop, health = threading.Event(), []
    sampler = threading.Thread(target=sample_health, args=(url, stop, health))
    sampler.start()
    with tempfile.TemporaryDirectory(prefix="souk-load-") as directory:
        probes = [Probe(url, f"{directory}/{i}", args.deadline) for i in range(args.n)]
        with ThreadPoolExecutor(max_workers=args.n) as pool:
            for p in probes:
                p.directory.mkdir()
            list(pool.map(lambda p: (p.download(), p.create_probe()), probes))
            emit(dict(created=[p.souk for p in probes]))
            start = time.time() + 2
            runs = list(pool.map(lambda p: p.probe(start), probes))
        if not args.keep:
            for p in probes:
                p.delete_all()
    linger = time.time() + args.linger
    while time.time() < linger:
        time.sleep(5)
    stop.set()
    sampler.join()
    seconds = sorted(r["seconds"] for r in runs if r.get("outcome") == "finished")
    to_command = sorted(r["send_to_command"] for r in runs if "send_to_command" in r)
    outcomes = Counter(r.get("outcome") for r in runs)
    starts = sorted({h["started_at"] for h in health if h.get("started_at")})
    summary = dict(
        runs=len(runs),
        outcomes=outcomes,
        seconds_p50=statistics.median(seconds) if seconds else None,
        seconds_max=seconds[-1] if seconds else None,
        send_to_command_p50=statistics.median(to_command) if to_command else None,
        send_to_command_max=to_command[-1] if to_command else None,
        host_started_at=starts,
        host_restarted=len(starts) > 1,
        run_slots_seen=sorted({h["run_slots"] for h in health if "run_slots" in h}),
        pool_errors=sorted(
            {h["sandbox_pool_error"] for h in health if h.get("sandbox_pool_error")}
        ),
        health_failures=sum(1 for h in health if "error" in h or not h.get("ok")),
    )
    emit(dict(summary=summary))
    return int(outcomes.get("finished", 0) != len(runs) or len(starts) > 1)


if __name__ == "__main__":
    sys.exit(main())
