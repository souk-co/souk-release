"""Grows the gVisor sandbox pool while runs queue, by starting a stopped replica of a sandbox CVM
or, with none stopped, replicating it; stops a replica once it has held no sandbox for a while. A
stopped replica bills for its disk and keeps the sandbox image. The host alone is the floor. A GCE
instance in the pool (config "gce") is started and stopped like a replica, through the proxy's GCE
routes, and is never created or deleted."""

import asyncio
import functools
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from eth_account import Account
from eth_utils.crypto import keccak
from gvisor_sandbox import LABEL, GVisorSandboxProvider, fetch_json
from sealing import dstack

PINNED = ("slots", "app_id", "gateway", "compose_hash", "os_image_hash")
# Phala is listed once, at startup, and otherwise asked only to start a replica, or rarely to create
# or delete one: readiness is probed at the gateway and a replica powers itself off. A start waits
# SETTLE_SECONDS after a poweroff, and as long again after each refusal while the stop has not
# landed; a new replica's instance id, known only after its first boot, is polled every POLL_SECONDS.
# A failed tick waits BACKOFF_SECONDS, doubling up to BACKOFF_MAX_SECONDS. A start refused because
# Phala has the replica running is probed for ADOPT_SECONDS, about twice a stopped replica's boot.
SETTLE_SECONDS, POLL_SECONDS, STOP_CHECK_SECONDS = 30, 30, 120
ADOPT_SECONDS = 120
BACKOFF_SECONDS, BACKOFF_MAX_SECONDS = 60, 900
# A GCE instance that failed is not started again for GATE_RETRY_SECONDS; its stop is retried every
# BACKOFF_SECONDS. Its stop took 137 s on 22 Nov, so it is checked after twice STOP_CHECK_SECONDS.
GATE_RETRY_SECONDS = 900
POWEROFF = (
    'dstack-util notify-host -e shutdown.progress -d "powering off"'
    " && systemd-run --on-active=5 systemctl poweroff"
)


@functools.cache
def caller() -> tuple[Any, list[str]]:
    """The host's dstack key for the Phala proxy, and its signature chain to the KMS root."""
    key = dstack("v1/GetKey", {"domain": "souk/phala-proxy", "algorithm": "secp256k1"})
    chain = ["0x" + link.removeprefix("0x").lower() for link in key["signature_chain"]]
    return Account.from_key(bytes.fromhex(key["key"].removeprefix("0x"))), chain


def phala(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    """One Phala Cloud API call, made by the proxy that holds the key (deploy/phala-control-proxy),
    which checks this host's signature and allows only the autoscaler's calls on sandbox replicas."""
    account, chain = caller()
    req = json.dumps(
        {"method": method, "path": path, "body": body, "ts": int(time.time())}
    )
    signed = account.unsafe_sign_hash(
        keccak(b"souk/phala-proxy/request/1\n" + req.encode())
    )
    request = urllib.request.Request(
        os.environ["SOUK_PHALA_CONTROL_PROXY_URL"],
        json.dumps(
            {"req": req, "sig": "0x" + bytes(signed.signature).hex(), "chain": chain}
        ).encode(),
        {"User-Agent": "souk-host", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        # A refusal or Phala error arrives as an HTTP error whose body says which.
        raise OSError(
            f"proxy {method} {path}: HTTP {error.code} {error.read()[:600]!r}"
        ) from error


class Autoscaler:
    """config: source (the stopped CVM replicated), prefix (its name and a dash, which every
    replica's name starts with), node, max, slots, idle_seconds, ready_seconds, and the
    app_id, gateway, compose_hash and os_image_hash each replica must verify against; and gce,
    name -> endpoint (slots, host and pins) for each GCE instance, which max does not count."""

    def __init__(self, provider: GVisorSandboxProvider, config: dict[str, Any]) -> None:
        self.provider, self.config = provider, config
        self.gce: dict[str, dict[str, Any]] = config.get("gce", {})
        provider.configured |= set(self.gce)
        # name -> {"id", "instance_id", "state": starting|ready|stopped|failed (or stray, a GCE
        # instance to stop), "idle_since", "stop_at" (a GCE instance's next stop),
        # "since" (its poweroff, which a start's refusal is timed from), "retry" (the next start)}
        self.cvms: dict[str, dict[str, Any]] = {}
        # A GCE instance is stopped at startup: running, it may hold a previous process's sandboxes.
        self.cvms.update(
            (name, {"id": name, "state": "stray", "since": 0, "retry": 0})
            for name in self.gce
        )
        # After a replica fails, the next create waits, so a bad pin doesn't bill in a loop.
        self.next_create: float = 0
        self.adopted = False
        # The last tick's failure, for the health route, and how many ticks in a row failed.
        self.error: str | None = None
        self.failures = 0
        # A frozen host's pool stands still while the new CVM's runs it (handover.py). With
        # handovers on, a host starts with it still: a standby's or a restarted frozen A's must not
        # act on the pool the serving CVM runs; serve.py lets it go once it knows which it is.
        self.paused = os.environ.get("SOUK_HANDOVER") == "on"
        if not os.environ.get("SOUK_PHALA_CONTROL_PROXY_URL"):
            raise RuntimeError("SOUK_SANDBOX_POOL needs SOUK_PHALA_CONTROL_PROXY_URL")
        threading.Thread(target=self._loop, name="souk-autoscaler", daemon=True).start()

    def endpoint(self, name: str) -> dict[str, Any]:
        """What a member verifies against: a GCE instance's own pins, or the pool's and a replica's
        instance id."""
        if name in self.gce:
            return dict(self.gce[name])
        return dict(
            {k: self.config[k] for k in PINNED},
            instance_id=self.cvms[name]["instance_id"],
        )

    def _loop(self) -> None:
        while True:
            time.sleep(5 if self.paused else self.step())

    def step(self) -> int:
        """One tick; the seconds until the next."""
        try:
            self.tick()
        except Exception as error:
            logging.error("souk_pool_cvm failed name=- error=%r", error)
            # A lost answer leaves the records unsure: Phala is listed again.
            self.adopted = False
            self.error, self.failures = repr(error)[:300], self.failures + 1
            return min(BACKOFF_SECONDS * 2 ** (self.failures - 1), BACKOFF_MAX_SECONDS)
        self.error, self.failures = None, 0
        return 5

    def event(self, kind: str, name: str, cvm_id: object, **extra: object) -> None:
        logging.info(
            "souk_pool_cvm %s name=%s id=%s t=%.1f%s",
            kind,
            name,
            cvm_id,
            time.time(),
            "".join(f" {k}={v}" for k, v in extra.items()),
        )

    def adopt(self) -> None:
        """A previous process's replicas, or one whose create answer was lost. A running one may
        hold that process's sandboxes, so it is verified and powered off; one still stopping is
        started once Phala has it stopped. Relisted after a failed tick, it also drops records of
        replicas Phala no longer has."""
        listing = phala("GET", "/cvms")
        live = set(self.gce) | {
            c["name"] for c in listing if c["status"] not in ("deleting", "deleted")
        }
        for name in set(self.cvms) - live:
            if name in self.provider.endpoints:
                self.provider.remove(name, gone=True)
            self.event("delete", name, self.cvms.pop(name)["id"], reason="gone")
        for c in listing:
            name, status = c["name"], c["status"]
            if (
                not name.startswith(self.config["prefix"])
                or status in ("deleting", "deleted")
                or name in self.cvms
            ):
                continue
            if len(self.cvms) - len(self.gce) >= self.config["max"]:
                self.delete(name, c["id"], reason="stray")
                continue
            since = 0 if status == "stopped" else time.time()
            self.cvms[name] = {
                "id": c["id"],
                "instance_id": c["instance_id"],
                "state": "stopped",
                "since": since,
                "retry": since and since + SETTLE_SECONDS,
            }
            if status in ("running", "starting"):
                self.cvms[name]["state"] = "starting"
                self.event("adopt", name, c["id"], status=status)
                threading.Thread(
                    target=self._ready, args=(name, True), daemon=True
                ).start()
        self.adopted = True

    def tick(self) -> None:
        if not self.adopted:
            self.adopt()
        counts, now = self.provider.counts(), time.time()
        for name, cvm in list(self.cvms.items()):
            if cvm["state"] in ("failed", "stray") and name in self.gce:
                if now >= cvm.get("stop_at", 0):
                    cvm["stop_at"] = now + BACKOFF_SECONDS
                    self.guarded(name, lambda: self.stop(name, reason=cvm["state"]))
            elif cvm["state"] == "failed":
                self.delete(name, cvm["id"], reason="failed")
            elif cvm["state"] == "ready":
                # Drain is scale-up's inverse: a replica that demand still needs counts as busy.
                needed = self.provider.demand > 0.7 * (
                    self.provider.capacity() - self.endpoint(name)["slots"]
                )
                if counts.get(name) or needed:
                    cvm["idle_since"] = now
                elif now - cvm["idle_since"] >= self.config[
                    "idle_seconds"
                ] and self.provider.drain(name):
                    self.event("drain", name, cvm["id"])
                    self.power_off(name)
        starting = [n for n, c in self.cvms.items() if c["state"] == "starting"]
        room = self.provider.capacity() + sum(
            self.endpoint(n)["slots"] for n in starting
        )
        if starting or now < self.next_create or self.provider.demand <= 0.7 * room:
            return
        # A GCE instance not yet due is passed over, so its failures never hold back a replica.
        stopped = [
            n
            for n, c in self.cvms.items()
            if c["state"] == "stopped" and not (n in self.gce and now < c["retry"])
        ]
        if stopped:
            # A stopped replica keeps the sandbox image: it is waited for rather than replaced.
            name = min(stopped, key=lambda n: self.cvms[n]["retry"])
            cvm = self.cvms[name]
            if now < cvm["retry"]:
                return
            try:
                if name in self.gce:
                    phala("POST", f"/gce/{name}/start")
                else:
                    phala("POST", f"/cvms/{cvm['id']}/start")
            except OSError as error:
                # The proxy starts only a stopped replica.
                refused = re.search(r"is ([\w-]+), not stopped", str(error))
                if not refused and name in self.gce:
                    self.gate_failed(name, error)
                    return
                if not refused:
                    raise
                if refused[1] in ("running", "starting") and name in self.gce:
                    # Started elsewhere: stopped first, as at startup.
                    cvm["state"] = "stray"
                    return
                if refused[1] in ("running", "starting"):
                    # A start whose answer was lost, or one made elsewhere; or a poweroff Phala
                    # has yet to see, which the gateway's silence tells apart.
                    cvm["state"] = "starting"
                    self.event("adopt", name, cvm["id"], status=refused[1])
                    threading.Thread(
                        target=self._ready, args=(name, False, True), daemon=True
                    ).start()
                    return
                self.unsettled(name)
                return
            kind = "start"
        elif len(self.cvms) - len(self.gce) < self.config["max"]:
            cvm = phala(
                "POST",
                f"/cvms/{self.config['source']}/replicas",
                {"node": self.config["node"]},
            )
            name = cvm["name"]
            if not name.startswith(self.config["prefix"]):
                raise RuntimeError(f"replica {name} ({cvm['id']}) lacks the prefix")
            self.cvms[name] = {"id": cvm["id"], "instance_id": cvm.get("instance_id")}
            kind = "create"
        else:
            return
        self.cvms[name]["state"] = "starting"
        self.event(
            kind, name, self.cvms[name]["id"], demand=self.provider.demand, room=room
        )
        threading.Thread(target=self._ready, args=(name,), daemon=True).start()

    def unsettled(self, name: str) -> None:
        """A start refused while the replica's poweroff hasn't landed: retried after
        SETTLE_SECONDS, and failed once ready_seconds have passed since the poweroff."""
        cvm, now = self.cvms[name], time.time()
        # A replica found stopped at startup is timed from its first refused start.
        cvm.update(
            state="stopped", retry=now + SETTLE_SECONDS, since=cvm["since"] or now
        )
        if now - cvm["since"] > self.config["ready_seconds"]:
            cvm["state"] = "failed"
        self.event("unsettled", name, cvm["id"], state=cvm["state"])

    def _ready(self, name: str, stray: bool = False, adopted: bool = False) -> None:
        """Ready means verified and holding the sandbox image, not just running. A started
        replica's gate has a new certificate, so it is verified like a new one."""
        cvm = self.cvms[name]
        try:
            wait = ADOPT_SECONDS if adopted else self.config["ready_seconds"]
            deadline = time.time() + wait
            while True:
                if time.time() > deadline:
                    if adopted:
                        # Silent at its gateway: Phala has yet to see its poweroff.
                        return self.unsettled(name)
                    raise TimeoutError("replica not ready in time")
                # A GCE instance has its own name and pins no instance id.
                known = name in self.gce or cvm["instance_id"]
                time.sleep(5 if known else POLL_SECONDS)
                if not known:
                    info = phala("GET", f"/cvms/{cvm['id']}")
                    cvm["instance_id"] = info["instance_id"]
                    continue
                endpoint = self.endpoint(name)
                try:
                    evidence = fetch_json(GVisorSandboxProvider.address(endpoint)[0])
                except (OSError, ValueError):
                    continue  # booting; the deadline bounds the wait
                break
            steps: dict[str, float] = {}
            asyncio.run(self.provider.connect(name, endpoint, evidence, steps))
            if stray:
                self.provider.add(name, dict(endpoint, draining=True))
                self.power_off(name, reason="stray")
                return
            swept = asyncio.run(self._sweep(name))
            cvm["idle_since"] = time.time()
            self.provider.add(name, endpoint)
            cvm["state"] = "ready"
            self.event(
                "ready",
                name,
                cvm["id"],
                instance=cvm.get("instance_id"),
                image_s=f"{steps['image']:.1f}",
                swept=swept,
            )
        except Exception as error:
            logging.error("souk_pool_cvm failed name=%s error=%r", name, error)
            if name in self.gce:
                cvm["retry"] = time.time() + GATE_RETRY_SECONDS
            else:
                self.next_create = time.time() + 300
            cvm["state"] = "failed"

    async def _sweep(self, name: str) -> int:
        """Sandbox networks a previous host process left on a replica: its containers died with
        the stop, but networks persist on disk."""
        flags = self.provider.flags[name]
        listing = await self.provider.checked(
            "network", "ls", "-q", "--filter", f"label={LABEL}=1", at=flags
        )
        networks = listing.decode().split()
        if networks:
            await self.provider.checked("network", "rm", *networks, at=flags)
        return len(networks)

    def power_off(self, name: str, **extra: object) -> None:
        """While its endpoint is still connected: the poweroff goes over that connection. Phala
        is not asked whether it stopped; the next start learns that. A GCE instance, whose guest
        has no VMM to notify, is stopped through the proxy."""
        cvm = self.cvms[name]
        if name in self.gce:
            self.provider.remove(name)
            self.guarded(name, lambda: self.stop(name, **extra))
            return
        ok = False
        try:
            asyncio.run(self._poweroff(name))
            ok = True
        finally:
            if not ok:
                cvm["state"] = "failed"
            self.provider.remove(name)
        self.stopped(name, **extra)

    def stop(self, name: str, **extra: object) -> None:
        """A GCE instance, stopped through the proxy."""
        phala("POST", f"/gce/{name}/stop")
        self.stopped(name, **extra)

    def guarded(self, name: str, call: Callable[[], object]) -> None:
        """A GCE call whose failure is the instance's alone: logged, the instance failed (so
        stopped again) and not started for GATE_RETRY_SECONDS, while replicas go on scaling."""
        try:
            call()
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            self.gate_failed(name, error)

    def gate_failed(self, name: str, error: Exception) -> None:
        logging.error("souk_pool_cvm failed name=%s error=%r", name, error)
        self.cvms[name].update(state="failed", retry=time.time() + GATE_RETRY_SECONDS)

    def stopped(self, name: str, **extra: object) -> None:
        now = time.time()
        cvm = self.cvms[name]
        # A failed GCE instance keeps its later retry.
        cvm.update(
            state="stopped",
            since=now,
            retry=max(cvm.get("retry", 0), now + SETTLE_SECONDS),
        )
        self.event("stop", name, cvm["id"], **extra)
        threading.Thread(target=self._check_stop, args=(name, now), daemon=True).start()

    def _check_stop(self, name: str, since: float) -> None:
        """A poweroff that didn't land would bill with nothing to notice it, so the replica's
        gateway is asked once, without Phala: still answering, it is failed and deleted. A GCE
        instance is asked of GCE: not stopped, it is failed and stopped again."""
        time.sleep(STOP_CHECK_SECONDS * (2 if name in self.gce else 1))
        cvm = self.cvms.get(name)
        if not cvm or cvm["state"] != "stopped" or cvm["since"] != since:
            return
        if name in self.gce:
            self.guarded(name, lambda: self._terminated(name))
            return
        try:
            fetch_json(GVisorSandboxProvider.address(self.endpoint(name))[0])
        except (OSError, ValueError):
            return
        cvm["state"] = "failed"
        self.event("unstopped", name, cvm["id"])

    def _terminated(self, name: str) -> None:
        status = phala("GET", f"/gce/{name}")["status"]
        if status != "stopped":
            raise RuntimeError(f"{name} is {status} after its stop")

    async def _poweroff(self, name: str) -> None:
        """The replica powers itself off, as Phala's graceful shutdown has its guest agent do: the
        VMM records a stop, not a crash, only after the guest's "powering off" notice. The delay
        lets this container exit before the VM goes down. Root, since the image's user is not."""
        await self.provider.checked(
            *(
                "run",
                "--rm",
                "--privileged",
                "--user=0",
                "--pid=host",
                "--network=none",
            ),
            *("--runtime=runc", "--entrypoint=nsenter", self.provider.images[name]),
            *("-t", "1", "-a", "--", "sh", "-c", POWEROFF),
            at=self.provider.flags[name],
        )

    def delete(self, name: str, cvm_id: object, **extra: object) -> None:
        # The proxy deletes only replicas too.
        if not name.startswith(self.config["prefix"]):
            raise RuntimeError(f"refusing to delete {name}")
        # A failure ends the tick; the loop backs off and retries.
        phala("DELETE", f"/cvms/{cvm_id}")
        self.cvms.pop(name, None)
        self.event("delete", name, cvm_id, **extra)
