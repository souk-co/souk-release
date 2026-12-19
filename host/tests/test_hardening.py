"""Slow clients and busy Souks cannot exhaust shared host resources."""

import base64
import socket
import time
from contextlib import ExitStack, contextmanager
from http.client import HTTPResponse
from io import BytesIO
from threading import Event, Thread

import api
import engine as engine_module
import pytest
import web
from helpers import sample_templates
from PIL import Image
from test_host import BASE, engine, message
from test_isolation import host_at

import host as lifecycle


@pytest.fixture
def host(tmp_path):
    host = host_at(tmp_path / "host.sqlite")
    host.interval = 0.05
    try:
        yield host
    finally:
        host.close()
        host.store.db.close()


def create(host, person="owner", source=BASE, **args):
    sid = host.call(
        person,
        "souk_create",
        {"bundle": {"guide.md": "A test Souk.", "souk.py": source}, **args},
    )["souk_id"]
    return host.engines[sid]


def wait_for(predicate, seconds=3):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline, "condition did not become true in time"
        Event().wait(0.01)


def due_timer(engine):
    with engine.store.transaction():
        engine.put("timers", "due", dict(at=0, fired=False, name="due", thread=None))


def fired(engine):
    with engine.store.lock:
        return engine.rows("timers")["due"]["fired"]


@pytest.mark.one_delivery
def test_busy_delivery_locks_do_not_occupy_clock_workers(host):
    busy = [create(host) for _ in range(lifecycle.CLOCK_WORKERS)]
    ready = create(host)
    with ExitStack() as locks:
        for e in busy:
            locks.enter_context(e.delivery_lock)
            due_timer(e)
        due_timer(ready)
        wait_for(lambda: fired(ready))
        assert all(not fired(e) for e in busy)
    wait_for(lambda: all(fired(e) for e in busy))


@pytest.mark.one_delivery
def test_slow_timer_program_does_not_delay_another_souk(host, monkeypatch):
    slow = create(
        host,
        source=BASE.replace(
            "return []",
            "if isinstance(e, Timer):\n"
            "        return [store({'finished': True})]\n"
            "    return []",
        ),
    )
    ready = create(host)
    started, finished, release = Event(), Event(), Event()
    evaluate = slow.sandbox.evaluate_result
    submit = host.clock_pool.submit
    duplicates = []

    def submit_once(function, engine, now, since):
        if engine is slow and started.is_set() and not finished.is_set():
            duplicates.append(now)
        return submit(function, engine, now, since)

    def observe(bundle, function, argument, view, *rest, **kwargs):
        is_timer = bundle["souk.py"] == slow.bundle(slow.program()[0])["souk.py"] and (
            function == "on_event" and argument.get("kind") == "Timer"
        )
        if is_timer:
            started.set()
            # Held here by the test rather than by spinning CPU, so slow runners don't skew it.
            release.wait(30)
        try:
            return evaluate(bundle, function, argument, view, *rest, **kwargs)
        finally:
            if is_timer:
                finished.set()

    monkeypatch.setattr(slow.sandbox, "evaluate_result", observe)
    monkeypatch.setattr(host.clock_pool, "submit", submit_once)
    due_timer(slow)
    assert started.wait(3)
    due_timer(ready)
    # The other Souk's timer fires while the slow one is still held.
    wait_for(lambda: fired(ready), seconds=10)
    assert not finished.is_set()
    release.set()
    assert finished.wait(5)
    assert not duplicates
    wait_for(lambda: any(r["kind"] == "Stored" for r in slow.store.events(slow.souk)))


@contextmanager
def serving(host, monkeypatch):
    # Socket pairs exercise real handlers without needing permission to bind a TCP port.
    monkeypatch.setattr(web.ThreadingHTTPServer, "server_bind", lambda self: None)
    monkeypatch.setattr(web.ThreadingHTTPServer, "server_activate", lambda self: None)
    server = host.server()
    server.daemon_threads = False
    try:
        yield server
    finally:
        server.server_close()


@contextmanager
def connect(server):
    client, request = socket.socketpair()
    client.settimeout(2)
    try:
        server.process_request(request, ("127.0.0.1", 0))
        yield client
    finally:
        client.close()


def fetch(server, request):
    with connect(server) as client:
        client.sendall(request.encode())
        response = HTTPResponse(client)
        response.begin()
        return response.status, response.read()


def normal_request(server, token=None):
    status, body = fetch(
        server,
        "GET / HTTP/1.0\r\n\r\n"
        if token is None
        else "POST /api/souk_templates HTTP/1.0\r\nAuthorization: Bearer "
        + token
        + "\r\nContent-Length: 2\r\n\r\n{}",
    )
    assert status == 200
    assert body


def closed(client):
    try:
        return client.recv(4096) == b""
    except ConnectionResetError:
        return True


@pytest.mark.parametrize("phase", ["headers", "body"])
def test_dribbling_request_has_one_read_deadline(host, monkeypatch, phase):
    monkeypatch.setattr(web, "REQUEST_READ_SECONDS", 0.4)
    monkeypatch.setattr(web.Handler, "timeout", 0.25)
    with serving(host, monkeypatch) as server, connect(server) as client:
        client.settimeout(2)
        client.sendall(b"POST /api/auth/code HTTP/1.0\r\n")
        if phase == "body":
            client.sendall(b"Content-Length: 1000\r\n\r\n")
        stopped = Event()

        def drip():
            while not stopped.wait(0.05):
                try:
                    client.sendall(b" ")
                except OSError:
                    break

        worker = Thread(target=drip)
        started = time.monotonic()
        worker.start()
        try:
            assert closed(client)
            assert 0.25 <= time.monotonic() - started < 1.2
        finally:
            stopped.set()
            worker.join()


def test_silent_connection_times_out_reading_headers(host, monkeypatch):
    assert web.Handler.timeout == 10
    monkeypatch.setattr(web.Handler, "timeout", 0.2)
    with serving(host, monkeypatch) as server, connect(server) as client:
        client.settimeout(1)
        started = time.monotonic()
        assert closed(client)
        assert 0.1 <= time.monotonic() - started < 0.8


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_processing_is_not_charged_to_read_deadline(host, monkeypatch, method):
    monkeypatch.setattr(web, "REQUEST_READ_SECONDS", 0.15)
    respond = web.Handler.respond

    def slow_response(self, *args, **kwargs):
        Event().wait(0.3)
        return respond(self, *args, **kwargs)

    monkeypatch.setattr(web.Handler, "respond", slow_response)
    with serving(host, monkeypatch) as server:
        normal_request(server, host.auth.issue("owner") if method == "POST" else None)


def test_connection_cap_closes_excess_and_releases_slots(host, monkeypatch):
    monkeypatch.setattr(web, "MAX_CONNECTIONS", 1)
    with serving(host, monkeypatch) as server:
        accepted, finished = Event(), Event()
        process = server.process_request_thread

        def observe(*args):
            accepted.set()
            try:
                process(*args)
            finally:
                finished.set()

        monkeypatch.setattr(server, "process_request_thread", observe)
        with connect(server) as first:
            assert accepted.wait(1)
            with connect(server) as excess:
                excess.settimeout(1)
                assert closed(excess)
            first.shutdown(socket.SHUT_RDWR)
        assert finished.wait(1)
        normal_request(server)


def test_creator_quota_counts_persisted_instances_and_not_other_people(
    host, monkeypatch
):
    monkeypatch.setattr(api, "SOUKS_PER_CREATOR", 2)
    create(host, "other")
    create(host)
    last = create(host)
    host.engines.built[last.souk] = None
    before = host.store.instances()
    with pytest.raises(ValueError, match="you have created 2 Souks.*ask the operator"):
        create(host)
    assert host.store.instances() == before
    create(host, "other")


def test_concurrent_creations_cannot_pass_the_creator_quota(host, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    monkeypatch.setattr(api, "SOUKS_PER_CREATOR", 1)
    validated = Barrier(2)
    validate = host.validated_bundle

    def together(*args):
        bundle = validate(*args)
        validated.wait(timeout=5)
        return bundle

    monkeypatch.setattr(host, "validated_bundle", together)
    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(create, host) for _ in range(2)]
        errors = [f.exception(timeout=10) for f in futures]
    assert sum(error is None for error in errors) == 1
    assert sum(isinstance(error, ValueError) for error in errors) == 1
    assert len(host.store.instances()) == 1


def test_pending_timer_ceiling_is_an_action_error_and_fired_timers_free_space(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(engine_module, "TIMERS_PER_SOUK", 2)
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            "return [set_timer(10, e.text)] if isinstance(e, Message) else []",
        ),
    )
    message(e, None, "one")
    second = message(e, None, "two")
    # A restart can find the timer committed but its decision not yet marked applied.
    decision = e.rows("decisions")[str(second)]
    e.put("decisions", str(second), decision | {"applied": 0})
    e = engine_module.Engine(e.store, e.souk, sandbox=e.sandbox, clock=lambda: 0)
    assert not any(row["kind"] == "ActionError" for row in e.store.events(e.souk))
    message(e, None, "three")
    assert len(e.rows("timers")) == 2
    assert any(
        row["kind"] == "ActionError" and "2 pending timers" in row["payload"]["error"]
        for row in e.store.events(e.souk)
    )
    e.advance(10)
    message(e, None, "four")
    assert sum(not t["fired"] for t in e.rows("timers").values()) == 1


def test_join_cooldown_is_per_person_per_souk_and_allows_members(host, monkeypatch):
    now = [1000]
    monkeypatch.setattr(host, "clock", lambda: now[0])
    one, two = create(host, listed=True), create(host, listed=True)
    args = {"souk_id": one.souk}
    assert not host.call("joiner", "souk_join", args)["admitted"]
    now[0] += 3599
    before = [r for r in host.store.events(one.souk) if r["kind"] == "JoinRequest"]
    with pytest.raises(
        ValueError, match="you asked to join this Souk in the last hour"
    ):
        host.call("joiner", "souk_join", args)
    assert [
        r for r in host.store.events(one.souk) if r["kind"] == "JoinRequest"
    ] == before
    assert not host.call("other", "souk_join", args)["admitted"]
    assert not host.call("joiner", "souk_join", {"souk_id": two.souk})["admitted"]
    assert host.call("owner", "souk_join", args)["admitted"]
    now[0] += 1
    assert not host.call("joiner", "souk_join", args)["admitted"]


@pytest.mark.parametrize("animated", [False, True])
def test_image_budget_rejects_oversized_headers_and_total_frames(
    host, monkeypatch, animated
):
    e = create(
        host,
        source=BASE.replace(
            "return []", "return [store(e)] if isinstance(e, Message) else []"
        ),
    )
    frames = [Image.new("RGB", (4, 4), color) for color in ("red", "blue", "green")]
    buffer = BytesIO()
    frames[0].save(
        buffer,
        format="GIF",
        save_all=animated,
        append_images=frames[1:] if animated else [],
    )
    file = dict(
        filename="photo.gif",
        mime_type="image/gif",
        data_base64=base64.b64encode(buffer.getvalue()).decode(),
    )
    args = dict(souk_id=e.souk, text="picture", files=[file])
    monkeypatch.setattr(api, "IMAGE_PIXELS", 32 if animated else 15)
    before = [r for r in host.store.events(e.souk) if r["kind"] == "Message"]
    with pytest.raises(ValueError, match="pixel limit"):
        host.call("owner", "souk_send", args)
    assert [r for r in host.store.events(e.souk) if r["kind"] == "Message"] == before
    monkeypatch.setattr(api, "IMAGE_PIXELS", 48 if animated else 16)
    assert host.call("owner", "souk_send", args)["event_id"]


@pytest.mark.parametrize("environment", ["prod", "other", None])
def test_dev_endpoints_are_hidden_outside_test_deployments(
    tmp_path, monkeypatch, environment
):
    monkeypatch.delenv("SOUK_TEST_SIGNIN_CODE", raising=False)
    if environment is None:
        monkeypatch.delenv("SOUK_ENV", raising=False)
    else:
        monkeypatch.setenv("SOUK_ENV", environment)
    host = host_at(tmp_path / "routes.sqlite", templates=sample_templates(tmp_path))
    try:
        with serving(host, monkeypatch) as server:
            for path, method in (
                ("chain", "POST"),
                ("faucet", "POST"),
                ("clock", "POST"),
                ("pmb-proof/patchmybox.txt", "GET"),
                ("peptide-coa/BPC-0001", "GET"),
            ):
                request = f"{method} /api/dev/{path} HTTP/1.0\r\n\r\n"
                assert fetch(server, request)[0] == 404
            # With no chain, the home page offers no chain template or chain section.
            home = fetch(server, "GET / HTTP/1.0\r\n\r\n")[1].decode()
            assert "Sample Souk" in home and "/templates/sample" in home
            assert "settle on a chain" not in home and "test deployment" not in home
            assert "patch-my-box" not in home and "peptide-escrow" not in home
            # Nor does its template page or the templates tool.
            request = "GET /templates/peptide-escrow HTTP/1.0\r\n\r\n"
            assert fetch(server, request)[0] == 404
        listed = {t["template"] for t in host.call("owner", "souk_templates", {})}
        assert (
            "sample" in listed
            and not {"bonus", "patch-my-box", "peptide-escrow"} & listed
        )
    finally:
        host.close()
        host.store.db.close()


def test_timer_limits_hold_for_the_tool_and_a_rewriting_guard(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_module, "TIMERS_PER_SOUK", 1)
    source = BASE.replace(
        "return []",
        """
    if isinstance(e, Message):
        return [call("set_timer", at=5, name="a"), call("set_timer", at=5, name="b")]
    if isinstance(e, Timer):
        return [set_timer(e.at, "again")]
    return []""",
    ).replace(
        "return allow()",
        "return allow() if c.args['at'] == 5 else modify(**c.args | {'at': 5})",
    )
    e = engine(tmp_path, source)
    message(e, None)
    assert [t["name"] for t in e.rows("timers").values()] == ["a"]
    e.advance(5)
    again = next(t for t in e.rows("timers").values() if t["name"] == "again")
    assert again["at"] == engine_module.TIMER_REARM_SECONDS


def test_program_rows_cannot_stop_the_clock_for_other_souks(host, monkeypatch):
    e = create(
        host,
        source=BASE.replace(
            "return []",
            "return [Action('run', dict(prompt='p', see=[], tools={'post': [[]]}))]",
        ),
    )
    thread = e.open_thread(["owner"])
    message(e, thread, sender="owner")
    assert not e.rows("runs")
    monkeypatch.setattr(host, "report_pool", lambda: 1 / 0)
    other = create(host, person="other")
    other.put(
        "timers",
        "t",
        dict(id="t", souk=other.souk, thread=None, name="n", at=0, fired=False),
    )
    wait_for(lambda: other.rows("timers")["t"]["fired"])


def test_a_schedule_expression_is_short(host):
    source = BASE + 'SCHEDULES = [cron("0," * 200 + "0 0 1 1 *", "a")]\n'
    with pytest.raises(ValueError, match="at most 256 characters"):
        create(host, source=source)
