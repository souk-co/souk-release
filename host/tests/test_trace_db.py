import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from debug_archive import DebugArchive, PostgresSink
from helpers import ScriptedAgent
from test_debug_archive import a_saved_souk
from test_host import message
from web import Handler

RENDER = Path(__file__).resolve().parents[2] / "deploy/cvm/render.py"


@pytest.fixture
def database():
    """The CVM's pinned Postgres image, in Docker."""
    if not shutil.which("docker"):
        pytest.skip("needs Docker for Postgres")
    match = re.search(r'(postgres:[^\s"\']+)', RENDER.read_text())
    assert match is not None
    image = match[1]
    ident = subprocess.check_output(
        ["docker", "run", "--rm", "-d", "-p", "127.0.0.1::5432"]
        + ["-e", "POSTGRES_PASSWORD=traces", "-e", "POSTGRES_USER=traces", image],
        text=True,
    ).strip()
    try:
        port = subprocess.check_output(
            ["docker", "port", ident, "5432"], text=True
        ).split(":")[-1]
        # Over TCP: the image's first-start server listens only on its socket.
        while subprocess.run(
            ["docker", "exec", ident, "pg_isready", "-h", "127.0.0.1", "-U", "traces"],
            capture_output=True,
        ).returncode:
            time.sleep(0.2)
        yield f"postgresql://traces:traces@127.0.0.1:{port.strip()}/traces"
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", ident], capture_output=True)


def test_a_run_is_saved_searched_and_replayed(tmp_path, database, monkeypatch):
    e, t = a_saved_souk(tmp_path)
    message(e, t)
    assert e.run_next(ScriptedAgent([]))
    (run,) = e.rows("runs").values()
    sink = PostgresSink(database, clock=lambda: run["at"] + 5)
    archive = DebugArchive(sink.write, read=sink.read, clock=lambda: run["at"] + 5)
    archive.watch(e.store)
    trajectory = [
        dict(seq=1, payload=dict(reasoning="the walrus counts invoices")),
        dict(seq=2, payload=dict(content="order 4471-B shipped\u0000")),
    ]
    archive.save_run(e, run, "Work.", trajectory, None)
    archive.save_run(e, run | dict(id="code"), "W", [{"text": "'\\u0000'"}], None)
    # Postgres text holds no NUL, so it stays as its escape.
    trajectory = json.loads(json.dumps(trajectory).replace("\\u0000", "\\\\u0000"))
    archive.add_log('{"text":"souk_runtime_run walrus"}\n')
    archive.close()

    def search(table, **conditions):
        return [
            r.get("event") or r["entry"]
            for r in sink.search(table, **conditions)["rows"]
        ]

    assert search("runs", words="walrus invoices") == [trajectory[0]]
    assert search("runs", regex=r"\d{4}-[A-Z] shipped") == [trajectory[1]]
    window = dict(souk="test", since=run["at"] - 1, until=run["at"] + 1)
    assert len(search("runs", **window)) == 3
    assert not search("runs", souk="test", since=run["at"] + 1)
    assert search("logs", words="walrus") == [{"text": "souk_runtime_run walrus"}]
    assert sink.search("runs", limit=1)["more"]
    with pytest.raises(ValueError, match="1 to 1000"):
        sink.search("logs", limit=1001)

    monkeypatch.setattr("debug_archive.SOUK_ROWS", 1)
    with pytest.raises(ValueError, match="too many"):
        sink.souk("test")
    monkeypatch.undo()
    (meta,) = sink.souks()
    assert meta["name"] == "Team week"
    saved = sink.souk("test")
    assert [r["seq"] for r in saved["events"]] == [
        r["seq"] for r in e.store.all_events("test")
    ]
    trace, code = sorted(saved["runs"], key=lambda r: r["run"]["id"] == "code")
    assert trace["trajectory"] == trajectory and trace["prompt"] == "Work."
    assert code["trajectory"] == [{"text": "'\\u0000'"}]

    # A restart resumes from the saved meta, so no row is written twice.
    restarted = DebugArchive(sink.write, read=sink.read)
    restarted.watch(e.store)
    message(e, t)
    restarted.save_souks()
    restarted.close()
    seqs = [r["seq"] for r in sink.souk("test")["events"]]
    assert seqs == [r["seq"] for r in e.store.all_events("test")]


def test_old_rows_are_deleted(tmp_path, database):
    e, t = a_saved_souk(tmp_path)
    message(e, t)
    assert e.run_next(ScriptedAgent([]))
    (run,) = e.rows("runs").values()
    sink = PostgresSink(database, clock=lambda: run["at"])
    archive = DebugArchive(sink.write, read=sink.read)
    for age in (0, 1):
        archive.save_run(
            e, run | dict(id=f"r{age}", at=run["at"] - age), "W", [{}], None
        )
    archive.close()
    # Over the cap, the older half goes.
    sink.keep_bounded(cap=0)
    assert [r["run"] for r in sink.search("runs")["rows"]] == ["r0"]
    sink.clock = lambda: run["at"] + 91 * 86400
    sink.keep_bounded()
    assert not sink.search("runs")["rows"]


def test_only_the_operator_reads_traces():
    token = "operator-secret"
    host = SimpleNamespace(
        traces=SimpleNamespace(souks=lambda: [{"souk": "test"}]),
        operator_token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        operator_read="open",
    )

    def get(bearer):
        handler = object.__new__(Handler)
        handler.server = SimpleNamespace(host=host)
        handler.path = "/api/operator/souks"
        handler.headers = {"Authorization": "Bearer " + bearer}
        handler.read_deadline = SimpleNamespace(cancel=lambda: None)
        replies = []
        handler.respond = lambda status, body: replies.append((status, body))
        handler.do_GET()
        return replies[0]

    assert get("") == (401, {"error": "operator token required"})
    assert get("member-token")[0] == 401
    assert get(token) == (200, [{"souk": "test"}])
    other = "second-operator"
    host.operator_token_sha256 += "," + hashlib.sha256(other.encode()).hexdigest()
    assert get(other)[0] == 200 and get(token)[0] == 200 and get("x")[0] == 401
    host.operator_token_sha256 = ""
    assert get(token)[0] == 404
    assert json.dumps(get("")).count("test") == 0


def test_sizes_name_the_largest_tables(database, monkeypatch):
    import psycopg

    from host import read_sizes

    with psycopg.connect(database, autocommit=True) as db:
        db.execute("CREATE TABLE big AS SELECT i AS id FROM generate_series(1, 9000) i")
        db.execute("CREATE INDEX ON big (id)")
    monkeypatch.setenv("DATABASE_URL", database)
    monkeypatch.delenv("SOUK_TRACE_DATABASE_URL", raising=False)
    sizes = read_sizes()
    total, indexes, _, _ = sizes["runtime_tables"]["big"]
    assert sizes["runtime"] > total > indexes > 0
