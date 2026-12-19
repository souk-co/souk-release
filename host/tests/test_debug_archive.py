import gzip
import io
import json

import debug_archive
import pytest
from debug_archive import DebugArchive, directory_writer, s3_reader, s3_writer
from helpers import ScriptedAgent
from souk_sdk import Member, Message
from test_host import engine, message
from test_run_finished import SOURCE


class Bucket:
    class exceptions:
        class NoSuchKey(Exception):
            pass

    def __init__(self, fail=False):
        self.objects, self.fail = {}, fail

    def put_object(self, Bucket, Key, Body):
        if self.fail:
            raise OSError("no")
        self.objects[Key] = gzip.decompress(Body).decode()

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey()
        return dict(Body=io.BytesIO(gzip.compress(self.objects[Key].encode())))


def test_a_run_and_the_logs_are_saved(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)
    assert e.run_next(ScriptedAgent([]))
    (run,) = e.rows("runs").values()
    s3 = Bucket()
    archive = DebugArchive(s3_writer("b", s3), clock=lambda: 86400)
    trajectory = [dict(seq=1, payload=dict(reasoning="why"))]
    archive.save_run(e, run, "Work.", trajectory, None)
    archive.add_log('{"text":"one"}\n')
    archive.close()
    key = "debug/runs/test/" + run["id"].replace(":", "-") + ".json.gz"
    saved = json.loads(s3.objects[key])
    assert saved["prompt"] == "Work." and saved["trajectory"] == trajectory
    assert s3.objects[f"debug/logs/1970-01-02/000000-{archive.host}.jsonl.gz"] == (
        '{"text":"one"}\n'
    )


def test_a_failed_upload_is_dropped():
    s3 = Bucket(fail=True)
    archive = DebugArchive(s3_writer("b", s3))
    archive.add_log("line\n")
    archive.flush_logs()
    archive.close()
    assert not archive.lines


def saved_events(s3):
    return [
        row
        for key in sorted(s3.objects)
        if key.startswith("debug/souks/test/events/")
        for row in json.loads(s3.objects[key])
    ]


def watching(e, s3):
    archive = DebugArchive(s3_writer("b", s3), read=s3_reader("b", s3))
    archive.watch(e.store)
    return archive


def a_saved_souk(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    e.store.db.execute(
        "INSERT INTO instances (id,template,name,created_by,created_at,listed) VALUES (?,?,?,?,?,?)",
        ("test", "bonus", "Team week", "alice", 1.0, False),
    )
    e.store.db.execute(
        "INSERT INTO persons (id, email) VALUES (?,?)",
        ("alice", "alice@private.example"),
    )
    return e, e.open_thread(["alice"])


def test_a_souks_log_is_saved_as_it_grows_without_attachments(tmp_path, monkeypatch):
    monkeypatch.setattr(debug_archive, "EVENTS_PER_FILE", 5)
    e, t = a_saved_souk(tmp_path)
    attached = dict(filename="a", mime_type="text/plain", data_base64="QQ==")
    e.receive(
        Message(Member("alice"), "hello", (attached,), "message", souk="test", thread=t)
    )
    s3 = Bucket()
    archive = watching(e, s3)
    archive.save_souks()
    top = e.store.all_events("test")[-1]["seq"]
    assert [row["seq"] for row in saved_events(s3)] == list(range(1, top + 1))
    assert "data_base64" not in json.dumps(saved_events(s3))
    meta = json.loads(s3.objects["debug/souks/test/meta.json.gz"])
    assert meta["name"] == "Team week" and meta["events"] == top
    # The address itself stays on the host.
    assert meta["people"] == {"alice": "alice"}

    # Nothing new, nothing written; something new, only that.
    s3.objects.clear()
    archive.save_souks()
    assert not s3.objects
    message(e, t)
    archive.save_souks()
    rows = saved_events(s3)
    assert rows[0]["seq"] == top + 1
    assert rows[-1]["seq"] == e.store.all_events("test")[-1]["seq"]
    archive.close()


def test_a_restart_carries_on_where_it_stopped(tmp_path):
    e, t = a_saved_souk(tmp_path)
    message(e, t)
    s3 = Bucket()
    first = watching(e, s3)
    first.save_souks()
    first.close()
    top = e.store.all_events("test")[-1]["seq"]
    meta = s3.objects["debug/souks/test/meta.json.gz"]
    s3.objects.clear()
    s3.objects["debug/souks/test/meta.json.gz"] = meta

    restarted = watching(e, s3)
    restarted.save_souks()
    assert not saved_events(s3)
    message(e, t)
    restarted.save_souks()
    assert saved_events(s3)[0]["seq"] == top + 1
    restarted.close()


def test_a_failed_write_is_retried(tmp_path):
    e, t = a_saved_souk(tmp_path)
    message(e, t)
    s3 = Bucket(fail=True)
    archive = watching(e, s3)
    archive.save_souks()
    assert not s3.objects
    s3.fail = False
    archive.save_souks()
    top = e.store.all_events("test")[-1]["seq"]
    assert [row["seq"] for row in saved_events(s3)] == list(range(1, top + 1))
    archive.close()


def test_only_a_named_sink_archives(monkeypatch, tmp_path):
    monkeypatch.delenv("SOUK_TRACE_SINK", raising=False)
    monkeypatch.delenv("SOUK_TRACE_DIR", raising=False)
    for environment in ("prod", "dev", "staging"):
        monkeypatch.setenv("SOUK_ENV", environment)
        assert debug_archive.from_env() is None
    monkeypatch.setenv("SOUK_TRACE_DIR", str(tmp_path))
    archive = debug_archive.from_env()
    archive.upload("debug/runs/s/r.json.gz", "{}")
    archive.close()
    assert gzip.decompress((tmp_path / "debug/runs/s/r.json.gz").read_bytes()) == b"{}"


def test_directory_writer_makes_its_folders(tmp_path):
    directory_writer(tmp_path)("a/b.gz", b"x")
    assert (tmp_path / "a/b.gz").read_bytes() == b"x"


def test_trace_sink_is_selectable(monkeypatch, tmp_path):
    monkeypatch.setenv("SOUK_ENV", "dev")
    monkeypatch.setenv("SOUK_TRACE_SINK", "off")
    assert debug_archive.from_env() is None
    monkeypatch.setenv("SOUK_TRACE_SINK", "nowhere")
    with pytest.raises(ValueError, match="SOUK_TRACE_SINK"):
        debug_archive.from_env()

    class Memory:
        objects = {}

        def write(self, key, body):
            self.objects[key] = body

        def read(self, key):
            return self.objects.get(key)

    monkeypatch.setitem(debug_archive.SINKS, "memory", Memory)
    monkeypatch.setenv("SOUK_TRACE_SINK", "memory")
    archive = debug_archive.from_env()
    archive.upload("debug/souks/s/meta.json.gz", json.dumps(dict(events=7)))
    archive.close()
    assert archive.resume_point("s") == 7


def test_slow_archive_drops_excess_jobs_and_logs_worker_failures(monkeypatch, caplog):
    from threading import Event

    monkeypatch.setattr(debug_archive, "MAX_PENDING_JOBS", 1)
    entered, release = Event(), Event()
    archive = DebugArchive(lambda *args: None)

    def stalled_failure():
        entered.set()
        assert release.wait(5)
        raise ValueError("archive preparation failed")

    try:
        archive._submit(stalled_failure)
        assert entered.wait(5)
        archive._submit(lambda: pytest.fail("full archive queue accepted a job"))
    finally:
        release.set()
        archive.close()
    assert "souk_debug_archive_queue_full" in caplog.text
    assert "archive preparation failed" in caplog.text
