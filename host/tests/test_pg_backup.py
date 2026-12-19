import hashlib
import io
import json
from threading import Event, Thread

import pytest

pytest.importorskip("cryptography")

from cryptography.exceptions import InvalidTag
from pg_backup import copy_store, fetch, restore_store, upload
from store import Store


class Bucket:
    class exceptions:
        class NoSuchKey(Exception):
            pass

    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body):
        self.objects[Key] = Body if isinstance(Body, bytes) else Body.read()

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey()
        return dict(Body=io.BytesIO(self.objects[Key]))

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken="0"):
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        start = int(ContinuationToken)
        page = dict(Contents=[dict(Key=k) for k in keys[start : start + 5]])
        if start + 5 < len(keys):
            page |= dict(IsTruncated=True, NextContinuationToken=str(start + 5))
        return page

    def delete_object(self, Bucket, Key):
        del self.objects[Key]


def test_the_newest_copies_and_each_recent_days_last_stay(tmp_path):
    s3, key, day = Bucket(), b"k" * 32, 86400
    s3.objects["backup/traces/19700101T000000Z-1.dump.sealed"] = b"other database"
    s3.objects["backup/store/19700119T235900Z.dump.sealed"] = b"before sequences"
    times = [d * day + 43200 for d in range(20)] + [
        20 * day + 60 * m for m in range(15)
    ]
    for t in times:
        (tmp_path / "store.dump").write_bytes(b"copy %d" % t)
        upload(s3, "b", key, tmp_path, clock=lambda: t)
    kept = sorted(k[13:28] for k in s3.objects if k.startswith("backup/store/1"))
    assert kept == [f"197001{d:02}T120000" for d in range(8, 19)] + [
        "19700119T235900",
        "19700120T120000",
    ] + [f"19700121T00{m:02}00" for m in range(3, 15)]
    assert "backup/traces/19700101T000000Z-1.dump.sealed" in s3.objects
    fetch(s3, "b", key, ["store"], tmp_path)
    assert (tmp_path / "restore/store.dump").read_bytes() == b"copy %d" % times[-1]


def test_the_bucket_holds_only_ciphertext_and_the_key_opens_it(tmp_path):
    dump = b"PGDMP private trace text " * 10000
    (tmp_path / "traces.dump").write_bytes(dump)
    s3, key = Bucket(), b"k" * 32
    upload(s3, "b", key, tmp_path, clock=lambda: 0)
    name = "backup/traces/19700101T000000Z-1.dump.sealed"
    assert s3.objects["backup/traces/latest"] == name.encode()
    assert b"private" not in s3.objects[name] and not list(tmp_path.glob("traces.*"))
    fetch(s3, "b", key, ["traces", "runtime"], tmp_path)
    assert (tmp_path / "restore/traces.dump").read_bytes() == dump
    assert not (tmp_path / "restore/runtime.dump").exists()

    (tmp_path / "restore/traces.dump").unlink()

    with pytest.raises(InvalidTag):
        fetch(s3, "b", b"x" * 32, ["traces"], tmp_path)
    # The traces copy handed back as the runtime database's.
    s3.objects["backup/runtime/latest"] = name.encode()
    with pytest.raises(ValueError, match="names backup/traces/"):
        fetch(s3, "b", key, ["runtime"], tmp_path)
    s3.objects["backup/runtime/19700101T000000Z-1.dump.sealed"] = s3.objects[name]
    s3.objects["backup/runtime/latest"] = (
        b"backup/runtime/19700101T000000Z-1.dump.sealed"
    )
    with pytest.raises(ValueError, match="holds the sealed copy backup/traces/"):
        fetch(s3, "b", key, ["runtime"], tmp_path)
    assert not list((tmp_path / "restore").iterdir())


def test_a_copy_from_before_the_sealed_header_still_restores(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    s3, key, name = Bucket(), b"k" * 32, "backup/traces/19700101T000000Z.dump.sealed"
    body = AESGCM(key).encrypt(b"n" * 12, b"PGDMP old", b"traces")
    s3.objects[name] = b"souk-pg-backup-1\n" + b"n" * 12 + body
    s3.objects["backup/traces/latest"] = name.encode()
    found = fetch(s3, "b", key, ["traces"], tmp_path)
    assert found["traces"]["sequence"] == 0
    assert (tmp_path / "restore/traces.dump").read_bytes() == b"PGDMP old"


def test_an_older_copy_cannot_pass_for_a_newer_one_and_a_restore_says_which(tmp_path):
    s3, key = Bucket(), b"k" * 32
    for at in (0, 3600):
        (tmp_path / "store.dump").write_bytes(f"copy at {at}".encode())
        upload(s3, "b", key, tmp_path, clock=lambda: at)
    old, new = "19700101T000000Z-1", "19700101T010000Z-2"
    assert (
        s3.objects["backup/store/latest"] == f"backup/store/{new}.dump.sealed".encode()
    )

    # The old copy renamed as a newer one, or with its sealed time and sequence rewritten.
    sealed = s3.objects[f"backup/store/{old}.dump.sealed"]
    later = "backup/store/19700101T020000Z-3.dump.sealed"
    s3.objects[later] = sealed
    s3.objects["backup/store/latest"] = later.encode()
    with pytest.raises(ValueError, match="holds the sealed copy"):
        fetch(s3, "b", key, ["store"], tmp_path)
    s3.objects[later] = sealed.replace(
        b'"sequence": 1, "taken_at": 0', b'"sequence": 3, "taken_at": 7200'
    )
    with pytest.raises(InvalidTag):
        fetch(s3, "b", key, ["store"], tmp_path)

    # A bucket writer can still point latest at the old copy; the restore then says it is old.
    s3.objects["backup/store/latest"] = f"backup/store/{old}.dump.sealed".encode()
    headers = fetch(s3, "b", key, ["store"], tmp_path)
    assert headers["store"] == {"database": "store", "taken_at": 0, "sequence": 1}
    assert (tmp_path / "restore/store.dump").read_bytes() == b"copy at 0"


def test_the_store_comes_back_whole_while_the_host_writes(tmp_path):
    live, s3, key = Store(tmp_path / "host.sqlite3"), Bucket(), b"k" * 32
    stop = Event()

    def digest(rows):
        return hashlib.sha256(json.dumps(rows).encode()).hexdigest()

    def write():
        i = 0
        while not stop.is_set():
            live.append(
                f"souk{i % 3}", None, "Message", {"text": "private " * 50, "i": i}
            )
            i += 1

    writer = Thread(target=write)
    writer.start()
    while writer.is_alive() and len(live.all_events("souk2")) < 50:
        pass
    copy_store(live, s3, "b", key, tmp_path / "spool")
    while writer.is_alive() and len(live.all_events("souk2")) < 200:
        pass
    stop.set()
    writer.join()
    name = s3.objects["backup/store/latest"].decode()
    assert b"private" not in s3.objects[name]

    path = tmp_path / "restored.sqlite3"
    restored = restore_store(s3, "b", key, tmp_path / "restore", path)
    assert restored == {"taken_at": restored["taken_at"], "sequence": 1}
    restored = Store(path)
    for souk in ("souk0", "souk1", "souk2"):
        back, now = restored.all_events(souk), live.all_events(souk)
        last = back[-1]["seq"]
        assert 50 <= last < now[-1]["seq"]
        assert digest(back) == digest([e for e in now if e["seq"] <= last])

    # A store already there is never overwritten.
    before = path.read_bytes()
    restore_store(s3, "b", b"x" * 32, tmp_path / "restore", path)
    assert path.read_bytes() == before
    with pytest.raises(RuntimeError, match="no backup/store/latest"):
        restore_store(
            Bucket(), "b", key, tmp_path / "restore", tmp_path / "new.sqlite3"
        )
    s3.objects[name] = s3.objects[name][:-1] + b"!"
    with pytest.raises(InvalidTag):
        restore_store(s3, "b", key, tmp_path / "restore", tmp_path / "new.sqlite3")
    assert not (tmp_path / "new.sqlite3").exists()
