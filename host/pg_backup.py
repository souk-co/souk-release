"""Encrypted copies of the CVM's Postgres databases in the operations bucket (ADR 0006).

`pg-backup-dump`, on the Postgres image, leaves a pg_dump of each database in the spool volume
every hour. `upload` seals each under a key that only this app's CVMs get from dstack and puts it
at `backup/<database>/<time>-<sequence>.dump.sealed`, then points `backup/<database>/latest` at it.
The sealed header binds the database, the upload time and the sequence, so a copy can't pass for
another database's or a later one's; `fetch` brings the latest back, opened, for
`pg-backup-restore`, and says which copy it was. The host process backs up and restores its
own SQLite store the same way (`back_up_store`, `restore_store`). The operator holds no key: AWS and the
operator see ciphertext only.

shortcut: a full dump each hour, not ADR 0006's continuous WAL archive; up to an hour of rows is
lost on restore. Move to wal-g if Dev or Staging ever holds data worth more than that.
"""

import http.client
import json
import logging
import os
import re
import socket
import sqlite3
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from store import Store

MAGIC = b"souk-pg-backup-2\n"
# Copies sealed before 24 Nov 2026 bind only their database's name. They still open, so the
# release that adds the header can restore the copy the release before it wrote.
OLD_MAGIC = b"souk-pg-backup-1\n"
NAME = re.compile(r"backup/([^/]+)/(\d{8}T\d{6}Z)-(\d+)\.dump\.sealed")
CHUNK = 1 << 20
COPY = re.compile(r"backup/[^/]+/\d{8}T\d{6}Z(-\d+)?\.dump\.sealed")
# The newest 12 copies, and each of the past 14 days' last: an empty copy that moved `latest` can be
# pointed back past, and nothing a deleted Souk left outlives 14 days (ADR 0037).
KEEP, DAYS = 12, 14
SPOOL = Path("/spool")


class DstackConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/dstack.sock")


def backup_key(path: str = "souk/pg-backup", info: bytes = b"souk pg backup") -> bytes:
    """This app's backup key: dstack derives it from the app's KMS root, so any CVM of the same
    app gets it back and nothing outside one does."""
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    connection = DstackConnection("localhost", timeout=30)
    connection.request(
        "POST",
        "/GetKey",
        json.dumps({"path": path, "algorithm": "ed25519"}),
        {"Content-Type": "application/json"},
    )
    response = connection.getresponse()
    body = response.read()
    if response.status != 200:
        raise RuntimeError(f"dstack GetKey failed: HTTP {response.status}")
    seed = bytes.fromhex(json.loads(body)["key"].removeprefix("0x"))
    return HKDF(SHA256(), 32, None, info).derive(seed)


def object_name(header: Mapping[str, Any]) -> str:
    at = datetime.fromtimestamp(header["taken_at"], UTC)
    return f"backup/{header['database']}/{at:%Y%m%dT%H%M%SZ}-{header['sequence']}.dump.sealed"


def seal(
    source: BinaryIO, sealed: BinaryIO, key: bytes, header: Mapping[str, Any]
) -> None:
    """AES-256-GCM over the whole dump, bound to the header: database, upload time, sequence."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    nonce = os.urandom(12)
    line = json.dumps(header, sort_keys=True).encode() + b"\n"
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(line)
    sealed.write(MAGIC + line + nonce)
    while chunk := source.read(CHUNK):
        sealed.write(encryptor.update(chunk))
    sealed.write(encryptor.finalize() + encryptor.tag)


def open_sealed(
    sealed: BinaryIO, opened: BinaryIO, key: bytes, name: str
) -> dict[str, Any]:
    """Writes the dump stored at `name` and returns its header; raises InvalidTag, having written
    unverified bytes, if it was altered, and ValueError if its header disagrees with its name."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    magic = sealed.read(len(MAGIC))
    if magic == OLD_MAGIC:
        database = name.split("/")[1]
        line, header = (
            database.encode(),
            {"database": database, "taken_at": 0, "sequence": 0},
        )
    elif magic == MAGIC:
        line = sealed.readline(1024)
        header = json.loads(line)
        # The name is the bucket's claim; the tag below proves the header, so the two must agree.
        if "object" in header:
            if header["object"] != name:
                raise ValueError(f"{name} holds the sealed object {header['object']}")
        elif object_name(header) != name:
            raise ValueError(f"{name} holds the sealed copy {object_name(header)}")
    else:
        raise ValueError("not a Souk backup")
    nonce = sealed.read(12)
    start = sealed.tell()
    end = sealed.seek(-16, os.SEEK_END)
    tag = sealed.read(16)
    sealed.seek(start)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(line)
    left = end - sealed.tell()
    while left > 0:
        chunk = sealed.read(min(CHUNK, left))
        left -= len(chunk)
        opened.write(decryptor.update(chunk))
    opened.write(decryptor.finalize())
    return header


def upload(
    client: Any,
    bucket: str,
    key: bytes,
    spool: Path = SPOOL,
    clock: Callable[[], float] = time.time,
) -> None:
    """Each finished dump in the spool, sealed, then deleted from the spool."""
    for dump in sorted(spool.glob("*.dump")):
        database = dump.stem
        try:
            latest = client.get_object(Bucket=bucket, Key=f"backup/{database}/latest")
            previous = NAME.fullmatch(latest["Body"].read().decode())
        except client.exceptions.NoSuchKey:
            previous = None
        # One more than the copy `latest` names: a restore reports it, so a rollback shows.
        taken_at = int(clock())
        header: dict[str, Any] = {
            "database": database,
            "taken_at": taken_at,
            "sequence": int(previous[3]) + 1 if previous else 1,
        }
        name = object_name(header)
        sealed = dump.with_suffix(".sealed")
        with dump.open("rb") as source, sealed.open("wb") as out:
            seal(source, out, key, header)
        with sealed.open("rb") as body:
            client.put_object(Bucket=bucket, Key=name, Body=body)
        client.put_object(
            Bucket=bucket, Key=f"backup/{database}/latest", Body=name.encode()
        )
        logging.info(
            "souk_pg_backup_uploaded key=%s bytes=%d", name, sealed.stat().st_size
        )
        sealed.unlink()
        dump.unlink()
        prune(client, bucket, database, name, taken_at)


def prune(client: Any, bucket: str, database: str, written: str, now: float) -> None:
    """Deletes every copy of `database` but `written`, the newest `KEEP` and each of the past
    `DAYS` days' last. Every copy is whole: Dev kept 1.3 TB of them by 30 Nov."""
    from debug_archive import s3_list_keys

    names = sorted(
        key
        for key in s3_list_keys(client, bucket, f"backup/{database}/")
        if COPY.fullmatch(key)
    )
    since = f"{datetime.fromtimestamp(now - DAYS * 86400, UTC):%Y%m%d}"
    last = {day: name for name in names if (day := name.rsplit("/", 1)[1][:8]) > since}
    kept = {written, *names[-KEEP:], *last.values()}
    for name in names:
        if name not in kept:
            client.delete_object(Bucket=bucket, Key=name)
    logging.info(
        "souk_pg_backup_pruned database=%s deleted=%d", database, len(set(names) - kept)
    )


def fetch(
    client: Any,
    bucket: str,
    key: bytes,
    databases: Iterable[str],
    spool: Path = SPOOL,
) -> dict[str, dict[str, Any]]:
    """The latest copy of each database, opened into spool/restore/<database>.dump; returns each
    restored copy's sealed header."""
    restore = spool / "restore"
    restore.mkdir(exist_ok=True)
    headers: dict[str, dict[str, Any]] = {}
    for database in databases:
        try:
            latest = client.get_object(Bucket=bucket, Key=f"backup/{database}/latest")[
                "Body"
            ].read()
        except client.exceptions.NoSuchKey:
            logging.warning("souk_pg_backup_none database=%s", database)
            continue
        name = latest.decode()
        # open_sealed holds the copy to its name, so this holds it to its database.
        if not name.startswith(f"backup/{database}/"):
            raise ValueError(f"backup/{database}/latest names {name}")
        sealed, dump = restore / f"{database}.sealed", restore / f"{database}.dump"
        with sealed.open("wb") as out:
            body = client.get_object(Bucket=bucket, Key=name)["Body"]
            while chunk := body.read(CHUNK):
                out.write(chunk)
        ok = False
        try:
            with sealed.open("rb") as source, dump.open("wb") as out:
                header = open_sealed(source, out, key, name)
            ok = True
        finally:
            sealed.unlink()
            if not ok:
                dump.unlink(missing_ok=True)
        headers[database] = header
        logging.info(
            "souk_pg_backup_fetched key=%s taken_at=%d sequence=%d",
            name,
            header["taken_at"],
            header["sequence"],
        )
    return headers


def store_sealing() -> tuple[Any, str, bytes]:
    """The bucket and key the host's store is copied under; its key is not the databases'."""
    from debug_archive import s3_client

    key = backup_key("souk/store-backup/v1", b"souk store backup")
    return s3_client(), os.environ["OPERATION_BUCKET"], key


def copy_store(
    store: "Store", client: Any, bucket: str, key: bytes, spool: Path
) -> None:
    """One consistent copy of the host's store, sealed and uploaded as `backup/store/`.
    shortcut: a full copy under the store lock, so writes wait for it; replaced by ADR 0016's
    archive, which ships each change."""
    spool.mkdir(exist_ok=True, mode=0o700)
    started = time.monotonic()
    store.db.backup(spool / "store.tmp")
    logging.info("souk_store_backup_copied seconds=%.3f", time.monotonic() - started)
    (spool / "store.tmp").rename(spool / "store.dump")
    upload(client, bucket, key, spool)


def back_up_store(
    store: "Store",
    client: Any,
    bucket: str,
    key: bytes,
    spool: Path,
    every: float = 300,
) -> None:
    """A copy every 5 minutes: up to 5 minutes of the store is lost on restore."""
    while True:
        time.sleep(every)
        if store.frozen:
            continue
        try:
            copy_store(store, client, bucket, key, spool)
        except Exception:
            logging.exception("souk_store_backup_failed")


def restore_store(
    client: Any, bucket: str, key: bytes, spool: Path, path: Path
) -> dict[str, Any] | None:
    """The latest store copy, opened and checked, written to `path` before the host opens it;
    returns its sealed header. A store already there is left alone, so a restore left on never
    rolls a live store back. shortcut: nothing outside the bucket says which copy is newest, so a
    bucket writer can still hand back an older one; the host shows which it got (`restored_from`)."""
    if path.exists():
        logging.warning("souk_store_restore_skipped path=%s: not empty", path)
        return None
    spool.mkdir(exist_ok=True, mode=0o700)
    header = fetch(client, bucket, key, ["store"], spool).get("store")
    dump = spool / "restore/store.dump"
    if header is None:
        raise RuntimeError(
            "SOUK_STORE_BACKUP=restore: no backup/store/latest in the bucket"
        )
    opened = sqlite3.connect(dump)
    check = opened.execute("PRAGMA integrity_check").fetchone()[0]
    opened.close()
    if check != "ok":
        raise RuntimeError(f"restored store fails integrity_check: {check}")
    dump.rename(path)
    logging.info(
        "souk_store_restored path=%s taken_at=%d sequence=%d",
        path,
        header["taken_at"],
        header["sequence"],
    )
    return {"taken_at": header["taken_at"], "sequence": header["sequence"]}


def main() -> None:
    from debug_archive import s3_client

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    command, *databases = sys.argv[1:]
    client, bucket, key = s3_client(), os.environ["OPERATION_BUCKET"], backup_key()
    if command == "fetch":
        fetch(client, bucket, key, databases)
        return
    if command != "upload":
        raise SystemExit("usage: pg_backup.py upload | fetch DATABASE...")
    while True:
        try:
            upload(client, bucket, key)
        except Exception:
            logging.exception("souk_pg_backup_failed")
        time.sleep(60)


if __name__ == "__main__":
    main()
