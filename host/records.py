"""Change records: what ran here and when, kept, signed in the enclave and hash-chained.

The host signs each record with an Ed25519 key from dstack KMS, the same for every CVM of this app,
so records chain across restarts. Every boot record carries a quote whose report_data commits to
that key and whose RTMR3 measures that boot's compose, so a reader checks records without trusting
where they were stored.
"""

import base64
import hashlib
import json
import time
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, cast

from Crypto.PublicKey import ECC
from Crypto.Signature import eddsa
from sealing import dstack, dstack_key_seed, dstack_quote

if TYPE_CHECKING:
    from store import Store

REPORT_TAG = b"souk-records/v1\0"
# A boot's key seed and its record's body.
Attested = tuple[bytes, dict[str, object]]


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def souk_ref(souk: str) -> str:
    """How a public record names a Souk: anyone who knows its id can find it, nobody else can."""
    return hashlib.sha256(b"souk:" + souk.encode()).hexdigest()


def report_data(public: bytes) -> str:
    return hashlib.sha256(REPORT_TAG + public).hexdigest() + "00" * 32


class Records:
    def __init__(
        self, store: "Store", seed: bytes, clock: Callable[[], float] = time.time
    ) -> None:
        self.store = store
        self.key = ECC.construct(curve="Ed25519", seed=cast(Any, seed))
        self.signer = eddsa.new(self.key, "rfc8032")
        self.public = self.key.public_key().export_key(format="raw")
        self.clock = clock
        with store.transaction():
            store.db.execute(
                "CREATE TABLE IF NOT EXISTS change_records (seq INTEGER PRIMARY KEY, body TEXT)"
            )

    @staticmethod
    def attest(commit: str) -> Attested:
        """This boot's key seed and record from dstack (key, quote, info), before any store: a
        quote takes seconds, and a handover's write freeze waits on the start."""
        raw = dstack_key_seed("souk/records/v1")
        public = eddsa.import_private_key(raw).public_key().export_key(format="raw")
        quote = dstack_quote(report_data(public))
        info = dstack("Info", {})
        return raw, {
            "record_key": base64.b64encode(public).decode(),
            "quote": quote["quote"],
            "event_log": quote["event_log"],
            "app_compose": json.loads(info["tcb_info"])["app_compose"],
            "instance_id": info["instance_id"],
            "commit": commit,
        }

    @classmethod
    def boot(cls, store: "Store", attested: Attested) -> "Records":
        """Records signed with this app's key, after appending this boot's record."""
        raw, body = attested
        records = cls(store, raw)
        records.append("boot", body)
        return records

    def append(self, kind: str, body: Mapping[str, object]):
        with self.store.transaction():
            last = self.store.db.execute(
                "SELECT seq, body FROM change_records ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            record = {
                "seq": last[0] + 1 if last else 0,
                "at": self.clock(),
                "kind": kind,
                "body": body,
                "prev": hashlib.sha256(last[1].encode()).hexdigest() if last else None,
            }
            record["sig"] = base64.b64encode(
                self.signer.sign(canonical(record))
            ).decode()
            self.store.db.execute(
                "INSERT INTO change_records VALUES (?,?)",
                (record["seq"], canonical(record).decode()),
            )
        return record

    def since(self, seq: int = 0, limit: int = 500) -> "dict[str, list[object]]":
        """GET /api/records?since=N: records from seq N on, oldest first."""
        rows = self.store.db.execute(
            "SELECT body FROM change_records WHERE seq>=? ORDER BY seq LIMIT ?",
            (seq, limit),
        )
        return {"records": [json.loads(r[0]) for r in rows]}
