"""Content-addressed FastCDC chunked upload store for large attachments (up to 1 GiB)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, cast

from Crypto.Cipher import ChaCha20_Poly1305

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

CHUNK_MIN = 256 * 1024
CHUNK_AVG = 1024 * 1024
CHUNK_MAX = 4 * 1024 * 1024
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024
DEFAULT_MEMBER_QUOTA_BYTES = 512 * 1024 * 1024
DEFAULT_SOUK_QUOTA_BYTES = 2 * 1024 * 1024 * 1024
CHECK_BATCH_LIMIT = 64
INLINE_DOWNLOAD_LIMIT = 4 * 1024 * 1024
ORPHAN_CHUNK_GRACE_SECONDS = 3600.0

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UPLOAD_ID = re.compile(r"^[0-9a-f]{32}$")
_MIME = re.compile(r"^[\w.+-]{1,64}/[\w.+-]{1,64}$")

_MASK_S = 0x0000D9F003530000
_MASK_L = 0x0000D90003530000


def _build_gear_table() -> tuple[int, ...]:
    # Deterministic 256-entry SplitMix64 gear table for FastCDC boundaries.
    state = 0x9E3779B97F4A7C15
    mask64 = (1 << 64) - 1
    out: list[int] = []
    for _ in range(256):
        state = (state + 0x9E3779B97F4A7C15) & mask64
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & mask64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & mask64
        out.append((z ^ (z >> 31)) & mask64)
    return tuple(out)


GEAR = _build_gear_table()


def next_chunk_size(
    buf: bytes | memoryview,
    start: int,
    end: int,
    *,
    min_size: int = CHUNK_MIN,
    avg_size: int = CHUNK_AVG,
    max_size: int = CHUNK_MAX,
) -> int:
    """Return the FastCDC cut length for buf[start:end]."""
    remaining = end - start
    if remaining <= min_size:
        return remaining
    limit = min(remaining, max_size)
    normal = min(avg_size, limit)
    fp = 0
    mask64 = (1 << 64) - 1
    gear = GEAR
    for offset in range(min_size, normal):
        fp = ((fp << 1) + gear[buf[start + offset]]) & mask64
        if (fp & _MASK_S) == 0:
            return offset + 1
    for offset in range(normal, limit):
        fp = ((fp << 1) + gear[buf[start + offset]]) & mask64
        if (fp & _MASK_L) == 0:
            return offset + 1
    return limit


def chunk_bytes(
    data: bytes,
    *,
    min_size: int = CHUNK_MIN,
    avg_size: int = CHUNK_AVG,
    max_size: int = CHUNK_MAX,
) -> Iterator[tuple[str, bytes]]:
    """Yield (sha256_hex, chunk_bytes) slices across data using FastCDC."""
    view = memoryview(data)
    pos, total = 0, len(data)
    while pos < total:
        size = next_chunk_size(
            view, pos, total, min_size=min_size, avg_size=avg_size, max_size=max_size
        )
        piece = bytes(view[pos : pos + size])
        yield hashlib.sha256(piece).hexdigest(), piece
        pos += size


def _valid_hash(digest: str) -> str:
    if not _HEX64.fullmatch(digest):
        raise ValueError("chunk sha256 must be 64 lowercase hex characters")
    return digest


def _valid_filename(filename: str) -> str:
    if not filename or not filename.isprintable() or len(filename) > 255:
        raise ValueError("filename must be printable and at most 255 characters")
    if filename.replace("\\", "/").split("/")[-1] in {"", ".", ".."}:
        raise ValueError("filename must name a file, not a folder")
    return filename


def _env_quota(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return default


class BlobStream(io.RawIOBase):
    """Streaming BinaryIO reader yielding chunks from BlobStore without full RAM materialization."""

    def __init__(
        self,
        blobs: BlobStore,
        chunk_hashes: Sequence[str],
        *,
        ephemeral_souk: str | None = None,
        ram_key: bytes | None = None,
    ) -> None:
        self._blobs = blobs
        self._hashes = list(chunk_hashes)
        self._eph = ephemeral_souk
        self._ram_key = ram_key
        self._idx = 0
        self._buf = b""
        self._pos = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size < 0:
            parts = [self._buf[self._pos :]]
            self._buf, self._pos = b"", 0
            while self._idx < len(self._hashes):
                parts.append(
                    self._blobs.read_chunk_bytes(
                        self._hashes[self._idx],
                        ephemeral_souk=self._eph,
                        ram_key=self._ram_key,
                    )
                )
                self._idx += 1
            return b"".join(parts)
        out = bytearray()
        while len(out) < size:
            if self._pos >= len(self._buf):
                if self._idx >= len(self._hashes):
                    break
                self._buf = self._blobs.read_chunk_bytes(
                    self._hashes[self._idx],
                    ephemeral_souk=self._eph,
                    ram_key=self._ram_key,
                )
                self._pos = 0
                self._idx += 1
            take = min(size - len(out), len(self._buf) - self._pos)
            out.extend(self._buf[self._pos : self._pos + take])
            self._pos += take
        return bytes(out)


class BlobStore:
    """Content-addressed disk chunk store and immutable upload manifests."""

    def __init__(self, root: Path | None) -> None:
        self._temp: tempfile.TemporaryDirectory[str] | None = None
        if root is None:
            self._temp = tempfile.TemporaryDirectory(prefix="souk-blobs-")
            self.root = Path(self._temp.name)
        else:
            self.root = root
        self.chunks_dir = self.root / "chunks"
        self.owners_dir = self.root / "owners"
        self.ephemeral_dir = self.root / "ephemeral"
        self.uploads_dir = self.root / "uploads"
        self._lock = threading.Lock()
        self._usage_loaded = False
        self._souk_committed: dict[str, int] = {}
        self._person_committed: dict[str, int] = {}
        # Tracks uncommitted chunk bytes per (souk, owner) -> {digest: bytes} so chunk-spam is metered in O(1).
        self._pending_chunks: dict[tuple[str, str], dict[str, int]] = {}
        self._put_calls = 0

    def close(self) -> None:
        if self._temp is not None:
            self._temp.cleanup()
            self._temp = None

    def _chunk_path(self, sha256: str, ephemeral_souk: str | None = None) -> Path:
        digest = _valid_hash(sha256)
        if ephemeral_souk is not None:
            return self.ephemeral_dir / ephemeral_souk / "chunks" / digest[:2] / digest
        return self.chunks_dir / digest[:2] / digest

    def _owner_path(self, sha256: str, ephemeral_souk: str | None = None) -> Path:
        digest = _valid_hash(sha256)
        if ephemeral_souk is not None:
            return self.ephemeral_dir / ephemeral_souk / "owners" / digest[:2] / digest
        return self.owners_dir / digest[:2] / digest

    def _owner_tag(self, souk: str, owner: str) -> str:
        return f"{souk}:{owner}"

    def _read_owners(self, sha256: str, ephemeral_souk: str | None = None) -> set[str]:
        path = self._owner_path(sha256, ephemeral_souk)
        if not path.is_file():
            return set()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        return (
            {str(x) for x in cast("list[object]", raw)}
            if isinstance(raw, list)
            else set()
        )

    def _record_owner(
        self, sha256: str, souk: str, owner: str, ephemeral_souk: str | None = None
    ) -> None:
        tag = self._owner_tag(souk, owner)
        with self._lock:
            owners = self._read_owners(sha256, ephemeral_souk)
            if tag in owners:
                return
            owners.add(tag)
            dest = self._owner_path(sha256, ephemeral_souk)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.parent / f".{sha256}.{secrets.token_hex(6)}.tmp"
            try:
                tmp.write_text(json.dumps(sorted(owners)), encoding="utf-8")
                os.replace(tmp, dest)
            finally:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)

    def _has_owner(
        self, sha256: str, souk: str, owner: str, ephemeral_souk: str | None = None
    ) -> bool:
        return self._owner_tag(souk, owner) in self._read_owners(sha256, ephemeral_souk)

    def _ensure_usage_loaded(self) -> None:
        if self._usage_loaded:
            return
        self._souk_committed.clear()
        self._person_committed.clear()
        if self.uploads_dir.is_dir():
            for path in self.uploads_dir.glob("*.json"):
                try:
                    m = cast(
                        "dict[str, object]",
                        json.loads(path.read_text(encoding="utf-8")),
                    )
                except (OSError, ValueError):
                    continue
                if m.get("granted_from"):
                    continue
                sz = int(cast(int, m.get("size", 0)))
                s_id = str(m.get("souk", ""))
                o_id = str(m.get("owner", ""))
                if s_id:
                    self._souk_committed[s_id] = self._souk_committed.get(s_id, 0) + sz
                if o_id:
                    self._person_committed[o_id] = (
                        self._person_committed.get(o_id, 0) + sz
                    )
        self._usage_loaded = True

    def _pending_bytes_for(
        self, souk: str, owner: str, exclude_digests: set[str] | None = None
    ) -> tuple[int, int]:
        souk_pend = 0
        person_pend = 0
        for (s_id, o_id), chunks in self._pending_chunks.items():
            if s_id != souk and o_id != owner:
                continue
            for d, sz in chunks.items():
                if (
                    exclude_digests is not None
                    and s_id == souk
                    and o_id == owner
                    and d in exclude_digests
                ):
                    continue
                if s_id == souk:
                    souk_pend += sz
                if o_id == owner:
                    person_pend += sz
        return souk_pend, person_pend

    def _usage_bytes(
        self, souk: str, owner: str, exclude_digests: set[str] | None = None
    ) -> tuple[int, int]:
        self._ensure_usage_loaded()
        souk_pend, person_pend = self._pending_bytes_for(souk, owner, exclude_digests)
        souk_total = self._souk_committed.get(souk, 0) + souk_pend
        person_total = self._person_committed.get(owner, 0) + person_pend
        return souk_total, person_total

    def read_chunk_bytes(
        self,
        sha256: str,
        *,
        ephemeral_souk: str | None = None,
        ram_key: bytes | None = None,
    ) -> bytes:
        return self._read_chunk_bytes(
            sha256, ephemeral_souk=ephemeral_souk, ram_key=ram_key
        )

    def _read_chunk_bytes(
        self,
        sha256: str,
        *,
        ephemeral_souk: str | None = None,
        ram_key: bytes | None = None,
    ) -> bytes:
        raw = self._chunk_path(sha256, ephemeral_souk).read_bytes()
        if ephemeral_souk is None:
            return raw
        if ram_key is None:
            raise ValueError("ephemeral upload key unavailable")
        cipher = ChaCha20_Poly1305.new(key=ram_key, nonce=raw[:12])
        return cipher.decrypt_and_verify(raw[12:-16], raw[-16:])

    def _manifest_path(self, upload_id: str) -> Path:
        if not _UPLOAD_ID.fullmatch(upload_id):
            raise ValueError("invalid upload_id")
        return self.uploads_dir / f"{upload_id}.json"

    def check(
        self,
        chunk_hashes: Sequence[str],
        *,
        ephemeral_souk: str | None = None,
        souk: str | None = None,
        owner: str | None = None,
    ) -> list[str]:
        if len(chunk_hashes) > CHECK_BATCH_LIMIT:
            raise ValueError(f"at most {CHECK_BATCH_LIMIT} chunk hashes per check call")
        missing: list[str] = []
        seen: set[str] = set()
        for raw in chunk_hashes:
            digest = _valid_hash(raw)
            if digest in seen:
                continue
            seen.add(digest)
            present = self._chunk_path(digest, ephemeral_souk).is_file()
            if present and souk is not None and owner is not None:
                present = self._has_owner(digest, souk, owner, ephemeral_souk)
            if not present:
                missing.append(digest)
        return missing

    def put_chunk(
        self,
        sha256: str,
        data: bytes,
        *,
        ephemeral_souk: str | None = None,
        ram_key: bytes | None = None,
        souk: str | None = None,
        owner: str | None = None,
    ) -> int:
        digest = _valid_hash(sha256)
        if not data or len(data) > CHUNK_MAX:
            raise ValueError(f"chunk size must be between 1 and {CHUNK_MAX} bytes")
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("chunk sha256 does not match chunk bytes")
        if souk is not None and owner is not None:
            with self._lock:
                self._put_calls += 1
                pending = self._pending_chunks.get((souk, owner), {})
                delta = 0 if digest in pending else len(data)
                if delta > 0:
                    self._check_quotas_locked(souk, owner, delta)
        dest = self._chunk_path(digest, ephemeral_souk)
        if dest.is_file():
            if souk is not None and owner is not None:
                self._record_owner(digest, souk, owner, ephemeral_souk)
                with self._lock:
                    self._pending_chunks.setdefault((souk, owner), {})[digest] = len(
                        data
                    )
            return len(data)
        to_write = data
        if ephemeral_souk is not None:
            if ram_key is None:
                raise ValueError("ephemeral upload key unavailable")
            nonce = os.urandom(12)
            cipher = ChaCha20_Poly1305.new(key=ram_key, nonce=nonce)
            sealed, tag = cipher.encrypt_and_digest(data)
            to_write = nonce + sealed + tag
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.parent / f".{digest}.{secrets.token_hex(6)}.tmp"
        try:
            tmp.write_bytes(to_write)
            os.replace(tmp, dest)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
        if souk is not None and owner is not None:
            self._record_owner(digest, souk, owner, ephemeral_souk)
            with self._lock:
                self._pending_chunks.setdefault((souk, owner), {})[digest] = len(data)
                should_gc = self._put_calls % 256 == 0
            if should_gc:
                self.gc_orphan_chunks()
        return len(data)

    def _check_quotas_locked(
        self,
        souk: str,
        owner: str,
        total_size: int,
        exclude_digests: set[str] | None = None,
    ) -> None:
        member_limit = _env_quota(
            "SOUK_MAX_MEMBER_UPLOAD_BYTES", DEFAULT_MEMBER_QUOTA_BYTES
        )
        souk_limit = _env_quota("SOUK_MAX_SOUK_UPLOAD_BYTES", DEFAULT_SOUK_QUOTA_BYTES)
        souk_used, person_used = self._usage_bytes(souk, owner, exclude_digests)
        if person_used + total_size > member_limit:
            raise ValueError(
                f"upload exceeds global per-member quota ({member_limit} bytes)"
            )
        if souk_used + total_size > souk_limit:
            raise ValueError(
                f"upload exceeds per-Souk storage quota ({souk_limit} bytes)"
            )

    def _check_quotas(
        self,
        souk: str,
        owner: str,
        total_size: int,
        exclude_digests: set[str] | None = None,
    ) -> None:
        with self._lock:
            self._check_quotas_locked(souk, owner, total_size, exclude_digests)

    def commit(
        self,
        *,
        souk: str,
        owner: str,
        filename: str,
        mime_type: str,
        chunk_hashes: Sequence[str],
        total_size: int,
        sha256: str,
        ephemeral_souk: str | None = None,
        ram_key: bytes | None = None,
    ) -> dict[str, object]:
        _valid_filename(filename)
        if not _MIME.fullmatch(mime_type):
            raise ValueError("mime_type must be a media type: type/subtype")
        expected_sha = _valid_hash(sha256)
        if not chunk_hashes:
            raise ValueError("chunk_hashes must be non-empty")
        if total_size <= 0 or total_size > MAX_UPLOAD_BYTES:
            raise ValueError(
                f"total_size must be between 1 and {MAX_UPLOAD_BYTES} bytes"
            )
        valid_digests = {_valid_hash(raw) for raw in chunk_hashes}
        self._check_quotas(souk, owner, total_size, exclude_digests=valid_digests)
        hasher = hashlib.sha256()
        measured = 0
        normalized: list[str] = []
        for raw in chunk_hashes:
            digest = _valid_hash(raw)
            path = self._chunk_path(digest, ephemeral_souk)
            if not path.is_file():
                raise ValueError(f"missing chunk {digest}")
            if self._owner_path(
                digest, ephemeral_souk
            ).is_file() and not self._has_owner(digest, souk, owner, ephemeral_souk):
                raise ValueError(f"missing chunk {digest}")
            raw_bytes = self._read_chunk_bytes(
                digest, ephemeral_souk=ephemeral_souk, ram_key=ram_key
            )
            measured += len(raw_bytes)
            if measured > MAX_UPLOAD_BYTES:
                raise ValueError(f"upload exceeds {MAX_UPLOAD_BYTES} bytes")
            hasher.update(raw_bytes)
            normalized.append(digest)
        if measured != total_size:
            raise ValueError(
                f"total_size {total_size} does not match assembled size {measured}"
            )
        if hasher.hexdigest() != expected_sha:
            raise ValueError("assembled file sha256 does not match declared sha256")
        upload_id = secrets.token_hex(16)
        manifest: dict[str, object] = {
            "upload_id": upload_id,
            "souk": souk,
            "owner": owner,
            "filename": filename,
            "mime_type": mime_type,
            "size": measured,
            "sha256": expected_sha,
            "chunk_hashes": normalized,
        }
        if ephemeral_souk is not None:
            manifest["ephemeral_souk"] = ephemeral_souk
        self._write_manifest(upload_id, manifest)
        with self._lock:
            self._ensure_usage_loaded()
            self._souk_committed[souk] = self._souk_committed.get(souk, 0) + measured
            self._person_committed[owner] = (
                self._person_committed.get(owner, 0) + measured
            )
            pend = self._pending_chunks.get((souk, owner))
            if pend:
                for d in normalized:
                    pend.pop(d, None)
                if not pend:
                    self._pending_chunks.pop((souk, owner), None)
        return {
            "upload_id": upload_id,
            "filename": filename,
            "mime_type": mime_type,
            "size": measured,
            "sha256": expected_sha,
            "chunk_count": len(normalized),
        }

    def _write_manifest(self, upload_id: str, manifest: dict[str, object]) -> None:
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        dest = self._manifest_path(upload_id)
        tmp = self.uploads_dir / f".{upload_id}.tmp"
        tmp.write_text(json.dumps(manifest), encoding="utf-8")
        os.replace(tmp, dest)

    def grant_to_souk(
        self, upload_id: str, *, to_souk: str, owner: str
    ) -> dict[str, object]:
        """Zero-copy read-only grant of a persistent FastCDC upload to a peer Souk."""
        manifest = self.read_manifest(upload_id)
        if manifest.get("ephemeral_souk"):
            raise ValueError("cannot grant an ephemeral upload to another Souk")
        new_id = secrets.token_hex(16)
        granted: dict[str, object] = {
            "upload_id": new_id,
            "souk": to_souk,
            "owner": owner,
            "filename": manifest["filename"],
            "mime_type": manifest["mime_type"],
            "size": manifest["size"],
            "sha256": manifest["sha256"],
            "chunk_hashes": manifest["chunk_hashes"],
            "granted_from": manifest["souk"],
            "granted_upload_id": upload_id,
        }
        self._write_manifest(new_id, granted)
        return {
            "filename": str(manifest["filename"]),
            "mime_type": str(manifest["mime_type"]),
            "upload_id": new_id,
            "sha256": str(manifest["sha256"]),
            "size": int(cast(int, manifest["size"])),
        }

    def delete_upload(
        self, upload_id: str, *, gc_min_age: float = ORPHAN_CHUNK_GRACE_SECONDS
    ) -> bool:
        """Delete one upload manifest and garbage-collect unreferenced persistent chunks."""
        try:
            path = self._manifest_path(upload_id)
        except ValueError:
            return False
        if not path.is_file():
            return False
        try:
            m = cast("dict[str, object]", json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            m = {}
        path.unlink(missing_ok=True)
        with self._lock:
            if self._usage_loaded and not m.get("granted_from"):
                sz = int(cast(int, m.get("size", 0)))
                s_id = str(m.get("souk", ""))
                o_id = str(m.get("owner", ""))
                if s_id:
                    self._souk_committed[s_id] = max(
                        0, self._souk_committed.get(s_id, 0) - sz
                    )
                if o_id:
                    self._person_committed[o_id] = max(
                        0, self._person_committed.get(o_id, 0) - sz
                    )
        self.gc_orphan_chunks(min_age_seconds=gc_min_age)
        return True

    def gc_orphan_chunks(
        self, *, min_age_seconds: float = ORPHAN_CHUNK_GRACE_SECONDS
    ) -> int:
        """Delete persistent chunks unreferenced by any manifest and older than min_age_seconds."""
        if not self.chunks_dir.is_dir():
            return 0
        referenced: set[str] = set()
        if self.uploads_dir.is_dir():
            for path in self.uploads_dir.glob("*.json"):
                try:
                    m = cast(
                        "dict[str, object]",
                        json.loads(path.read_text(encoding="utf-8")),
                    )
                except (OSError, ValueError):
                    continue
                if m.get("ephemeral_souk"):
                    continue
                hashes = m.get("chunk_hashes")
                if isinstance(hashes, list):
                    referenced.update(str(h) for h in cast("list[object]", hashes))
        cutoff = time.time() - max(0.0, min_age_seconds)
        removed = 0
        removed_digests: set[str] = set()
        for chunk in self.chunks_dir.rglob("*"):
            if not chunk.is_file() or chunk.name.startswith("."):
                continue
            digest = chunk.name
            if digest in referenced:
                continue
            try:
                if min_age_seconds > 0 and chunk.stat().st_mtime > cutoff:
                    continue
                chunk.unlink(missing_ok=True)
                self._owner_path(digest).unlink(missing_ok=True)
                removed_digests.add(digest)
                removed += 1
            except OSError:
                continue
        if removed_digests:
            with self._lock:
                for key in list(self._pending_chunks):
                    pend = self._pending_chunks[key]
                    for d in removed_digests:
                        pend.pop(d, None)
                    if not pend:
                        self._pending_chunks.pop(key, None)
        return removed

    def erase_souk(self, souk: str) -> None:
        """Delete a Souk's ephemeral chunks, upload manifests, and GC newly orphaned chunks."""
        eph = self.ephemeral_dir / souk
        if eph.exists():
            shutil.rmtree(eph, ignore_errors=True)
        with self._lock:
            for key in [k for k in self._pending_chunks if k[0] == souk]:
                self._pending_chunks.pop(key, None)
        if not self.uploads_dir.is_dir():
            return
        for path in self.uploads_dir.glob("*.json"):
            try:
                manifest = cast(
                    "dict[str, object]", json.loads(path.read_text(encoding="utf-8"))
                )
            except (OSError, ValueError):
                continue
            if manifest.get("souk") == souk:
                path.unlink(missing_ok=True)
                with self._lock:
                    if self._usage_loaded and not manifest.get("granted_from"):
                        sz = int(cast(int, manifest.get("size", 0)))
                        o_id = str(manifest.get("owner", ""))
                        self._souk_committed[souk] = max(
                            0, self._souk_committed.get(souk, 0) - sz
                        )
                        if o_id:
                            self._person_committed[o_id] = max(
                                0, self._person_committed.get(o_id, 0) - sz
                            )
        self.gc_orphan_chunks()

    def open_stream(
        self, upload_id: str, *, ram_key: bytes | None = None
    ) -> BlobStream:
        """Return a streaming BinaryIO reader for upload_id without full RAM assembly."""
        manifest = self.read_manifest(upload_id)
        hashes = cast("list[str]", manifest["chunk_hashes"])
        eph = cast("str | None", manifest.get("ephemeral_souk"))
        return BlobStream(self, hashes, ephemeral_souk=eph, ram_key=ram_key)

    def read_manifest(self, upload_id: str) -> dict[str, object]:
        path = self._manifest_path(upload_id)
        if not path.is_file():
            raise ValueError("unknown upload_id")
        return cast("dict[str, object]", json.loads(path.read_text(encoding="utf-8")))

    def read_bytes(self, upload_id: str, *, ram_key: bytes | None = None) -> bytes:
        manifest = self.read_manifest(upload_id)
        hashes = cast("list[str]", manifest["chunk_hashes"])
        eph = cast("str | None", manifest.get("ephemeral_souk"))
        return b"".join(
            self._read_chunk_bytes(h, ephemeral_souk=eph, ram_key=ram_key)
            for h in hashes
        )

    def read_chunk(
        self, upload_id: str, chunk_index: int, *, ram_key: bytes | None = None
    ) -> tuple[str, bytes, int]:
        manifest = self.read_manifest(upload_id)
        hashes = cast("list[str]", manifest["chunk_hashes"])
        if chunk_index < 0 or chunk_index >= len(hashes):
            raise ValueError("chunk_index out of range")
        digest = hashes[chunk_index]
        eph = cast("str | None", manifest.get("ephemeral_souk"))
        data = self._read_chunk_bytes(digest, ephemeral_souk=eph, ram_key=ram_key)
        return digest, data, len(hashes)
