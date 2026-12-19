"""Test-only multipart port fixture, trimmed from the runtime's tests; never evidence for S3 durability."""

from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from hashlib import sha256
from uuid import uuid4

from managed_agent_runtime.ports.object_store import (
    MultipartIdentity,
    MultipartNotFound,
    MultipartPart,
    MultipartPartsPage,
    MultipartUploadsPage,
    ObjectNotFound,
    ObjectStoreError,
)
from pydantic import SecretStr


class AttachmentObjects:
    def __init__(self):
        self.uploads = {}
        self.objects = {}

    @asynccontextmanager
    async def reuse_connections(self) -> AsyncIterator[None]:
        # Newer run workers hold S3ObjectStore's shared-client scope for their life; a fixture has none to share.
        yield

    async def initiate(self, *, bucket, key):
        upload_id = str(uuid4())
        self.uploads[upload_id] = (key, {})
        return upload_id

    def upload_part(self, upload_id, part_number, body):
        if upload_id not in self.uploads:
            raise MultipartNotFound()
        self.uploads[upload_id][1][part_number] = (body, sha256(body).hexdigest())

    async def list_parts(self, *, bucket, key, upload_id, marker, limit):
        if upload_id not in self.uploads:
            raise MultipartNotFound()
        actual, parts = self.uploads[upload_id]
        assert actual == key
        selected = sorted(n for n in parts if n > marker)
        chosen = selected[:limit]
        return MultipartPartsPage(
            tuple(MultipartPart(n, len(parts[n][0]), parts[n][1]) for n in chosen),
            chosen[-1] if len(selected) > limit else None,
        )

    async def list_uploads(self, *, bucket, key, key_marker, upload_marker):
        selected = tuple(
            MultipartIdentity(k, u)
            for u, (k, _) in sorted(self.uploads.items())
            if k == key
        )
        return MultipartUploadsPage(selected, None, None)

    async def complete_multipart(self, *, bucket, key, upload_id, parts):
        if upload_id not in self.uploads:
            raise MultipartNotFound()
        stored = self.uploads[upload_id][1]
        if any(stored[p.part_number][1] != p.etag for p in parts):
            raise ObjectStoreError("ETag no longer matches frozen manifest")
        self.objects[key] = b"".join(stored[p.part_number][0] for p in parts)
        del self.uploads[upload_id]

    async def abort_multipart(self, *, bucket, key, upload_id):
        self.uploads.pop(upload_id, None)

    async def presign_part(self, **kwargs):
        return SecretStr(
            f"https://private.example/{kwargs['key']}?upload={kwargs['upload_id']}&part={kwargs['part_number']}&expires={int(kwargs['expires_at'].timestamp())}"
        )

    async def put(self, *, bucket, key, data, content_type="application/octet-stream"):
        self.objects[key] = data

    async def get(self, *, bucket, key):
        if key not in self.objects:
            raise ObjectNotFound()
        return self.objects[key]

    async def head_size(self, *, bucket, key):
        return len(await self.get(bucket=bucket, key=key))

    async def stream(self, *, bucket, key, byte_range=None) -> AsyncGenerator[bytes]:
        data = await self.get(bucket=bucket, key=key)
        if byte_range is not None:
            data = data[byte_range.first : byte_range.last + 1]
        yield data
