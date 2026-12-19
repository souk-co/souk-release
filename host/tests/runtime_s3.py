"""Real S3 gate and exact-key cleanup; credentials are supplied by the operator."""

import asyncio
import os
import warnings
from contextlib import contextmanager

S3_ENV = (
    "WORKSPACE_OBJECT_STORE_ENDPOINT",
    "WORKSPACE_OBJECT_STORE_REGION",
    "WORKSPACE_OBJECT_STORE_ACCESS_KEY_ID",
    "WORKSPACE_OBJECT_STORE_SECRET_ACCESS_KEY",
    "WORKSPACE_BUCKET",
    "ATTACHMENT_BUCKET",
    "OPERATION_BUCKET",
)


def require_s3():
    import pytest

    missing = [name for name in S3_ENV if not os.environ.get(name)]
    if missing:
        pytest.skip("S3 requires " + ", ".join(missing))


@contextmanager
def clean_objects(monkeypatch, *, enabled):
    if not enabled:
        yield
        return
    from managed_agent_runtime.object_stores.s3 import S3ObjectStore

    # Delete only the exact keys this run wrote, failed uploads included; never a shared bucket or prefix.
    keys = set()
    for name in ("put", "initiate"):
        original = getattr(S3ObjectStore, name)

        async def tracked(self, *, bucket, key, _original=original, **kwargs):
            keys.add((bucket, key))
            return await _original(self, bucket=bucket, key=key, **kwargs)

        monkeypatch.setattr(S3ObjectStore, name, tracked)

    async def cleanup():
        from aiobotocore.session import get_session
        from botocore.exceptions import ClientError

        async with get_session().create_client(
            "s3",
            endpoint_url=os.environ["WORKSPACE_OBJECT_STORE_ENDPOINT"],
            region_name=os.environ["WORKSPACE_OBJECT_STORE_REGION"],
            aws_access_key_id=os.environ["WORKSPACE_OBJECT_STORE_ACCESS_KEY_ID"],
            aws_secret_access_key=os.environ[
                "WORKSPACE_OBJECT_STORE_SECRET_ACCESS_KEY"
            ],
        ) as client:
            for bucket, key in keys:
                try:
                    await client.delete_object(Bucket=bucket, Key=key)
                except ClientError as exc:
                    warnings.warn(
                        f"S3 cleanup delete_object: {exc.response['Error']['Code']}",
                        stacklevel=2,
                    )

                for operation, result_names in (
                    ("list_object_versions", ("Versions", "DeleteMarkers")),
                    ("list_multipart_uploads", ("Uploads",)),
                ):
                    try:
                        async for page in client.get_paginator(operation).paginate(
                            Bucket=bucket, Prefix=key
                        ):
                            for result_name in result_names:
                                for item in page.get(result_name, ()):
                                    if item["Key"] != key:
                                        continue
                                    if result_name == "Uploads":
                                        await client.abort_multipart_upload(
                                            Bucket=bucket,
                                            Key=key,
                                            UploadId=item["UploadId"],
                                        )
                                    else:
                                        await client.delete_object(
                                            Bucket=bucket,
                                            Key=key,
                                            VersionId=item["VersionId"],
                                        )
                    except ClientError as exc:
                        warnings.warn(
                            f"S3 cleanup {operation}: {exc.response['Error']['Code']}; exact-key cleanup may be incomplete",
                            stacklevel=2,
                        )

    try:
        yield
    finally:
        try:
            asyncio.run(cleanup())
        except Exception as exc:
            warnings.warn(f"S3 cleanup incomplete: {type(exc).__name__}", stacklevel=2)
