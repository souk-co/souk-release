"""Test-only provider, media and multipart fixtures; no production fallback."""

import os
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from unittest.mock import patch

import httpx


@contextmanager
def fixture_injection(local_url, objects, *, fake_model, fake_web):
    from managed_agent_runtime import attachment_container
    from managed_agent_runtime.adapters import (
        provider_egress,
        web_http,
    )
    from managed_agent_runtime.embedding import create_message_media_service

    with ExitStack() as stack:
        if objects is not None and fake_model:
            from docker_sandbox import WORKSPACE_TOOLS, DockerSandboxProvider
            from managed_agent_runtime import run_delivery_container
            from managed_agent_runtime.sandboxes import image
            from managed_agent_runtime.services import sandbox_startup

            async def workspace_objects(settings, *, verify):
                return objects

            def sandbox(settings):
                return DockerSandboxProvider(
                    io_timeout_seconds=settings.sandbox_command_timeout_seconds
                )

            stack.enter_context(
                patch.object(
                    run_delivery_container,
                    "_verified_workspace_objects",
                    workspace_objects,
                )
            )
            if os.environ.get("SOUK_SANDBOX_PROVIDER") != "gvisor":
                stack.enter_context(
                    patch.object(
                        run_delivery_container, "_default_sandbox_provider", sandbox
                    )
                )
            # Fixture compute checks real versions of its workspace-only image subset.
            for module in (
                ()
                if os.environ.get("SOUK_SANDBOX_PROVIDER") == "gvisor"
                else (image, sandbox_startup)
            ):
                stack.enter_context(
                    patch.object(module, "REQUIRED_TOOLS", WORKSPACE_TOOLS)
                )

        if objects is not None:
            stack.enter_context(
                patch.object(
                    attachment_container, "attachment_objects", lambda settings: objects
                )
            )

            def media(settings, database, **options):
                return create_message_media_service(
                    settings.model_copy(
                        update={
                            "workspace_object_store_endpoint": "https://fixture.invalid",
                            "workspace_object_store_access_key_id": settings.attachment_token_signing_key,
                            "workspace_object_store_secret_access_key": settings.attachment_token_signing_key,
                        }
                    ),
                    database,
                    **options,
                )

            stack.enter_context(
                patch.object(
                    attachment_container, "create_message_media_service", media
                )
            )

        if fake_model:
            # managed_agent_runtime/adapters/provider_egress.py: HTTPS/public-IP policy rejects local fixture; redirect ONLY synthetic endpoint.
            prepare = provider_egress.ProviderEgressPolicy.prepare_endpoint
            clients = provider_egress.ProviderEgressPolicy.openai_clients

            async def prepared(self, endpoint):
                if str(getattr(endpoint, "base_url", "")).startswith(
                    "https://host-fixture.invalid/"
                ):
                    return endpoint
                return await prepare(self, endpoint)

            class LocalTransport(httpx.AsyncHTTPTransport):
                async def handle_async_request(self, request):
                    request.url = httpx.URL(local_url + request.url.raw_path.decode())
                    return await super().handle_async_request(request)

            async def local_clients(self, endpoint):
                if not str(endpoint.base_url).startswith(
                    "https://host-fixture.invalid/"
                ):
                    return await clients(self, endpoint)
                lease = provider_egress.OpenAIClientLease(
                    endpoint=endpoint,
                    async_client=httpx.AsyncClient(
                        transport=LocalTransport(),
                        timeout=self.runtime_request_timeout_seconds,
                    ),
                    sync_client=httpx.Client(),
                    _owner=self,
                )
                self._leases.append(lease)
                return lease

            stack.enter_context(
                patch.object(
                    provider_egress.ProviderEgressPolicy, "prepare_endpoint", prepared
                )
            )
            stack.enter_context(
                patch.object(
                    provider_egress.ProviderEgressPolicy,
                    "openai_clients",
                    local_clients,
                )
            )
        if fake_web:
            pinned = web_http.pinned_https_client

            async def local_web(url, *, timeout_seconds):
                if url.startswith(local_url):
                    return httpx.AsyncClient(timeout=timeout_seconds)
                return await pinned(url, timeout_seconds=timeout_seconds)

            stack.enter_context(
                patch.object(web_http, "pinned_https_client", local_web)
            )
        yield


class FixtureProbe:
    # managed_agent_runtime/services/provider_connections.py: synthetic capability evidence; NOT a live image nonce verification.
    async def prepare_endpoint(self, endpoint):
        return endpoint

    async def probe(self, **kwargs):
        from managed_agent_runtime.contracts.provider_connections import (
            ProviderCapabilityRecord,
        )

        return ProviderCapabilityRecord(
            native_tool_calling=True,
            structured_output=False,
            streaming=False,
            context_limit_tokens=None,
            context_limit_source="unknown",
            reports_usage=True,
            reports_prompt_cache_usage=False,
            error_semantics="openai_compatible",
            rate_limit_semantics="unavailable",
            image_input=[
                {
                    "mime": "image/png",
                    "status": "supported",
                    "verified_at": datetime.now(UTC),
                }
            ],
        )


def fixture_provider():
    from managed_agent_runtime.contracts.provider_connections import (
        OpenAICompatibleProviderEndpoint,
    )
    from runtime_session import ProviderChoice

    return ProviderChoice(
        endpoint=OpenAICompatibleProviderEndpoint(
            base_url="https://host-fixture.invalid/v1"
        ),
        model=os.environ.get("PROVIDER_MODEL", "host-scripted"),
        credential="local-dummy",
        streaming_mode="disabled",
        probe=FixtureProbe(),
    )


def install(monkeypatch):
    import runtime_session
    from runtime_objects import AttachmentObjects

    class FixtureObjects(AttachmentObjects):
        async def put(
            self, *, bucket, key, data, content_type="application/octet-stream"
        ):
            await super().put(
                bucket=bucket,
                key=key,
                data=data if isinstance(data, bytes) else data.read(),
                content_type=content_type,
            )

    current = []
    initialize = runtime_session.RuntimeSession.__init__
    original_start = runtime_session.RuntimeSession.start
    original_execute = runtime_session.RuntimeSession.execute
    original_upload = runtime_session.RuntimeSession.upload_parts
    original_attachment = runtime_session.RuntimeSession.attachment

    def init(self, *, local_url, real=False):
        from serve import provider_from_env

        initialize(self, provider=provider_from_env() if real else fixture_provider())
        self.local_url, self.real = local_url, real
        self.real_web = False
        self.fixture_objects = not self.settings.workspace_object_store_configured
        self.objects = FixtureObjects() if self.fixture_objects else None
        if self.fixture_objects and not self.real:
            self.settings = self.settings.model_copy(
                update={
                    "workspace_bucket": "host-fixture",
                    "workspace_object_store_endpoint": "https://fixture.invalid",
                    "workspace_object_store_access_key_id": self.settings.attachment_token_signing_key,
                    "workspace_object_store_secret_access_key": self.settings.attachment_token_signing_key,
                    **(
                        {"e2b_api_key": self.settings.attachment_token_signing_key}
                        if self.sandbox_provider is None
                        else {}
                    ),
                }
            )
        current[:] = [self]

    @contextmanager
    def injected(*args, **kwargs):
        session = current[0]
        with (
            fixture_injection(
                session.local_url,
                session.objects if session.fixture_objects else None,
                fake_model=not session.real,
                fake_web=not session.real_web,
            ),
        ):
            yield

    async def upload(self, service, principal, agent, ident, key, data):
        if not self.fixture_objects:
            return await original_upload(
                self, service, principal, agent, ident, key, data
            )
        record = await service.store.get(
            principal, agent_id=agent.agent_id, attachment_id=ident
        )
        self.objects.upload_part(record.attempt.upload_id, 1, data)
        return None

    monkeypatch.setattr(runtime_session.RuntimeSession, "__init__", init)
    monkeypatch.setattr(runtime_session.RuntimeSession, "upload_parts", upload)

    async def start(self, *args, **kwargs):
        with injected():
            result = await original_start(self, *args, **kwargs)
        if self.sandbox_provider is not None:
            assert self.settings.e2b_api_key is None
        return result

    async def execute(self, *args, **kwargs):
        with injected():
            return await original_execute(self, *args, **kwargs)

    async def attachment(self, *args, **kwargs):
        with injected():
            return await original_attachment(self, *args, **kwargs)

    monkeypatch.setattr(runtime_session.RuntimeSession, "start", start)
    monkeypatch.setattr(runtime_session.RuntimeSession, "execute", execute)
    monkeypatch.setattr(runtime_session.RuntimeSession, "attachment", attachment)
