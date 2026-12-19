# The Docker client for the gVisor sandbox provider (SOUK_SANDBOX_PROVIDER=gvisor).
FROM buildpack-deps:trixie@sha256:8db3a3d1e68e0a88ed31c2256d0c0e3b127f80685e6b1f3a9bb31e22638b5e7b AS docker-cli
ARG SOURCE_DATE_EPOCH
RUN curl -fsSL --max-time 120 -o /tmp/docker.tgz https://download.docker.com/linux/static/stable/x86_64/docker-28.5.2.tgz \
    && echo 'ea90cfd12e1eeb12aa1c971741adb8bd4ed88e2a574eaac13f5029a1dbc6300d  /tmp/docker.tgz' | sha256sum -c - \
    && tar -xzf /tmp/docker.tgz -C /tmp docker/docker \
    && touch -d "@$SOURCE_DATE_EPOCH" /tmp/docker/docker

# teep, the attested-provider proxy the compose runs beside the host (SOUK_TEEP), from a pinned commit.
FROM golang:1.26.4-bookworm@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b AS teep
ARG SOURCE_DATE_EPOCH
ARG TEEP_COMMIT=94baaecb8a9f398eb0e9379ef013bc6c1f1ab65b
WORKDIR /build/teep
COPY --from=souk /deploy/host/teep-aci-accelerator.patch /build/
RUN git init -q && git fetch -q --depth 1 https://github.com/amiller/teep "$TEEP_COMMIT" && git checkout -q FETCH_HEAD \
    && git apply /build/teep-aci-accelerator.patch \
    && CGO_ENABLED=0 GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false \
       -ldflags "-buildid= -X main.Version=$TEEP_COMMIT -X main.Commit=$TEEP_COMMIT" -o /teep ./cmd/teep \
    && touch -d "@$SOURCE_DATE_EPOCH" /teep

FROM python:3.13-slim-trixie@sha256:9d2e5553305c7c7b0097999bb17187c69b921ccd6bc9d40e4bb5ebe652c00285 AS builder
COPY --from=ghcr.io/astral-sh/uv:0.12.5@sha256:e85be844203885286c60ffad8a858d48afb6c5a5c237ca0e67f12e74b8f174b1 /uv /bin/uv
ARG SOURCE_DATE_EPOCH
ENV UV_COMPILE_BYTECODE=0 PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /build
COPY --from=souk /deploy/host/requirements.txt /deploy/host/near-requirements.txt /build/
RUN test -n "$SOURCE_DATE_EPOCH" \
    && grep -q -- '--hash=sha256:' /build/requirements.txt \
    && uv venv /app/.venv \
    && uv pip install --no-config --python /app/.venv/bin/python --require-hashes --only-binary :all: -r /build/requirements.txt \
    && uv venv /app/near \
    && uv pip install --no-config --python /app/near/bin/python --require-hashes --only-binary :all: -r /build/near-requirements.txt
COPY --from=souk /host/*.py /host/commit.txt /souk/host/
COPY --from=souk /model-router/model_router.py /souk/model-router/
COPY --from=souk /kit/credits /souk/kit/credits
COPY --from=souk /kit/diagnostics /souk/kit/diagnostics
COPY --from=souk /kit/relay /souk/kit/relay
COPY --from=souk /connector /souk/connector
COPY --from=souk /deploy/host/seccomp-probe.sh /souk/deploy/host/
# eth-abi, eth-rlp and hexbytes each ship a top-level docs/ whose files overlap; removing them
# keeps the rebuilt layer byte-identical regardless of install order.
RUN rm -rf /app/.venv/lib/python3.13/site-packages/docs /app/near/lib/python3.13/site-packages/docs \
    && rm -rf /souk/kit/*/tests \
    && find /app /souk -type d -name __pycache__ -prune -exec rm -rf {} + \
    && find /app /souk -type f -name '*.pyc' -delete \
    && PYTHONHASHSEED=0 /app/.venv/bin/python -m compileall -q --invalidation-mode unchecked-hash /app /souk \
    && find /app /souk -type d -exec chmod 755 {} + \
    && find /app /souk -type f -exec chmod 644 {} + \
    && find /app/.venv/bin /app/near/bin -type f -exec chmod 755 {} + \
    && chmod -R a+rX /app /souk \
    && find /app /souk -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

FROM python:3.13-slim-trixie@sha256:9d2e5553305c7c7b0097999bb17187c69b921ccd6bc9d40e4bb5ebe652c00285
ARG SOURCE_DATE_EPOCH
ENV UV_COMPILE_BYTECODE=0 PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1 \
    PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH=/souk/host:/souk/kit/credits:/souk/kit/diagnostics:/souk/kit/relay:/souk \
    SOUK_RUNTIME=slim SOUK_ATTESTATION_PYTHON=/app/near/bin/python
RUN test -f /usr/lib/x86_64-linux-gnu/libseccomp.so.2 \
    && python -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")' \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/souk \
    && touch -d "@$SOURCE_DATE_EPOCH" /var/lib/souk
COPY --from=builder /app /app
COPY --from=builder /souk /souk
COPY --from=docker-cli /tmp/docker/docker /usr/local/bin/docker
COPY --from=teep /teep /usr/local/bin/teep
RUN python -c "import importlib.util; assert importlib.util.find_spec('managed_agent_runtime') is None; import serve, browser_fetch, searxng_search; assert serve.use_slim_runtime() is True" \
    && /app/near/bin/python -I -c "import nearai_inference_sdk" \
    && teep version \
    && install -d -o 10001 -g 10001 -m 0700 /router-secret
USER 10001:10001
WORKDIR /souk
EXPOSE 8769
ENTRYPOINT ["python", "/souk/host/serve.py"]
