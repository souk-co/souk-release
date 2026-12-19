"""Render an environment's measured configuration; encrypted env contains secrets only."""

import argparse
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
HANDOVER_PROTOCOL = "SOUK_HANDOVER_PROTOCOL: '5'"
TRACE_POSTGRES_IMAGE = "postgres:16.15-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"


def metadata(environment):
    values = {}
    for line in (HERE / f"metadata.{environment}.env").read_text().splitlines():
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            if key in values:
                raise ValueError(f"duplicate metadata key: {key}")
            values[key] = value
    return values


def secret_keys():
    keys = (HERE / "secrets.txt").read_text().splitlines()
    if len(set(keys)) != len(keys) or not keys:
        raise ValueError("empty or duplicate secret allowlist")
    for key in keys:
        if not re.fullmatch(
            r"[A-Z][A-Z0-9_]*(?:PASSWORD|API_KEY|ENCRYPTION_KEY|SESSION_KEY|SIGNING_KEY|ACCESS_KEY_ID|ACCESS_KEY)"
            r"|SES_SMTP_USERNAME|CPANEL_(?:HOST|USER|TOKEN)|CLOUDFLARE_API_TOKEN"
            r"|DSTACK_DOCKER_(?:REGISTRY|USERNAME)"
            r"|SEALED_STORE_(?:ENDPOINT|REGION)",
            key,
        ):
            raise ValueError(f"non-secret in allowlist: {key}")
    return keys


INTERPOLATION = r"(?<!\$)\$\{([^}]+)\}"


def check_measured(text):
    keys = set(secret_keys())
    for reference in re.findall(INTERPOLATION, text):
        key, separator, _ = reference.partition(":?")
        if key not in keys or not separator:
            raise ValueError(f"unmeasured or optional interpolation: {reference}")


def environment_secrets(text):
    """The secrets a rendered compose takes, in allowlist order: its dstack allowed_envs.
    Registry credentials are consumed by dstack, not a container."""
    used = {
        reference.split(":?", 1)[0] for reference in re.findall(INTERPOLATION, text)
    }
    return [k for k in secret_keys() if k in used or k.startswith("DSTACK_DOCKER_")]


def secrets_for(environment):
    """An environment's secrets come from its metadata alone, not the image or sandbox build."""
    return environment_secrets(
        render(environment, "0" * 64, f"{SANDBOX_IMAGE}@sha256:{'0' * 64}")
    )


HOST_SETTINGS = (
    "SOUK_TRACE_SINK",
    "SOUK_OPERATOR_TOKEN_SHA256",
    "SOUK_OPERATOR_READ",
    "SOUK_STATS_TOKEN_SHA256",
    "SOUK_OPS_TOKEN_SHA256",
    "SES_SMTP_HOST",
    "SES_SMTP_PORT",
    "SOUK_SANDBOX_PROVIDER",
    "SOUK_SANDBOX_RUNTIME",
    "SOUK_SANDBOX_ENDPOINTS",
    "SOUK_SANDBOX_POOL",
    "SOUK_PHALA_CONTROL_PROXY_URL",
    "SOUK_PROVIDER_ATTESTATION",
    "SOUK_WEB_FETCH",
    "SOUK_ATTEST_PROXY",
    "SOUK_GITHUB",
    "SOUK_OAUTH_CALLBACKS",
)
GITHUB_SECRETS = ("SOUK_GITHUB_WEBHOOK_SIGNING_KEY", "SOUK_GITHUB_APP_SIGNING_KEY")

SANDBOX_IMAGE = "ghcr.io/souk-co/souk-host"
DOCKER_SOCKET_GID = {"dstack-0.6.1": "102", "dstack-0.6.5": "102"}
VERIFIER_IMAGE = "docker.io/dstacktee/dstack-verifier:0.5.11@sha256:a000adea64ba689c8949647bfaa034e56b3e1f537ddf6ae97182abb95e7f560d"


def gvisor(text, image, os_image, slots_max):
    """Docker access for the host, the sandbox image pulled with the compose (it is measured), and
    what the host needs to use sandbox CVMs: its dstack key and a quote verifier."""
    if not re.fullmatch(rf"{SANDBOX_IMAGE}@sha256:[0-9a-f]{{64}}", image):
        raise ValueError("gVisor sandbox image must be pinned by digest")
    if os_image not in DOCKER_SOCKET_GID:
        raise ValueError(f"gVisor is not set up for {os_image}")
    text = quote_verifier(text)
    edits = (
        (
            "\nvolumes:\n",
            f"  sandbox-image:\n    image: {image}\n    network_mode: none\n    entrypoint: [/bin/true]\n"
            "\nvolumes:\n",
        ),
        (
            "      RUN_WORKER_CONCURRENCY: '2'\n",
            f"      RUN_WORKER_CONCURRENCY: '{slots_max}'\n",
        ),
        (
            "      SOUK_RUNTIME: slim\n",
            f"      SOUK_RUNTIME: slim\n      SOUK_SANDBOX_IMAGE: {image}\n",
        ),
        (
            "    - /var/run/dstack.sock:/var/run/dstack.sock\n    depends_on:\n",
            "    - /var/run/dstack.sock:/var/run/dstack.sock\n    - /var/run/docker.sock:/var/run/docker.sock\n"
            f"    group_add:\n    - '{DOCKER_SOCKET_GID[os_image]}'\n"
            "    depends_on:\n"
            "      sandbox-image:\n        condition: service_completed_successfully\n",
        ),
    )
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


def cgroup_stats(text):
    """Dev: the CVM's cgroup tree, read-only, in the host, which logs each service's memory and CPU."""
    edits = (
        (
            "    - /var/run/docker.sock:/var/run/docker.sock\n",
            "    - /var/run/docker.sock:/var/run/docker.sock\n    - /sys/fs/cgroup:/cvm-cgroup:ro\n",
        ),
        (
            "      SOUK_ENV: __SOUK_ENV__\n",
            "      SOUK_ENV: __SOUK_ENV__\n      SOUK_CGROUP_ROOT: /cvm-cgroup\n",
        ),
    )
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


def quote_verifier(text):
    """The dstack verifier for sandbox and browser CVMs, plus the host's dstack socket."""
    edits = (
        (
            "\nvolumes:\n",
            f"  sandbox-verifier:\n    image: {VERIFIER_IMAGE}\n    restart: unless-stopped\n"
            "    read_only: true\n    cap_drop: [ALL]\n    cap_add: [CHOWN, FOWNER]\n    security_opt: ['no-new-privileges:true']\n"
            "    network_mode: service:net\n    tmpfs: [/tmp]\n"
            "    healthcheck:\n      test: [CMD, curl, -fsS, -o, /dev/null, 'http://127.0.0.1:8091/health']\n"
            "      interval: 15s\n      timeout: 3s\n      retries: 3\n      start_period: 60s\n      start_interval: 1s\n"
            "    environment:\n      DSTACK_VERIFIER_ADDRESS: 127.0.0.1\n      DSTACK_VERIFIER_PORT: '8091'\n"
            "    volumes:\n    - sandbox-verifier-cache:/tmp/dstack-verifier\n"
            "\nvolumes:\n  sandbox-verifier-cache:\n",
        ),
        (
            "    - souk-store-__SOUK_DATA_EPOCH__:/var/lib/souk\n    depends_on:\n",
            "    - souk-store-__SOUK_DATA_EPOCH__:/var/lib/souk\n    - /var/run/dstack.sock:/var/run/dstack.sock\n"
            "    depends_on:\n      sandbox-verifier:\n        condition: service_healthy\n",
        ),
    )
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


def trace_database(text):
    """Optional consent-gated debug trace Postgres on Dev and Staging (absent on Prod)."""
    password = "${POSTGRES_PASSWORD:?Supply POSTGRES_PASSWORD}"
    edits = (
        (
            "\nvolumes:\n",
            f"  traces-postgres:\n    image: {TRACE_POSTGRES_IMAGE}\n    environment:\n      POSTGRES_DB: traces\n"
            f"      POSTGRES_USER: traces\n      POSTGRES_PASSWORD: {password}\n"
            "    volumes:\n    - traces-postgres:/var/lib/postgresql/data\n"
            "    healthcheck:\n      test: [CMD, pg_isready, -h, 127.0.0.1, -p, '5433', -U, traces, -d, traces]\n"
            "      interval: 15s\n      timeout: 3s\n      retries: 3\n      start_period: 60s\n      start_interval: 1s\n"
            "    network_mode: service:net\n"
            "    command: [postgres, -c, listen_addresses=127.0.0.1, -c, port=5433]\n"
            "    restart: unless-stopped\n"
            "\nvolumes:\n  traces-postgres:\n",
        ),
        (
            "      SOUK_RUNTIME: slim\n",
            "      SOUK_RUNTIME: slim\n"
            f"      SOUK_TRACE_DATABASE_URL: postgresql://traces:{password}@127.0.0.1:5433/traces\n",
        ),
        (
            "      souk-data-owner:\n        condition: service_completed_successfully\n",
            "      souk-data-owner:\n        condition: service_completed_successfully\n"
            "      traces-postgres:\n        condition: service_healthy\n",
        ),
    )
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


def store_backup(text, mode):
    """Seal and upload host.sqlite3 every 5 minutes under a dstack-derived key into OPERATION_BUCKET."""
    if mode not in ("on", "restore"):
        raise ValueError("SOUK_PG_BACKUP / SOUK_STORE_BACKUP must be on or restore")
    edits = [
        (
            "      SOUK_DATA: /var/lib/souk\n",
            f"      SOUK_DATA: /var/lib/souk\n      SOUK_STORE_BACKUP: '{mode}'\n",
        )
    ]
    host = "    - souk-store-__SOUK_DATA_EPOCH__:/var/lib/souk\n    depends_on:\n"
    if host in text:
        socket = "    - /var/run/dstack.sock:/var/run/dstack.sock\n"
        edits.append((host, host.replace("    depends_on", socket + "    depends_on")))
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


CERTBOT_CLOUDFLARE = (
    "attrs==26.1.0 --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309",
    "certbot-dns-cloudflare==4.0.0 --hash=sha256:b4ab718b9ca946fc4558dcb7b79c3ef0a12ab049fdeb29bccbd1fafa48aebff0",
    "cloudflare==2.19.4 --hash=sha256:3b6000a01a237c23bccfdf6d20256ea5111ec74a826ae9e74f9f0e5bb5b2383f",
    "jsonlines==4.0.0 --hash=sha256:185b334ff2ca5a91362993f42e83588a360cf95ce4b71a73548502bda52a7c55",
    "pyyaml==6.0.3 --hash=sha256:b8bb0864c5a28024fac8a632c443c87c5aa6f215c0b126c449ae1a150412f31d",
)


def cloudflare_ingress(text):
    """The ingress writes its records and ACME challenges through Cloudflare's API instead of cPanel's."""
    cpanel = "".join(
        f'      CPANEL_{k}: "${{CPANEL_{k}:?CPANEL_{k} must be supplied through encrypted env}}"\n'
        for k in ("HOST", "USER", "TOKEN")
    )
    token = '      CLOUDFLARE_API_TOKEN: "${CLOUDFLARE_API_TOKEN:?CLOUDFLARE_API_TOKEN must be supplied through encrypted env}"\n'
    start = '        exec /scripts/entrypoint.sh "$$@"\n'
    install = (
        "        /opt/app-venv/bin/pip install -q --no-cache-dir --disable-pip-version-check --no-deps"
        " --require-hashes --no-build-isolation -r /dev/stdin <<'SOUK_CERTBOT_CLOUDFLARE'\n"
        + "".join(f"        {line}\n" for line in CERTBOT_CLOUDFLARE)
        + "        SOUK_CERTBOT_CLOUDFLARE\n"
    )
    edits = (
        ("      DNS_PROVIDER: cpanel\n", "      DNS_PROVIDER: cloudflare\n"),
        (cpanel, token),
        (start, install + start),
    )
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"compose anchor not found once: {old!r}")
        text = text.replace(old, new)
    return text


def secret_line(name, secret):
    return f"      {name}: ${{{secret}:?Supply {secret}}}\n"


CONSENT_ONLY = ("SOUK_TRACE_SINK", "SOUK_OPERATOR_TOKEN_SHA256")


def string_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def teep_toml(providers):
    """teep's own [providers] tables from SOUK_TEEP, less each table's model."""
    lines = []
    for name, table in providers.items():
        for section, items in (
            (name, {k: v for k, v in table.items() if k not in ("policy", "model")}),
            (f"{name}.policy", table["policy"]),
        ):
            lines.append(f"[providers.{section}]")
            for k, v in items.items():
                if (
                    not re.fullmatch(r"[a-z0-9_]+", name)
                    or not re.fullmatch(r"[a-z0-9_]+", k)
                    or k == "api_key"
                ):
                    raise ValueError(f"SOUK_TEEP: bad name {name}.{k}")
                if isinstance(v, dict) and all(map(string_list, v.values())):
                    v = ", ".join(
                        f"{json.dumps(m)} = {json.dumps(x)}" for m, x in v.items()
                    )
                    lines.append(f"{k} = {{ {v} }}")
                elif isinstance(v, (str, bool)) or string_list(v):
                    lines.append(f"{k} = {json.dumps(v)}")
                else:
                    raise ValueError(f"SOUK_TEEP: bad value for {name}.{k}")
    return "\n".join(lines) + "\n"


def teep(text, providers):
    """teep beside the host, in its network namespace on loopback, behind the model router."""
    keys = sorted({p["api_key_env"] for p in providers.values()})
    routes = {name: f"{name}:{table['model']}" for name, table in providers.items()}
    policies = {
        n: {k: p[k] for k in ("e2ee", "allow_fail")}
        | {
            "gateway": n
            in {"nearcloud", "phalacloud", "tinfoil_v3_cloud", "venice", "nanogpt"}
        }
        for n, p in providers.items()
    }
    service = (
        "  teep:\n    image: ghcr.io/souk-co/souk-host@sha256:__SOUK_IMAGE_DIGEST__\n"
        "    init: true\n    read_only: true\n    cap_drop: [ALL]\n"
        "    security_opt: ['no-new-privileges:true']\n    tmpfs: ['/tmp:rw,noexec,nosuid,mode=1777']\n"
        "    network_mode: service:net\n    restart: unless-stopped\n"
        "    entrypoint: [/bin/sh, -ec, 'umask 077; printf %s \"$$TEEP_TOML\" > /tmp/teep.toml; exec teep serve']\n"
        "    environment:\n      TEEP_CONFIG: /tmp/teep.toml\n      TEEP_LISTEN_ADDR: 127.0.0.1:8336\n"
        f"      TEEP_TOML: {json.dumps(teep_toml(providers)).replace('$', '$$')}\n"
        + "".join(f"      {k}: ${{{k}:?Supply {k}}}\n" for k in keys)
        + "\n  model-router:\n    image: ghcr.io/souk-co/souk-host@sha256:__SOUK_IMAGE_DIGEST__\n"
        "    init: true\n    read_only: true\n    cap_drop: [ALL]\n"
        "    security_opt: ['no-new-privileges:true']\n"
        "    network_mode: service:net\n    restart: unless-stopped\n"
        "    depends_on:\n      router-secret-init:\n        condition: service_completed_successfully\n"
        "    volumes: ['router-secret:/router-secret:ro']\n"
        "    entrypoint: [python, /souk/model-router/model_router.py]\n"
        "    environment:\n      ROUTER_MODEL: __SOUK_MODEL__\n"
        "      SOUK_MODEL_ROUTER_SECRET_FILE: /router-secret/key\n"
        f"      ROUTER_ROUTES: {json.dumps(json.dumps(routes))}\n"
        f"      ROUTER_POLICIES: {json.dumps(json.dumps(policies))}\n"
        "      ROUTER_TEEP_ADDR: 127.0.0.1:8336\n      ROUTER_LISTEN_ADDR: 127.0.0.1:8337\n"
    )
    service += (
        "\n  router-secret-init:\n    image: ghcr.io/souk-co/souk-host@sha256:__SOUK_IMAGE_DIGEST__\n"
        "    network_mode: none\n    read_only: true\n    cap_drop: [ALL]\n"
        "    security_opt: ['no-new-privileges:true']\n"
        "    entrypoint: [python, /souk/host/router_secret.py, /router-secret/key]\n"
        "    volumes: ['router-secret:/router-secret']\n"
        "    environment:\n"
        "      PROVIDER_CREDENTIAL_ENCRYPTION_KEY: ${PROVIDER_CREDENTIAL_ENCRYPTION_KEY:?Supply PROVIDER_CREDENTIAL_ENCRYPTION_KEY}\n"
    )
    host = "      SOUK_ENV: __SOUK_ENV__\n"
    for anchor in ("\nvolumes:\n", host):
        if text.count(anchor) != 1:
            raise ValueError(f"compose anchor not found once: {anchor.strip()}")
    text = text.replace(
        host,
        host + "      PROVIDER_LOOPBACK_PORT: '8337'\n"
        "      PROVIDER_LOOPBACK_UPSTREAM_FAILOVER: 'true'\n"
        "      SOUK_MODEL_ROUTER: http://127.0.0.1:8337\n",
    )
    key = "      PROVIDER_API_KEY: ${PROVIDER_API_KEY:?Supply PROVIDER_API_KEY}\n"
    if text.count(key) != 1:
        raise ValueError("compose anchor not found once: PROVIDER_API_KEY")
    text = text.replace(key, "      PROVIDER_API_KEY: teep\n")
    progress = "      MODEL_PROGRESS_TIMEOUT_SECONDS: '180'\n"
    if text.count(progress) != 1:
        raise ValueError(
            "compose anchor not found once: MODEL_PROGRESS_TIMEOUT_SECONDS"
        )
    text = text.replace(
        progress,
        "      MODEL_PROGRESS_TIMEOUT_SECONDS: '30'\n"
        "      MODEL_FIRST_PROGRESS_TIMEOUT_SECONDS: '180'\n",
    )
    return text.replace(
        "\nvolumes:\n", "\n" + service + "\nvolumes:\n  router-secret:\n"
    )


SEARXNG_IMAGE = "docker.io/searxng/searxng@sha256:6012a064924a032969a2e7989d66971803f126a237a2fb6c62f10ae3d82093e1"
SEARXNG_SUSPENSIONS = (
    "SearxEngineAccessDenied",
    "SearxEngineCaptcha",
    "SearxEngineTooManyRequests",
    "cf_SearxEngineCaptcha",
    "cf_SearxEngineAccessDenied",
    "recaptcha_SearxEngineCaptcha",
)
SEARXNG_START = (
    'umask 077; printf %s "$$SEARXNG_JSON" > /tmp/settings.yml;'
    " export SEARXNG_SECRET=$$(od -An -N32 -tx1 /dev/urandom | tr -dc 0-9a-f);"
    " exec /usr/local/searxng/.venv/bin/granian searx.webapp:app"
)


def searxng(text, engines):
    """SearXNG beside the host on loopback, asking only these engines."""
    if not engines or not all(re.fullmatch(r"[a-z0-9 ]+", e) for e in engines):
        raise ValueError("SOUK_SEARXNG must list engine names")
    settings = {
        "use_default_settings": {"engines": {"keep_only": engines}},
        "server": {"limiter": False, "image_proxy": False},
        "search": {
            "formats": ["json"],
            "suspended_times": dict.fromkeys(SEARXNG_SUSPENSIONS, 300),
        },
        "outgoing": {"request_timeout": 5.0},
        "engines": [{"name": e, "disabled": False, "inactive": False} for e in engines],
    }
    service = (
        f"  searxng:\n    image: {SEARXNG_IMAGE}\n"
        "    init: true\n    read_only: true\n    cap_drop: [ALL]\n"
        "    security_opt: ['no-new-privileges:true']\n"
        "    tmpfs: ['/tmp:rw,noexec,nosuid,mode=1777', '/var/cache/searxng:rw,noexec,nosuid']\n"
        "    network_mode: service:net\n    restart: unless-stopped\n"
        f"    entrypoint: [/bin/sh, -ec, {json.dumps(SEARXNG_START)}]\n"
        "    environment:\n      SEARXNG_SETTINGS_PATH: /tmp/settings.yml\n"
        "      GRANIAN_HOST: 127.0.0.1\n      GRANIAN_PORT: '8888'\n"
        f"      SEARXNG_JSON: {json.dumps(json.dumps(settings))}\n"
    )
    host = "      SOUK_ENV: __SOUK_ENV__\n"
    for anchor in ("\nvolumes:\n", host):
        if text.count(anchor) != 1:
            raise ValueError(f"compose anchor not found once: {anchor.strip()}")
    text = text.replace(host, host + "      SOUK_SEARXNG_URL: http://127.0.0.1:8888\n")
    return text.replace("\nvolumes:\n", "\n" + service + "\nvolumes:\n")


def without_test_chain(text):
    """The compose with no Anvil: only Dev and Staging run the test chain."""
    start = text.index("\n  anvil:\n") + 1
    end = text.index("\n  ingress:\n", start) + 1
    text = text[:start] + text[end:]
    for anchor in (
        "      anvil:\n        condition: service_started\n",
        "      # The test chain below; the host reaches it only on Dev and Staging.\n"
        "      SOUK_TEST_CHAIN_RPC: http://127.0.0.1:8545\n",
        "  anvil_data:\n",
    ):
        if text.count(anchor) != 1:
            raise ValueError(
                f"compose anchor not found once: {anchor.split(':')[0].strip()}"
            )
        text = text.replace(anchor, "")
    return text


def render(environment, digest, sandbox_template, template=None):
    digest = digest.removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("image digest must be 64 lowercase hex digits")
    values = metadata(environment)
    if values["SOUK_ENV"] != environment:
        raise ValueError("metadata environment differs")
    if values["PHALA_PUBLIC_LOGS"] != "0":
        raise ValueError(f"{environment} metadata must not set public logs")
    if environment == "prod" and "SOUK_TEST_SIGNIN_CODE" in values:
        raise ValueError("prod metadata must not set SOUK_TEST_SIGNIN_CODE")
    read = values.get("SOUK_OPERATOR_READ", "consent")
    if read not in ("open", "consent") or (read == "open" and environment != "dev"):
        raise ValueError("SOUK_OPERATOR_READ is consent, or open on Dev alone")
    if (
        environment != "dev"
        and any(k in values for k in CONSENT_ONLY)
        and values.get("SOUK_OPERATOR_READ") != "consent"
    ):
        raise ValueError(
            f"{environment} metadata sets {' or '.join(CONSENT_ONLY)} only with"
            " SOUK_OPERATOR_READ=consent"
        )
    if values.get("SOUK_TRACE_SINK") == "s3":
        raise ValueError(f"{environment} metadata must not set SOUK_TRACE_SINK=s3")
    if "SOUK_OBJECT_STORE_PLAINTEXT" in values:
        boundary = json.loads((HERE / "boundary.json").read_text())[environment]
        if "object-store-plaintext" not in boundary:
            raise ValueError(
                f"SOUK_OBJECT_STORE_PLAINTEXT needs boundary.json's {environment} object-store-plaintext"
            )
    values.setdefault("OPERATION_BUCKET", f"souk-host-{environment}-operations")
    provider = json.loads(values["SOUK_PROVIDER"])
    values["SOUK_PROVIDER"] = json.dumps(provider, separators=(",", ":"))
    values["SOUK_IMAGE_DIGEST"] = digest
    data = (HERE.parent / "host/souk-data.epoch").read_text().strip()
    if not re.fullmatch(r"[0-9]{8}", data):
        raise ValueError("deploy/host/souk-data.epoch must be a YYYYMMDD date")
    values["SOUK_DATA_EPOCH"] = data
    if environment == "prod" and values.get("PROD_SOUK_DATA_EPOCH") != data:
        raise ValueError(
            "SOUK_DATA_EPOCH differs from prod's PROD_SOUK_DATA_EPOCH; prod would start empty"
        )
    text = (template or HERE / "compose.yml").read_text()
    dns = values.get("DNS_PROVIDER", "cpanel")
    if dns not in ("cpanel", "cloudflare"):
        raise ValueError("DNS_PROVIDER must be cpanel or cloudflare")
    if dns == "cloudflare":
        text = cloudflare_ingress(text)
    if "SOUK_TEST_SIGNIN_CODE" not in values:
        line = "      SOUK_TEST_SIGNIN_CODE: __SOUK_TEST_SIGNIN_CODE__\n"
        if text.count(line) != 1:
            raise ValueError("compose anchor not found once: SOUK_TEST_SIGNIN_CODE")
        text = text.replace(line, "")
    if environment not in ("dev", "staging"):
        text = without_test_chain(text)
    provider_name = values.get("SOUK_SANDBOX_PROVIDER", "gvisor")
    if provider_name not in ("local", "gvisor"):
        raise ValueError("SOUK_SANDBOX_PROVIDER must be local or gvisor")
    if provider_name == "gvisor":
        endpoints = json.loads(values["SOUK_SANDBOX_ENDPOINTS"])
        values["SOUK_SANDBOX_ENDPOINTS"] = json.dumps(endpoints, separators=(",", ":"))
        slots_max = int(values["SOUK_RUN_SLOTS_MAX"])
        if slots_max < sum(e["slots"] for e in endpoints.values()):
            raise ValueError("SOUK_RUN_SLOTS_MAX is below the sandbox slots")
        if "SOUK_SANDBOX_POOL" in values:
            pool = json.loads(values["SOUK_SANDBOX_POOL"])
            values["SOUK_SANDBOX_POOL"] = json.dumps(pool, separators=(",", ":"))
            reach = (
                sum(e["slots"] for e in endpoints.values())
                + pool["max"] * pool["slots"]
                + sum(e["slots"] for e in pool.get("gce", {}).values())
            )
            if slots_max < reach:
                raise ValueError("SOUK_RUN_SLOTS_MAX is below the pool's reach")
            if "SOUK_PHALA_CONTROL_PROXY_URL" not in values:
                raise ValueError("SOUK_SANDBOX_POOL needs SOUK_PHALA_CONTROL_PROXY_URL")
        text = gvisor(
            text,
            sandbox_template,
            values["PHALA_IMAGE"],
            slots_max,
        )
    cgroup = values.get("SOUK_CGROUP_STATS")
    if cgroup not in (None, "on") or (cgroup and environment != "dev"):
        raise ValueError("SOUK_CGROUP_STATS must be on, and only on Dev")
    if cgroup:
        text = cgroup_stats(text)
    if "SOUK_WEB_FETCH" in values:
        browser = json.loads(values["SOUK_WEB_FETCH"])
        values["SOUK_WEB_FETCH"] = json.dumps(browser, separators=(",", ":"))
        if provider_name != "gvisor":
            text = quote_verifier(text)
    if values.get("SOUK_TRACE_SINK") == "postgres":
        text = trace_database(text)
    backup_mode = values.get("SOUK_STORE_BACKUP") or values.get("SOUK_PG_BACKUP")
    if backup_mode is not None:
        text = store_backup(text, backup_mode)
    if "SOUK_TEEP" in values:
        text = teep(text, json.loads(values.pop("SOUK_TEEP")))
    if "SOUK_SEARXNG" in values:
        text = searxng(text, json.loads(values.pop("SOUK_SEARXNG")))
    if "SOUK_PROVIDER_ATTESTATION" in values:
        attestation = json.loads(values["SOUK_PROVIDER_ATTESTATION"])
        values["SOUK_PROVIDER_ATTESTATION"] = json.dumps(
            attestation, separators=(",", ":")
        )
    if "SOUK_GITHUB" in values:
        values["SOUK_GITHUB"] = json.dumps(
            json.loads(values["SOUK_GITHUB"]), separators=(",", ":")
        )
        line = "      SOUK_ENV: __SOUK_ENV__\n"
        text = text.replace(
            line, line + "".join(secret_line(k, k) for k in GITHUB_SECRETS)
        )
    if provider["kind"] != "catalog":
        text = text.replace(
            "      PROVIDER_KEY: __PROVIDER_KEY__\n",
            "      SOUK_PROVIDER: '__SOUK_PROVIDER__'\n",
        )
    else:
        values["PROVIDER_KEY"] = provider["provider_key"]
    settings = "".join(f"      {k}: '__{k}__'\n" for k in HOST_SETTINGS if k in values)
    line = "      SOUK_ENV: __SOUK_ENV__\n"
    text = text.replace(line, line + settings)

    def replace(match):
        quote, name = match[1] or "", match[2]
        value = values[name]
        safe = r'[A-Za-z0-9_@./:+,={}[\]"-]+' if quote else r"[A-Za-z0-9_@./:+,=-]+"
        if not value or not re.fullmatch(safe, value):
            raise ValueError(f"unsafe or empty metadata: {name}")
        return quote + value + quote

    text = re.sub(r"(')?__([A-Z][A-Z0-9_]*)__(?(1)')", replace, text)
    for name in filter(None, values.get("OMIT_SECRETS", "").split(",")):
        pattern = rf"\n      {name}: \$\{{[A-Z0-9_]+:\?[^}}]*\}}(?=\n)"
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name) or not re.search(pattern, text):
            raise ValueError(f"OMIT_SECRETS: no secret line for {name}")
        text = re.sub(pattern, "", text)
    check_measured(text)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", choices=["dev", "staging", "prod"])
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--sandbox-template", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    text = render(args.environment, args.image_digest, args.sandbox_template)
    args.output.write_text(text)
    print(hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
