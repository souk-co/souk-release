"""Behavior-changing configuration cannot escape the measured slim compose."""

import json
import re
import shutil
import tomllib

import pytest
import yaml
from render import (
    GITHUB_SECRETS,
    HERE,
    SANDBOX_IMAGE,
    check_measured,
    metadata,
    render,
    secret_keys,
    secrets_for,
    store_backup,
    teep_toml,
)

GVISOR = "ghcr.io/souk-co/souk-host@sha256:" + "e" * 64
SANDBOX = {"dev": GVISOR, "staging": GVISOR}
GVISOR_ONLY = (
    "SOUK_SANDBOX_PROVIDER",
    "SOUK_SANDBOX_RUNTIME",
    "SOUK_SANDBOX_ENDPOINTS",
    "SOUK_RUN_SLOTS_MAX",
)


@pytest.mark.parametrize("environment", ["dev", "staging", "prod"])
def test_measured_environment(environment):
    text = render(environment, "a" * 64, GVISOR)
    assert "__SOUK_" not in text
    check_measured(text)
    with pytest.raises(ValueError, match="unmeasured"):
        check_measured(text + "\nBAD: ${SOUK_MODEL:?not a secret}\n")


def test_non_secret_allowlist_is_rejected(monkeypatch, tmp_path):
    (tmp_path / "secrets.txt").write_text("SOUK_MODEL\n")
    monkeypatch.setattr("render.HERE", tmp_path)
    with pytest.raises(ValueError, match="non-secret"):
        check_measured((HERE / "compose.yml").read_text())


@pytest.mark.parametrize("environment", ["dev", "staging", "prod"])
def test_slim_compose_mounts_store_epoch_and_omits_mar_containers(environment):
    text = render(environment, "a" * 64, GVISOR)
    services = yaml.safe_load(text)["services"]
    data = (HERE.parent / "host/souk-data.epoch").read_text().strip()
    assert f"souk-store-{data}:/var/lib/souk" in text
    assert services["souk-host"]["environment"]["SOUK_RUNTIME"] == "slim"
    for retired in (
        "postgres",
        "redis",
        "runtime-migrate",
        "object-proxy",
        "pg-backup-dump",
        "pg-backup-upload",
    ):
        assert retired not in services


def test_every_environment_seals_store_backups_to_operations_bucket():
    expected_ep = "${SEALED_STORE_ENDPOINT:?Supply SEALED_STORE_ENDPOINT}"
    expected_rg = "${SEALED_STORE_REGION:?Supply SEALED_STORE_REGION}"
    for environment in ("dev", "staging", "prod"):
        services = yaml.safe_load(render(environment, "a" * 64, GVISOR))["services"]
        env = services["souk-host"]["environment"]
        assert env["SOUK_STORE_BACKUP"] == "on"
        assert env["OPERATION_BUCKET"] == f"souk-host-{environment}-operations"
        assert env["OPERATION_OBJECT_STORE_ENDPOINT"] == expected_ep
        assert env["OPERATION_OBJECT_STORE_REGION"] == expected_rg
        assert (
            "${OPERATION_OBJECT_STORE_ACCESS_KEY_ID:?"
            in env["OPERATION_OBJECT_STORE_ACCESS_KEY_ID"]
        )
        assert "WORKSPACE_OBJECT_STORE_ENDPOINT" not in env


def test_dev_and_staging_pin_the_attest_witness_pool():
    for environment in ("dev", "staging"):
        text = render(environment, "a" * 64, SANDBOX[environment])
        host = yaml.safe_load(text)["services"]["souk-host"]["environment"]
        pin = json.loads(host["SOUK_ATTEST_PROXY"])
        assert pin["compose_hashes"] == [
            "09227ba0ca8dc8f03b170954fedd660473377429a662118c9573be689559ebdb",
        ]
        assert len(pin["bases"]) == 1


def test_dev_and_staging_take_today_s_secrets():
    for environment, omitted in (
        ("dev", ()),
        ("staging", ("REDPILL_API_KEY", "CHUTES_API_KEY")),
    ):
        assert secrets_for(environment) == [
            key
            for key in secret_keys()
            if key
            not in (
                "PROVIDER_API_KEY",
                "CLOUDFLARE_API_TOKEN",
                *omitted,
            )
        ]


def test_staging_lists_dev_s_e2ee_near_and_tinfoil_tables():
    dev, staging = (json.loads(metadata(e)["SOUK_TEEP"]) for e in ("dev", "staging"))
    assert list(staging) == ["neardirect", "tinfoil_v3_direct"]
    assert staging["neardirect"] == dev["neardirect"]
    assert staging["tinfoil_v3_direct"] == dev["tinfoil_v3_direct"]
    toml = tomllib.loads(teep_toml(staging))["providers"]["tinfoil_v3_direct"]
    assert toml["config_project_allow"] == {
        "deepseek-v4-1-flash": ["tinfoil-inference/deepseek-v4-1-flash"]
    }


def test_dev_lists_phala_tinfoil_near_then_chutes_last():
    dev = json.loads(metadata("dev")["SOUK_TEEP"])
    assert list(dev) == ["phalacloud", "tinfoil_v3_direct", "neardirect", "chutes"]
    assert dev["neardirect"]["base_url"] == "https://completions.near.ai"
    assert not any(k.startswith("gateway_") for k in dev["neardirect"]["policy"])
    assert dev["tinfoil_v3_direct"]["enclaves"]
    assert "TINFOIL_API_KEY" in secrets_for("dev") and "CHUTES_API_KEY" in secrets_for(
        "dev"
    )


def with_metadata(monkeypatch, tmp_path, **changes):
    """Dev's metadata with changes (None drops a key), rendered from a copy of this directory."""
    (tmp_path / "cvm").mkdir()
    for name in ("compose.yml", "secrets.txt", "boundary.json"):
        shutil.copy(HERE / name, tmp_path / "cvm" / name)
    shutil.copytree(HERE.parent / "host", tmp_path / "host")
    values = {k: v for k, v in (metadata("dev") | changes).items() if v is not None}
    (tmp_path / "cvm/metadata.dev.env").write_text(
        "".join(f"{key}={value}\n" for key, value in values.items())
    )
    monkeypatch.setattr("render.HERE", tmp_path / "cvm")
    text = render("dev", "a" * 64, GVISOR)
    return text, yaml.safe_load(text)["services"]["souk-host"]["environment"]


def test_custom_endpoint_reaches_the_host(monkeypatch, tmp_path):
    endpoint = '{"kind":"custom","protocol":"openai_chat_completions","base_url":"https://inference.example/v1"}'
    text, host = with_metadata(monkeypatch, tmp_path, SOUK_PROVIDER=endpoint)
    assert json.loads(host["SOUK_PROVIDER"]) == json.loads(endpoint)
    assert "PROVIDER_KEY" not in host
    check_measured(text)


def test_teep_runs_the_host_image_on_loopback_with_its_policy(monkeypatch, tmp_path):
    providers = {
        "nearcloud": {
            "model": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "base_url": "https://cloud-api.near.ai",
            "api_key_env": "NEAR_API_KEY",
            "e2ee": True,
            "allow_fail": ["cpu_id_registry"],
            "policy": {"mrtd_allow": ["a" * 96], "gateway_rtmr2_allow": ["b" * 96]},
        }
    }
    providers["phalacloud"] = providers["nearcloud"] | {
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "base_url": "https://tee.redpill.ai",
        "api_key_env": "REDPILL_API_KEY",
    }
    text, _ = with_metadata(
        monkeypatch,
        tmp_path,
        SOUK_MODEL="deepseek-v4.1-flash-1017",
        SOUK_TEEP=json.dumps(providers),
    )
    services = yaml.safe_load(text)["services"]
    teep, router = services["teep"], services["model-router"]
    assert teep["image"] == router["image"] == services["souk-host"]["image"]
    for service in (teep, router):
        assert service["network_mode"] == "service:net" and "ports" not in service
    env = teep["environment"]
    assert env["TEEP_LISTEN_ADDR"] == "127.0.0.1:8336"
    assert tomllib.loads(env["TEEP_TOML"]) == {
        "providers": {
            name: {k: v for k, v in table.items() if k != "model"}
            for name, table in providers.items()
        }
    }
    for key in ("NEAR_API_KEY", "REDPILL_API_KEY"):
        assert env[key] == f"${{{key}:?Supply {key}}}"
        assert key in secrets_for("dev")
    env = router["environment"]
    assert json.loads(env["ROUTER_POLICIES"]) == {
        n: {k: p[k] for k in ("e2ee", "allow_fail")} | {"gateway": True}
        for n, p in providers.items()
    }
    assert env["ROUTER_LISTEN_ADDR"] == "127.0.0.1:8337"
    assert env["ROUTER_TEEP_ADDR"] == "127.0.0.1:8336"
    assert env["ROUTER_MODEL"] == "deepseek-v4.1-flash-1017"
    assert list(json.loads(env["ROUTER_ROUTES"]).items()) == [
        ("nearcloud", "nearcloud:deepseek-ai/DeepSeek-V4.1-Flash-1017"),
        ("phalacloud", "phalacloud:deepseek/deepseek-v4.1-flash-1017"),
    ]
    host = services["souk-host"]["environment"]
    assert host["PROVIDER_LOOPBACK_PORT"] == "8337"
    assert host["PROVIDER_LOOPBACK_UPSTREAM_FAILOVER"] == "true"
    assert host["MODEL_PROGRESS_TIMEOUT_SECONDS"] == "30"
    assert host["MODEL_FIRST_PROGRESS_TIMEOUT_SECONDS"] == "180"
    assert host["PROVIDER_API_KEY"] == "teep"
    check_measured(text)


def test_searxng_runs_on_loopback_with_measured_engines(monkeypatch, tmp_path):
    text, _ = with_metadata(
        monkeypatch, tmp_path, SOUK_SEARXNG=json.dumps(["startpage", "brave"])
    )
    services = yaml.safe_load(text)["services"]
    searxng = services["searxng"]
    assert searxng["network_mode"] == "service:net" and "ports" not in searxng
    assert "@sha256:" in searxng["image"]
    settings = json.loads(searxng["environment"]["SEARXNG_JSON"])
    assert settings["use_default_settings"]["engines"]["keep_only"] == [
        "startpage",
        "brave",
    ]
    host = services["souk-host"]["environment"]
    assert host["SOUK_SEARXNG_URL"] == "http://127.0.0.1:8888"
    check_measured(text)


def test_cgroup_stats_mounts_the_cvm_tree_read_only_in_the_host_on_dev_alone(
    monkeypatch, tmp_path
):
    for environment in ("staging", "prod"):
        assert "cgroup" not in render(environment, "a" * 64, GVISOR)
        values = metadata(environment) | {"SOUK_CGROUP_STATS": "on"}
        with monkeypatch.context() as m:
            m.setattr("render.metadata", lambda _: dict(values))
            with pytest.raises(ValueError, match="SOUK_CGROUP_STATS"):
                render(environment, "a" * 64, GVISOR)
    text, host = with_metadata(monkeypatch, tmp_path)
    services = yaml.safe_load(text)["services"]
    assert host["SOUK_CGROUP_ROOT"] == "/cvm-cgroup"
    mounts = {n: s.get("volumes", []) for n, s in services.items()}
    assert [n for n, v in mounts.items() if "/sys/fs/cgroup:/cvm-cgroup:ro" in v] == [
        "souk-host"
    ]
    assert [n for n, v in mounts.items() if any("docker.sock" in m for m in v)] == [
        "souk-host"
    ]


@pytest.mark.parametrize("environment", ["dev", "staging", "prod"])
def test_health_checks_probe_every_second_at_start_then_every_15_s(environment):
    text = render(environment, "a" * 64, GVISOR)
    services = yaml.safe_load(text)["services"]
    checks = {n: s["healthcheck"] for n, s in services.items() if "healthcheck" in s}
    assert {"souk-host", "sandbox-verifier"} <= checks.keys()
    for check in checks.values():
        assert check["interval"] == "15s" and check["start_interval"] == "1s"
    assert ("--state-interval 60" in text) == (environment != "prod")
    assert "--state-interval 1\n" not in text


@pytest.mark.parametrize(
    "table",
    [
        {"api_key": "sk-secret", "policy": {}},
        {"x = 1\n[providers.evil]\nbase_url": "https://evil", "policy": {}},
        {"base_url": {"nested": "x"}, "policy": {}},
    ],
)
def test_teep_policy_takes_no_secret_and_no_injected_table(table):
    with pytest.raises(ValueError, match="SOUK_TEEP"):
        teep_toml({"nearcloud": table})


def test_metadata_leaves_out_secrets_and_adds_settings(monkeypatch, tmp_path):
    text, host = with_metadata(
        monkeypatch,
        tmp_path,
        OMIT_SECRETS="SES_SMTP_USERNAME,SES_SMTP_PASSWORD",
        SES_SMTP_HOST="mail.example",
        SES_SMTP_PORT="2465",
        OPERATION_BUCKET="traces-elsewhere",
    )
    secrets = secrets_for("dev")
    for name in ("SES_SMTP_USERNAME", "SES_SMTP_PASSWORD"):
        assert name not in host and name not in secrets
    assert "REDPILL_API_KEY" in secrets
    assert host["SES_SMTP_HOST"] == "mail.example" and host["SES_SMTP_PORT"] == "2465"
    assert host["OPERATION_BUCKET"] == "traces-elsewhere"
    check_measured(text)


@pytest.mark.parametrize(
    "changes, error",
    [
        (dict(OMIT_SECRETS="SES_SMTP_USERNAM"), "OMIT_SECRETS"),
        (dict(SES_SMTP_HOST="https://x/$PATH"), "unsafe"),
        (dict(SES_SMTP_HOST="a' b"), "unsafe"),
        (dict(SOUK_TRACE_SINK="s3"), "SOUK_TRACE_SINK=s3"),
    ],
)
def test_metadata_typos_and_unsafe_values_are_refused(
    monkeypatch, tmp_path, changes, error
):
    with pytest.raises(ValueError, match=error):
        with_metadata(monkeypatch, tmp_path, **changes)


def test_gvisor_gives_only_the_host_the_docker_socket_and_measures_the_sandbox_image():
    services = yaml.safe_load(render("dev", "a" * 64, GVISOR))["services"]
    host = services["souk-host"]
    assert host["environment"]["SOUK_SANDBOX_IMAGE"] == GVISOR
    assert host["environment"]["SOUK_SANDBOX_PROVIDER"] == "gvisor"
    assert services["sandbox-image"]["image"] == GVISOR
    holders = [
        n
        for n, s in services.items()
        if any("docker.sock" in v for v in s.get("volumes", []))
    ]
    assert holders == ["souk-host"]
    with pytest.raises(ValueError, match="pinned by digest"):
        render("dev", "a" * 64, "unpinned:tag")


def test_store_backup_modes(monkeypatch, tmp_path):
    for environment in ("dev", "staging", "prod"):
        host = yaml.safe_load(render(environment, "a" * 64, GVISOR))["services"][
            "souk-host"
        ]
        assert host["environment"]["SOUK_STORE_BACKUP"] == "on"
        assert host["volumes"].count("/var/run/dstack.sock:/var/run/dstack.sock") == 1
    text, host_env = with_metadata(monkeypatch, tmp_path, SOUK_PG_BACKUP="restore")
    assert host_env["SOUK_STORE_BACKUP"] == "restore"
    with pytest.raises(ValueError, match="SOUK_STORE_BACKUP"):
        store_backup(text, "yes")


def test_web_fetch_on_local_adds_the_verifier_and_the_dstack_key_but_no_secret(
    monkeypatch,
):
    browser = (
        '{"app_id":"ab","gateway":"g.example","compose_hash":"cd","os_image_hash":"ef"}'
    )
    staging = {k: v for k, v in metadata("staging").items() if k not in GVISOR_ONLY} | {
        "SOUK_SANDBOX_PROVIDER": "local",
        "SOUK_WEB_FETCH": browser,
    }
    monkeypatch.setattr("render.metadata", lambda environment: dict(staging))
    secrets = secrets_for("staging")
    services = yaml.safe_load(render("staging", "a" * 64, ""))["services"]
    host = services["souk-host"]
    assert json.loads(host["environment"]["SOUK_WEB_FETCH"]) == json.loads(browser)
    assert "/var/run/dstack.sock:/var/run/dstack.sock" in host["volumes"]
    assert "sandbox-verifier" in host["depends_on"] and "sandbox-verifier" in services
    assert not any("docker.sock" in str(s.get("volumes")) for s in services.values())
    assert secrets_for("staging") == secrets


@pytest.mark.parametrize("environment", ["dev", "staging", "prod"])
def test_no_environment_publishes_its_container_logs(monkeypatch, environment):
    values = metadata(environment) | {"PHALA_PUBLIC_LOGS": "1"}
    monkeypatch.setattr("render.metadata", lambda _: dict(values))
    with pytest.raises(ValueError, match="must not set public logs"):
        render(environment, "a" * 64, GVISOR)


def test_no_deploy_script_publishes_logs():
    flag = re.compile(r"(?<![\w-])--public-logs")
    scripts = [p for p in HERE.parent.rglob("*.sh") if flag.search(p.read_text())]
    assert scripts == []


def test_only_dev_and_staging_run_the_test_chain():
    for environment in ("dev", "staging", "prod"):
        text = render(environment, "0" * 64, f"{SANDBOX_IMAGE}@sha256:{'0' * 64}")
        runs = "SOUK_TEST_CHAIN_RPC" in text and "exec anvil" in text
        assert runs == (environment != "prod"), environment


def test_github_secrets_come_only_with_its_setting(monkeypatch):
    values = metadata("staging") | {
        "SOUK_GITHUB": '{"repo": "o/r", "app_id": 7, "installation_id": 9}'
    }
    monkeypatch.setattr("render.metadata", lambda _: dict(values))
    env = yaml.safe_load(render("staging", "a" * 64, SANDBOX["staging"]))["services"][
        "souk-host"
    ]["environment"]
    assert json.loads(env["SOUK_GITHUB"]) == {
        "repo": "o/r",
        "app_id": 7,
        "installation_id": 9,
    }
    assert set(GITHUB_SECRETS) <= set(env)
    assert all(env[k] == f"${{{k}:?Supply {k}}}" for k in GITHUB_SECRETS)
    assert set(GITHUB_SECRETS) <= set(secrets_for("staging"))


def test_router_metadata_marks_gateway_providers():
    services = yaml.safe_load(render("dev", "a" * 64, SANDBOX["dev"]))["services"]
    policies = json.loads(services["model-router"]["environment"]["ROUTER_POLICIES"])
    assert policies["phalacloud"]["gateway"] is True
    assert policies["neardirect"]["gateway"] is False
    assert policies["tinfoil_v3_direct"]["gateway"] is False


def test_router_never_receives_credential_root():
    services = yaml.safe_load(render("dev", "a" * 64, SANDBOX["dev"]))["services"]
    router = services["model-router"]
    assert "PROVIDER_CREDENTIAL_ENCRYPTION_KEY" not in json.dumps(router)
    assert (
        router["environment"]["SOUK_MODEL_ROUTER_SECRET_FILE"] == "/router-secret/key"
    )
    assert router["volumes"] == ["router-secret:/router-secret:ro"]
    init = services["router-secret-init"]
    assert init["network_mode"] == "none"
    assert init["entrypoint"] == [
        "python",
        "/souk/host/router_secret.py",
        "/router-secret/key",
    ]
    assert (
        router["depends_on"]["router-secret-init"]["condition"]
        == "service_completed_successfully"
    )


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k, deep=deep) for k, _ in node.value]
        duplicates = {k for k in keys if keys.count(k) > 1}
        if duplicates:
            raise ValueError(f"duplicate compose keys {sorted(duplicates)}")
        return super().construct_mapping(node, deep)


@pytest.mark.parametrize("env", ["dev", "staging", "prod"])
def test_each_compose_defines_every_key_once(env):
    yaml.load(render(env, "a" * 64, GVISOR), Loader=UniqueKeyLoader)
