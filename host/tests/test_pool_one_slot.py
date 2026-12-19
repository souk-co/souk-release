import importlib.util
import json
from types import SimpleNamespace

import pytest

if importlib.util.find_spec("managed_agent_runtime") is None:
    pytest.skip("pinned runtime export required", allow_module_level=True)

import gvisor_sandbox
from gvisor_sandbox import GVisorSandboxProvider
from test_sandbox_endpoints import IMAGE, REMOTE


def test_one_run_on_host_keeps_its_replica(monkeypatch):
    import sandbox_pool

    monkeypatch.setenv("SOUK_SANDBOX_IMAGE", IMAGE)
    monkeypatch.setenv("SOUK_SANDBOX_ENDPOINTS", json.dumps({"local": {"slots": 1}}))
    monkeypatch.setattr(gvisor_sandbox.os.path, "exists", lambda p: False)
    provider = GVisorSandboxProvider(io_timeout_seconds=30)
    calls = []
    listed = {
        "cvm_a": ["souk-sandbox-dev-auto-a", "running"],
        "cvm_src": ["souk-sandbox-dev-auto", "stopped"],
    }

    def phala(method, path, body=None):
        calls.append((method, path))
        if method == "GET":
            return [dict(id=i, name=n, status=s) for i, (n, s) in listed.items()]
        if path.endswith("/shutdown"):
            listed[path.split("/")[2]][1] = "stopping"
        if path.endswith("/replicas"):
            listed["cvm_b"] = ["souk-sandbox-dev-auto-b", "starting"]
            return dict(id="cvm_b", name="souk-sandbox-dev-auto-b")
        return None

    monkeypatch.setattr(sandbox_pool, "phala", phala)
    monkeypatch.setattr(
        sandbox_pool.threading,
        "Thread",
        lambda **kw: SimpleNamespace(start=lambda: None),
    )
    config = dict(
        REMOTE,
        source="cvm_src",
        prefix="souk-sandbox-dev-auto-",
        node="n",
        max=2,
        idle_seconds=0,
        ready_seconds=60,
    )
    scaler = sandbox_pool.Autoscaler(provider, config)
    scaler.cvms["souk-sandbox-dev-auto-a"] = {
        "id": "cvm_a",
        "state": "ready",
        "idle_since": 0,
    }
    provider.add("souk-sandbox-dev-auto-a", REMOTE)
    # one run active on the host
    provider.held = 1
    provider.live["souk-gvisor-" + "0" * 32] = None
    provider.demand = 1
    scaler.tick()
    assert [c for c in calls if c[0] != "GET"] == []
    # It was needed this tick, so its 180 s idle wait starts over once the host run ends.
    assert scaler.cvms["souk-sandbox-dev-auto-a"]["idle_since"] > 0
