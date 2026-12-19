import json
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest
from helpers import managed_host
from web import Handler


@pytest.mark.parametrize("enabled", [False, True])
def test_eval_clock(tmp_path, monkeypatch, enabled):
    monkeypatch.setenv("SOUK_ENV", "dev")
    monkeypatch.setenv("SOUK_EVAL_CLOCK_TOKEN", "operator-secret" if enabled else "")
    monkeypatch.delenv("SOUK_TEST_CHAIN_RPC", raising=False)
    with managed_host(
        tmp_path,
        Path(__file__).resolve().parents[2] / "templates",
        db="clock.sqlite",
        clock=lambda: 1000.0,
        interval=1000,
    ) as host:

        def post(seconds, token="operator-secret", path="/api/dev/clock"):
            data = json.dumps({"advance": seconds}).encode()
            handler = object.__new__(Handler)
            handler.server = SimpleNamespace(host=host)
            handler.path = path
            handler.headers = {
                "Authorization": "Bearer " + token,
                "Content-Length": str(len(data)),
            }
            handler.rfile = BytesIO(data)
            handler.connection = SimpleNamespace(settimeout=lambda _: None)
            handler.read_deadline = SimpleNamespace(cancel=lambda: None)
            replies = []
            handler.respond = lambda status, body, **_: replies.append((status, body))
            handler.do_POST()
            return replies[0]

        if not enabled:
            assert post(100)[0] == 404
            assert post(100, "")[0] == 404
            assert host.clock() == 1000
            return
        assert post(100, host.auth.issue("member"))[0] == 401
        sid = host.call(
            "creator",
            "souk_create",
            {
                "bundle": {
                    "guide.md": "A test Souk.",
                    "souk.py": "from souk import deny\ndef on_event(e, s):\n    return []\ndef before_tool(c, s):\n    return deny('Closed.')\n",
                },
            },
        )["souk_id"]
        engine = host.engines[sid]
        engine.put("timers", "due", dict(at=1010, fired=False, name="due", thread=None))
        assert post(10) == (200, {"now": 1010})
        assert engine.rows("timers")["due"]["fired"]
        assert post(5) == (200, {"now": 1015})
        for invalid in (-1, 0.5, 1.0, True, "1", float("inf"), 10**400):
            assert post(invalid)[0] == 400
        assert post(0) == (200, {"now": 1015})
        assert post(86400) == (200, {"now": 87415})
        assert host.clock() == 87415
        for env in ("staging", "prod"):
            host.environment = env
            assert post(10)[0] == 404


def test_eval_clock_survives_a_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_ENV", "dev")
    monkeypatch.delenv("SOUK_TEST_CHAIN_RPC", raising=False)

    def start():
        return managed_host(
            tmp_path, tmp_path, db="clock.sqlite", clock=lambda: 1000.0, interval=1000
        )

    with start() as host:
        host.advance_clock(100)
    with start() as host:
        assert host.clock() == 1100
