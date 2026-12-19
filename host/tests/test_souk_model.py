"""A Souk's own model: declared in souk.py, keyed by the Souk, disclosed by the host."""

import asyncio
import json
import sys
import time
import types
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import pytest
from help import help_actions
from helpers import message
from runs import MODEL_UNREACHABLE, KeyRefused, ModelRefused, past_runs
from sandbox import declared_models
from souk_sdk import Joined, Member

pytestmark = pytest.mark.usefixtures("fake_chain_creation")

OPUS = "anthropic:claude-opus-5-5"
SECRET = "sk-ant-test-0123456789"
SOURCE = """
from souk import Message, allow, deny, run
REVISION_NOTICE = 0
ROLES = ("owner",)
CREATOR_ROLES = ("owner",)
def on_event(e, s):
    if isinstance(e, Message) and e.thread:
        return [run("prompts/work.md", model=MODEL)]
    return []
def before_tool(c, s):
    if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):
        return deny("Only the creator revises.")
    return allow()
"""


def bundle(model=OPUS):
    source = SOURCE.replace("model=MODEL", f"model={model!r}" if model else "")
    return {"guide.md": "A test Souk.", "souk.py": source, "prompts/work.md": "Work."}


class FakeModels:
    """The runtime's key store, as the host sees it."""

    def __init__(self):
        self.keys = {}

    def keyed_models(self, souk, models):
        return {m for m in models if (souk, m) in self.keys}

    def set_model_key(self, souk, model, key):
        if key.startswith("bad"):
            raise KeyRefused(f"provider said no to {key}")
        if key.startswith("broken"):
            raise RuntimeError(f"database said no to {key}")
        self.keys[souk, model] = key


@pytest.fixture
def host(tmp_path):
    from helpers import managed_host

    with managed_host(
        tmp_path, tmp_path / "templates", db="model.sqlite", models=FakeModels()
    ) as h:
        yield h


def test_declared_models_are_literals():
    assert declared_models(bundle()["souk.py"]) == {OPUS: ("prompts/work.md",)}
    assert declared_models(bundle(None)["souk.py"]) == {}
    with pytest.raises(ValueError, match="literal"):
        declared_models('from souk import run\nM = "openai:gpt-6"\nrun("p", model=M)')


def test_a_souks_key_is_required_stored_in_the_runtime_and_never_kept(host):
    with pytest.raises(ValueError, match='model_keys=\\{"anthropic"'):
        host.call("owner", "souk_create", {"bundle": bundle()})
    with pytest.raises(ValueError, match="anthropic refused") as refused:
        host.call(
            "owner",
            "souk_create",
            {"bundle": bundle(), "model_keys": {"anthropic": "bad-" + SECRET}},
        )
    assert SECRET not in str(refused.value)
    created = host.call(
        "owner",
        "souk_create",
        {"bundle": bundle(), "model_keys": {"anthropic": SECRET}},
    )
    souk = created["souk_id"]
    assert host.models.keys == {(souk, OPUS): SECRET}
    program = host.call("owner", "souk_program", {"souk_id": souk})
    guide = host.call("owner", "souk_guide", {"souk_id": souk})
    statement = (
        "This Souk's Amin runs prompts/work.md on anthropic/claude-opus-5-5, outside this"
        " environment's default model; what the program shows its Amin is sent to anthropic."
    )
    assert program["models"][0].startswith(statement) and statement in guide
    # Replaced later by whoever the rule lets revise; nobody else.
    with pytest.raises(PermissionError):
        host.call(
            "stranger",
            "souk_revise",
            {"souk_id": souk, "model_keys": {"anthropic": "x"}},
        )
    replaced = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk, "model_keys": {"anthropic": SECRET + "2"}},
    )
    assert host.models.keys[souk, OPUS] == SECRET + "2"
    assert any(
        "key for model provider anthropic was replaced" in r["payload"].get("text", "")
        for r in host.engines[souk].inbox("owner")
    )
    e = host.engines[souk]
    thread = e.open_thread(["owner"])
    message(e, "owner", "hello", thread=thread)
    dump = "\n".join(host.store.db.iterdump())
    responses = json.dumps([created, program, guide, replaced])
    assert SECRET not in dump and SECRET not in responses


def test_a_key_is_stored_before_the_revision_that_needs_it(host):
    souk = host.call("owner", "souk_create", {"bundle": bundle(None)})["souk_id"]
    first = host.engines[souk].program()[0]
    for key, said in (("bad-k", "anthropic refused"), ("broken-k", "failed to store")):
        with pytest.raises(ValueError, match=said) as failed:
            host.call(
                "owner",
                "souk_revise",
                {"souk_id": souk, "bundle": bundle(), "model_keys": {"anthropic": key}},
            )
        assert key not in str(failed.value)
        # Nothing took effect: the Souk never names a model it holds no key for.
        assert host.engines[souk].program()[0] == first
    host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk, "bundle": bundle(), "model_keys": {"anthropic": SECRET}},
    )
    assert host.engines[souk].program()[0] != first
    # The same bundle again with a new key replaces the key; it isn't "already in effect".
    again = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk, "bundle": bundle(), "model_keys": {"anthropic": "k2"}},
    )
    assert again["model_keys"] == ["anthropic"]
    assert host.models.keys[souk, OPUS] == "k2"


def test_a_revision_that_sends_evidence_somewhere_new_waits_only_the_notice(
    host, monkeypatch
):
    def noticed(b):
        return dict(b, **{"souk.py": b["souk.py"].replace("= 0", "= 100")})

    created = host.call("owner", "souk_create", {"bundle": noticed(bundle(None))})
    souk = created["souk_id"]
    monkeypatch.setenv("SOUK_ENV", "prod")
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    e = host.engines[souk]
    e.receive(Joined(Member("ann", ("owner",)), souk=souk))
    before = time.time()
    host.call(
        "owner",
        "souk_revise",
        {
            "souk_id": souk,
            "bundle": noticed(bundle()),
            "model_keys": {"anthropic": SECRET},
        },
    )
    # A new provider waits the program's own notice, and members read where it sends.
    pending = host.call("ann", "souk_program", {"souk_id": souk})["pending"]
    said = "This revision sends what the program shows its Amin to anthropic."
    assert pending["widens"] == [said]
    assert before + 100 <= pending["effective_at"] < before + 200
    assert any(said in r["payload"].get("text", "") for r in e.inbox("ann"))


def test_a_revision_awaiting_approval_stores_no_key(host):
    approved = bundle(None)
    approved["souk.py"] = (
        approved["souk.py"]
        .replace("from souk import", "from souk import approve_by,")
        .replace(
            'if c.tool == "revise" and c.args.get("by") != c.args.get("creator"):\n'
            '        return deny("Only the creator revises.")',
            'if c.tool == "revise" and c.origin != "approved":\n'
            '        return approve_by(s.members_with("owner"))',
        )
    )
    souk = host.call("owner", "souk_create", {"bundle": approved})["souk_id"]
    host.engines[souk].receive(Joined(Member("ann", ("owner",)), souk=souk))
    asked = host.call(
        "owner",
        "souk_revise",
        {"souk_id": souk, "bundle": bundle(), "model_keys": {"anthropic": SECRET}},
    )
    assert asked["approval"] == "pending" and "not stored" in asked["model_keys"]
    assert host.models.keys == {}


def test_a_default_model_souk_says_nothing_about_models(host):
    souk = host.call("owner", "souk_create", {"bundle": bundle(None), "listed": True})[
        "souk_id"
    ]
    assert "models" not in host.call("owner", "souk_program", {"souk_id": souk})
    assert "models" not in host.call("owner", "souk_discover", {})[0]
    assert "outside this environment" not in host.call(
        "owner", "souk_guide", {"souk_id": souk}
    )
    with pytest.raises(ValueError, match="no run"):
        host.call(
            "owner",
            "souk_revise",
            {"souk_id": souk, "bundle": bundle(None), "model_keys": {"openai": "k"}},
        )


def test_an_undeclared_model_never_runs(host):
    sneaky = bundle(None)
    sneaky["souk.py"] = sneaky["souk.py"].replace(
        'run("prompts/work.md", )',
        'run("prompts/work.md", **{"model": "openai:gpt-6"})',
    )
    souk = host.call("owner", "souk_create", {"bundle": sneaky})["souk_id"]
    e = host.engines[souk]
    thread = e.open_thread(["owner"])
    message(e, "owner", "hello", thread=thread)
    assert not e.rows("runs")
    assert any(
        "written literally" in json.dumps(x["payload"])
        for x in e.store.events(souk)
        if x["kind"] == "ActionError"
    )


def test_an_open_thread_keeps_its_revisions_model(host, monkeypatch):
    souk = host.call(
        "owner",
        "souk_create",
        {"bundle": bundle(), "model_keys": {"anthropic": SECRET}},
    )["souk_id"]
    monkeypatch.setenv("SOUK_ENV", "prod")
    host.call("owner", "souk_revise", {"souk_id": souk, "engage_notice": True})
    e = host.engines[souk]
    old = e.open_thread(["owner"])
    host.call(
        "owner",
        "souk_revise",
        {
            "souk_id": souk,
            "bundle": bundle("openai:gpt-6"),
            "model_keys": {"openai": "sk-openai"},
        },
    )
    new = e.open_thread(["owner"])
    message(e, "owner", "old", thread=old)
    message(e, "owner", "new", thread=new)
    models = {r["thread"]: r["model"] for r in e.rows("runs").values()}
    assert models == {old: OPUS, new: "openai:gpt-6"}
    listed = past_runs(e, {})["runs"]
    assert {r["model"] for r in listed} == {OPUS, "openai:gpt-6"}


def test_a_refused_key_interrupts_the_run_with_its_reason(host):
    souk = host.call(
        "owner",
        "souk_create",
        {"bundle": bundle(), "model_keys": {"anthropic": SECRET}},
    )["souk_id"]
    e = host.engines[souk]
    thread = e.open_thread(["owner"])
    message(e, "owner", "hello", thread=thread)
    reason = "the provider refused this Souk's key for anthropic"

    class Refused:
        def run(self, request, execute):
            raise ModelRefused(reason)

    with pytest.raises(ModelRefused):
        e.run_next(Refused())
    interrupted = [x for x in e.store.events(souk) if x["kind"] == "RunInterrupted"]
    assert interrupted[-1]["payload"]["reason"].startswith(reason + ".")
    assert past_runs(e, {})["runs"][0]["reason"].startswith(reason)


# The runtime, faked at its embedding seam: agents, BYOK configuration and settings.


@pytest.fixture
def runtime(monkeypatch):
    from pydantic import BaseModel

    agents, settings, configured = {}, {}, []
    outcome = {"failure_kind": None}

    class Endpoint(BaseModel):
        kind: str
        base_url: str

    async def provision_service_principal(database, *, service_key, provider, now):
        agent = agents.setdefault(service_key, uuid4())
        return SimpleNamespace(principal=service_key, agent_id=agent)

    async def configure_byok_provider(database, _settings, principal, **args):
        if args["credential"].startswith("bad"):
            raise ValueError("Provider connection is invalid, not ready")
        configured.append(dict(args, principal=principal))
        connection = uuid4()
        settings[args["agent_id"]] = SimpleNamespace(
            provider_connection_id=connection,
            model=SimpleNamespace(kind="byok", model=args["model"]),
        )
        return SimpleNamespace(connection_id=connection)

    async def read_agent_settings(database, principal, *, agent_id):
        return settings.get(
            agent_id,
            SimpleNamespace(
                provider_connection_id=None, model=SimpleNamespace(kind="hosted")
            ),
        )

    async def start_host_turn(database, principal, **args):
        return SimpleNamespace(run_id=uuid4(), conversation_id=uuid4())

    async def execute(run_id):
        kind = outcome["failure_kind"]
        return SimpleNamespace(
            kind="executed",
            completion=SimpleNamespace(
                kind="failed" if kind else "completed",
                failure_kind=kind,
                retry_safety="unsafe",
                final_text=None,
            ),
        )

    modules = {
        "managed_agent_runtime.embedding": dict(
            OpenRuntimeSettings=lambda **_: SimpleNamespace(),
            provision_service_principal=provision_service_principal,
            configure_byok_provider=configure_byok_provider,
            read_agent_settings=read_agent_settings,
            start_host_turn=start_host_turn,
        ),
        "managed_agent_runtime.contracts.agent": dict(
            HostedDefaultModelConfig=lambda: None
        ),
        "managed_agent_runtime.contracts.message_blocks": dict(
            BlockMessageCreateRequest=lambda **args: args
        ),
        "managed_agent_runtime.contracts.messaging": dict(MESSAGE_MAX_ATTACHMENTS=8),
        "managed_agent_runtime.contracts.provider_connections": dict(
            CatalogProviderEndpoint=lambda provider_key: provider_key,
            ProviderEndpoint=Endpoint,
        ),
        "managed_agent_runtime.adapters.provider_catalog": dict(
            PROVIDER_CATALOG={
                "anthropic": SimpleNamespace(base_url="https://api.anthropic.com/v1")
            }
        ),
        "managed_agent_runtime.domain.errors": dict(DependencyUnavailable=OSError),
    }
    for name, attributes in modules.items():
        monkeypatch.setitem(sys.modules, name, types.SimpleNamespace(**attributes))
    monkeypatch.setenv("SOUK_RUNTIME_ENV_FILE", "unused")
    from runtime_session import ProviderChoice, RuntimeSession

    def session():
        s = RuntimeSession(
            provider=ProviderChoice(
                endpoint="deepseek",
                model="deepseek-flash",
                credential="operator-key",
                streaming_mode="required",
                probe=None,
            )
        )
        s.worker = SimpleNamespace(
            database=None, executor=SimpleNamespace(execute=execute)
        )
        return s

    return SimpleNamespace(
        session=session, agents=agents, configured=configured, outcome=outcome
    )


def request(model=None):
    return {
        "id": "1:0",
        "thread": "t",
        "context": [],
        "tools": [],
        "model": model,
        "member": None,
    }


def test_each_souk_and_model_has_its_own_agent(runtime):
    s = runtime.session()
    asyncio.run(s.configure_model("a", OPUS, SECRET))
    asyncio.run(s.configure_model("b", "anthropic:claude-sonnet-5-5", "sk-b"))
    asyncio.run(s.execute("a", request(OPUS), None, now=0))
    asyncio.run(s.execute("a", request(), None, now=0))
    keys = [c["principal"] for c in runtime.configured]
    assert len(set(keys)) == 3 and keys[2] == "souk.a"
    assert [c["model"] for c in runtime.configured] == [
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "deepseek-flash",
    ]
    assert [c["endpoint"] for c in runtime.configured] == [
        "anthropic",
        "anthropic",
        "deepseek",
    ]
    # The default path keeps the operator's key; each agent's request ID names its provider.
    default = runtime.configured[2]
    assert default["request_id"].startswith(f"souk-provider:{default['agent_id']}:")
    assert default["credential"] == "operator-key"
    assert asyncio.run(s.keyed_models("a", [OPUS, "anthropic:other"])) == {OPUS}


def test_a_model_keyed_in_one_souk_needs_its_own_key_in_another(runtime):
    s = runtime.session()
    asyncio.run(s.configure_model("a", OPUS, SECRET))
    asyncio.run(s.execute("a", request(OPUS), None, now=0))
    with pytest.raises(ModelRefused, match="no key for anthropic"):
        asyncio.run(s.execute("b", request(OPUS), None, now=0))


def test_a_model_without_a_key_or_with_a_refused_one_never_falls_back(runtime):
    s = runtime.session()
    with pytest.raises(ModelRefused, match="no key for anthropic"):
        asyncio.run(s.execute("a", request(OPUS), None, now=0))
    with pytest.raises(ValueError, match="not ready"):
        asyncio.run(s.configure_model("a", OPUS, "bad-key"))
    asyncio.run(s.configure_model("a", OPUS, SECRET))
    runtime.outcome["failure_kind"] = "needs_auth"
    with pytest.raises(
        ModelRefused, match="the provider refused this Souk's key for anthropic"
    ):
        asyncio.run(s.execute("a", request(OPUS), None, now=0))
    assert all(c["model"] != "deepseek-flash" for c in runtime.configured)


def test_a_provider_setup_failure_fails_health_and_says_no_rerun_helps(runtime):
    s = runtime.session()
    s.provider = replace(s.provider, credential="bad-operator-key")
    with pytest.raises(ModelRefused, match="not reachable"):
        asyncio.run(s.execute("a", request(), None, now=0))
    assert s.provider_call["ok"] is False
    event = dict(
        kind="RunInterrupted", thread="t", payload=dict(reason=MODEL_UNREACHABLE + ".")
    )
    [action] = help_actions(event, retried=False)
    assert action["kind"] == "post" and "again" not in action["args"]["text"]


def test_a_driven_run_takes_no_model_and_the_guide_states_both(host):
    both = bundle()
    both["souk.py"] = both["souk.py"].replace(
        f"model={OPUS!r})", f'model={OPUS!r}, driver="owner")'
    )
    with pytest.raises(ValueError, match="driver or model, not both"):
        host.call(
            "owner", "souk_create", {"bundle": both, "model_keys": {"anthropic": "k"}}
        )
    apart = bundle()
    apart["souk.py"] = apart["souk.py"].replace(
        f'return [run("prompts/work.md", model={OPUS!r})]',
        f'return [run("prompts/work.md", model={OPUS!r}),'
        ' run("prompts/work.md", driver="owner")]',
    )
    souk = host.call(
        "owner", "souk_create", {"bundle": apart, "model_keys": {"anthropic": "k"}}
    )["souk_id"]
    guide = host.call("owner", "souk_guide", {"souk_id": souk})
    assert "outside this environment's default model" in guide
    assert "## Driven runs" in guide
