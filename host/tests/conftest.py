import os

import pytest


def pytest_collection_modifyitems(config, items):
    # SOUK_TEST_SHARD=k/n keeps every n-th collected test from the k-th: Test runs n shards in parallel.
    shard = os.environ.get("SOUK_TEST_SHARD")
    if not shard:
        return
    k, n = map(int, shard.split("/"))
    if not 1 <= k <= n:
        raise pytest.UsageError(f"SOUK_TEST_SHARD={shard} needs 1 <= k <= n")
    config.hook.pytest_deselected(
        items=[item for index, item in enumerate(items) if index % n != k - 1]
    )
    items[:] = items[k - 1 :: n]


@pytest.fixture
def fake_chain_creation():
    return None


@pytest.fixture(autouse=True)
def settled_delivery(request, monkeypatch):
    # The host clock delivers each follow-up event on a later tick; tests run those ticks at once.
    from engine import Engine

    if request.node.get_closest_marker("one_delivery"):
        return
    deliver = Engine.deliver

    def settle(self):
        last = None
        while True:
            deliver(self)
            seq = self.store.db.execute(
                "SELECT max(seq) FROM events WHERE souk=?", (self.souk,)
            ).fetchone()[0]
            if seq == last:
                return
            last = seq

    monkeypatch.setattr(Engine, "deliver", settle)


@pytest.fixture(autouse=True)
def gvisor_resource_labels(monkeypatch):
    import os

    if not (
        os.environ.get("SOUK_GVISOR_TEST") == "1"
        or os.environ.get("SOUK_SANDBOX_PROVIDER") == "gvisor"
    ):
        return
    from gvisor_sandbox import GVisorSandboxProvider

    docker = GVisorSandboxProvider._docker

    async def labelled(self, *args, **kwargs):
        prefix = (
            1 if args[0] == "run" else 2 if args[:2] == ("network", "create") else 0
        )
        if prefix:
            args = (*args[:prefix], "--label", "souk-gvisor-test=1", *args[prefix:])
        return await docker(self, *args, **kwargs)

    monkeypatch.setattr(GVisorSandboxProvider, "_docker", labelled)


@pytest.fixture(autouse=True)
def store_scoped(monkeypatch):
    # ADR 0036: every test's stores fail it on a Souk-keyed statement outside Store.scoped/HostQueries.
    from store import Store
    from store_scope import watch

    found = []
    init = Store.__init__

    def watched(self, *args, **kwargs):
        init(self, *args, **kwargs)
        found.append(watch(self))

    monkeypatch.setattr(Store, "__init__", watched)
    yield
    problems = sorted({p for each in found for p in each})
    assert not problems, "\n".join(f"{why}: {sql}" for why, sql in problems[:20])
