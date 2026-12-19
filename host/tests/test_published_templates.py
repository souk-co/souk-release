"""Templates are data an operator publishes to a running host, not files in its image: a starting
copy for new Souks, checked as any bundle is, and a public change record for each change."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest
from helpers import SAMPLE_BUNDLE, http_json, managed_host, sample_templates, serve_host
from records import Records

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "operator-token"
T = "sample"
RECURSIVE = SAMPLE_BUNDLE
SMALL = """from souk import *
KITS = ("diagnostics",)
ROLES = ("member",)
CREATOR_ROLES = ("member",)
def on_event(e, s): return []
def before_tool(c, s):
    if c.tool == "revise":
        return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")
    return allow()
"""


@pytest.fixture
def served(tmp_path):
    """A host with no templates folder, as a CVM is, and signed change records."""
    with managed_host(tmp_path) as host:
        host.operator_token_sha256 = hashlib.sha256(TOKEN.encode()).hexdigest()
        host.records = host.store.records = Records(host.store, os.urandom(32))
        with serve_host(host) as server:
            host.url = f"http://127.0.0.1:{server.server_port}"
            yield (
                host,
                lambda path, body, token=TOKEN: http_json(
                    server.server_port, path, body, token=token, timeout=30
                ),
            )


def publish(http, name, bundle, token=TOKEN):
    return http("/api/operator/templates", {"name": name, "bundle": bundle}, token)


def test_with_none_published_a_template_creation_says_to_use_a_folder(served):
    host, _ = served
    assert host.call("owner", "souk_templates", {}) == []
    with pytest.raises(ValueError, match="no template named bonus.*program folder"):
        host.create("owner", {"template": "bonus"})


def test_a_published_template_lists_creates_and_is_recorded(served):
    host, http = served
    status, published = publish(http, T, RECURSIVE)
    assert status == 200 and published["version"] == 1
    (listed,) = host.call("owner", "souk_templates", {})
    # The shape every client reads, unchanged.
    assert set(listed) == {"template", "summary", "roles"} and listed["template"] == T
    souk = host.create("owner", {"template": T})["souk_id"]
    assert host.store.instances()[souk]["template"] == T
    e = host.engines[souk]
    assert e.bundle(e.program()[0])["souk.py"] == RECURSIVE["souk.py"]
    (record,) = [r for r in host.records.since()["records"] if r["kind"] == "template"]
    assert record["body"] == dict(name=T, sha256=published["sha256"], version=1)


def test_a_new_template_never_changes_an_existing_souk(served):
    host, http = served
    publish(http, T, RECURSIVE)
    souk = host.create("owner", {"template": T})["souk_id"]
    e = host.engines[souk]
    before = e.program()[0]
    changed = RECURSIVE | {"guide.md": "Another program entirely."}
    assert publish(http, T, changed)[1]["version"] == 2
    assert e.program()[0] == before and "Another" not in e.bundle(before)["guide.md"]
    # The publish route takes a name and a bundle, never a Souk.
    status, _ = http(
        "/api/operator/templates", {"name": T, "bundle": changed, "souk_id": souk}
    )
    assert status == 200 and e.program()[0] == before
    newer = host.create("owner", {"template": T})["souk_id"]
    ne = host.engines[newer]
    assert "Another" in ne.bundle(ne.program()[0])["guide.md"]


def test_publishing_checks_the_bundle_as_creation_does(served):
    host, http = served
    for bundle, why in (
        ({"souk.py": SMALL}, "guide.md"),
        ({"souk.py": SMALL, "guide.md": "x", "kits/governance.py": "x"}, "unsupported"),
        ({"souk.py": SMALL + "#" * (256 << 10), "guide.md": "x"}, "exceeds"),
        (
            {
                "souk.py": SMALL.replace(
                    'return Decision("allow", {"rule": "governance"}) if c.origin == "member" and c.args.get("by") == c.args.get("creator") else deny("creator only")',
                    "return allow()",
                ),
                "guide.md": "x",
            },
            "revise",
        ),
        (
            {
                "souk.py": SMALL.replace('("diagnostics",)', '("nothing",)'),
                "guide.md": "x",
            },
            "KITS",
        ),
        ({"souk.py": SMALL, "guide.md": "x", "client/../x": "y"}, "unsupported"),
    ):
        status, answer = publish(http, "small", bundle)
        assert status == 400 and why in answer["error"], answer
    assert publish(http, "Bad Name", {"souk.py": SMALL, "guide.md": "x"})[0] == 400
    # A renamed template name from earlier releases stays reserved.
    status, answer = publish(http, "souk-souk", {"souk.py": SMALL, "guide.md": "x"})
    assert status == 400 and "still run" in answer["error"]
    assert host.call("owner", "souk_templates", {}) == []


def test_only_an_operator_publishes_or_removes(served):
    host, http = served
    bundle = {"souk.py": SMALL, "guide.md": "Small."}
    assert publish(http, "small", bundle, token="not-the-token")[0] == 401
    member = host.auth.issue("someone")
    assert publish(http, "small", bundle, token=member)[0] == 401
    assert publish(http, "small", bundle)[0] == 200
    assert (
        http("/api/operator/templates", {"name": "small", "delete": True}, "x")[0]
        == 401
    )
    status, removed = http("/api/operator/templates", {"name": "small", "delete": True})
    assert (status, removed["sha256"], removed["version"]) == (200, None, 2)
    assert host.call("owner", "souk_templates", {}) == []
    host.operator_token_sha256 = ""
    assert publish(http, "small", bundle)[0] == 404


def test_a_checkout_folder_serves_templates_without_publishing(tmp_path):
    with managed_host(tmp_path, sample_templates(tmp_path)) as host:
        names = {t["template"] for t in host.call("owner", "souk_templates", {})}
        assert names == {"sample"}


def test_the_connector_publishes_a_folder_with_the_token_from_the_environment(
    served, tmp_path, monkeypatch, capsys
):
    host, _ = served
    templates = sample_templates(tmp_path)
    spec = importlib.util.spec_from_file_location(
        "souk_cli", ROOT / "connector/souk.py"
    )
    assert spec and spec.loader
    connector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(connector)
    command = ["template", "publish", host.url, T, str(templates / T)]
    monkeypatch.delenv("SOUK_OPERATOR_TOKEN", raising=False)
    assert connector.main(command) == 1
    assert "SOUK_OPERATOR_TOKEN" in capsys.readouterr().err
    monkeypatch.setenv("SOUK_OPERATOR_TOKEN", TOKEN)
    assert connector.main(command) == 0
    assert TOKEN not in capsys.readouterr().out
    assert [t["template"] for t in host.call("owner", "souk_templates", {})] == [T]
    assert connector.main(["template", "remove", host.url, T]) == 0
    assert host.call("owner", "souk_templates", {}) == []


def test_a_souk_records_the_template_version_it_came_from(served):
    host, http = served
    publish(http, T, RECURSIVE)
    published = publish(
        http, T, dict(RECURSIVE, **{"guide.md": RECURSIVE["guide.md"] + "\n"})
    )[1]
    souk = host.create("owner", {"template": T})["souk_id"]
    said = f"Created from template {T}, version 2, sha256 {published['sha256']}."
    assert host.call("owner", "souk_program", {"souk_id": souk})["created_from"] == said
    assert said in host.call("owner", "souk_guide", {"souk_id": souk})
    (record,) = [
        r["body"]
        for r in host.records.since()["records"]
        if r["body"].get("version") == 2
    ]
    assert record["sha256"] == published["sha256"]


def test_removing_what_is_not_published_records_nothing(served):
    host, http = served
    assert http("/api/operator/templates", {"name": "small", "delete": True})[0] == 400
    publish(http, "small", {"souk.py": SMALL, "guide.md": "Small."})
    assert http("/api/operator/templates", {"name": "small", "delete": True})[0] == 200
    status, answer = http("/api/operator/templates", {"name": "small", "delete": True})
    assert status == 400 and "no template named small is published" in answer["error"]
    assert len(host.records.since()["records"]) == 2
    assert [
        tuple(r) for r in host.store.db.execute("SELECT version FROM templates")
    ] == [(2,)]


def test_an_operator_lists_templates_and_a_non_object_body_is_refused(served):
    host, http = served
    publish(http, "small", {"souk.py": SMALL, "guide.md": "Small."})
    status, listed = http("/api/operator/templates", {})
    assert status == 200 and [t["name"] for t in listed] == ["small"]
    for path in ("/api/operator/templates", "/api/operator/souks/x/request"):
        assert http(path, ["not", "an", "object"])[0] == 400
