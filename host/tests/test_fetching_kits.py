"""Host kit_fetch obeys the same HTTPS, public-address, and run allow_out rules as @tool fetch."""

import pytest
from calls import Context
from test_host import engine


def fetched(e):
    return [x["payload"] for x in e.store.events(e.souk) if x["kind"] == "Fetched"]


def test_a_kit_fetch_goes_as_a_program_tools_does(tmp_path, monkeypatch):
    monkeypatch.setenv("SOUK_ENV", "prod")
    e = engine(tmp_path)
    t = e.open_thread(["alice"])
    # Public HTTPS only, and logged even when refused.
    for url, reason in (
        ("http://lab.example/coa", "https URLs only"),
        ("https://127.0.0.1/api/dev/peptide-coa/b", "private address"),
    ):
        with pytest.raises(ValueError, match=reason):
            e.kit_fetch("external.read", url, Context(e, t, "program", 0, "c"))
    assert [f["url"] for f in fetched(e)] == [
        "http://lab.example/coa",
        "https://127.0.0.1/api/dev/peptide-coa/b",
    ]
    # The Amin's call stays within its run's allow_out.
    e.put(
        "runs",
        "run:1",
        dict(
            thread=t,
            state="active",
            network=dict(deny_out=["0.0.0.0/0"], allow_out=["lab.example"]),
        ),
    )
    with pytest.raises(ValueError, match="not in this run's allow_out"):
        e.kit_fetch(
            "external.read",
            "https://evil.example/c",
            Context(e, t, "agent", 0, "run:1:x"),
        )
