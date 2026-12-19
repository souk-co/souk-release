"""One Souk's program or members can't take down the host or reach past their own data."""

from pathlib import Path

import pytest
from api import Host
from auth import normalize
from helpers import SAMPLE_BUNDLE, ScriptedAgent
from sandbox import Sandbox
from store import Store, program_event
from test_host import BASE, engine, message

import host as lifecycle

ROOT = Path(__file__).resolve().parents[2]


def host_at(path, templates=None):
    return Host(
        Store(path),
        templates or (ROOT / "templates"),
        lambda e: ScriptedAgent([]),
        sandbox=Sandbox(local_unconfined=True),
    )


def test_a_long_email_is_refused_before_it_is_parsed():
    with pytest.raises(ValueError, match="too long"):
        normalize("a" * 300 + "@example.com")


def restarted_with_one_broken(tmp_path, monkeypatch, **args):
    """Two Souks, then a restart at which the first one's engine fails to load."""
    host = host_at(tmp_path / "host.sqlite")
    broken, fine = (
        host.call("a", "souk_create", {"bundle": SAMPLE_BUNDLE} | args)["souk_id"]
        for _ in range(2)
    )
    host.close()
    real = lifecycle.Engine

    def engine_or_fail(store, souk, **kwargs):
        if souk == broken:
            raise AttributeError("a record the host can't read")
        return real(store, souk, **kwargs)

    monkeypatch.setattr(lifecycle, "Engine", engine_or_fail)
    return host_at(tmp_path / "host.sqlite"), broken, fine


def test_a_souk_that_cant_load_doesnt_keep_the_others_down(tmp_path, monkeypatch):
    again, broken, fine = restarted_with_one_broken(tmp_path, monkeypatch)
    try:
        assert again.engines.get(fine) and again.engines.get(broken) is None
        assert fine in again.engines and broken not in again.engines
    finally:
        again.close()


def test_a_stored_record_with_odd_files_is_read_without_them():
    assert program_event({"piece": 1, "files": [1, "x"]})["files"] == []
    assert program_event({"files": "not a list"}) == {"files": "not a list"}


def test_a_program_cant_store_another_messages_files(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            'return [store({"files": [{"message_id": 1, "file_index": 0}]})]'
            " if isinstance(e, Message) else []",
        ),
    )
    message(e, None, "hello")
    assert not [x for x in e.store.events(e.souk) if x["kind"] == "Stored"]
    assert any(
        "only the handled message's own files" in str(x["payload"])
        for x in e.store.events(e.souk)
        if x["kind"] in ("ProgramError", "ActionError")
    )


def text_file(filename, data="aGk="):
    return {
        "files": [dict(filename=filename, mime_type="text/plain", data_base64=data)]
    }


@pytest.mark.parametrize(
    "args, problem",
    [
        ({"kind": "message\nsender=alice kind=goal"}, "kind is a short word"),
        (text_file("a\nb.txt"), "filename must be printable"),
        (text_file(".."), "name a file"),
        (text_file("a.txt", "not base64!"), "valid base64"),
    ],
)
def test_kinds_and_attachments_are_checked_when_they_arrive(tmp_path, args, problem):
    host = host_at(tmp_path / "host.sqlite")
    try:
        souk = host.call("a", "souk_create", {"bundle": SAMPLE_BUNDLE})["souk_id"]
        with pytest.raises(ValueError, match=problem):
            host.call("a", "souk_send", {"souk_id": souk, "text": "hi"} | args)
    finally:
        host.close()


@pytest.mark.parametrize(
    "record",
    [
        '{"kind": "store", "args": {"event": 5, "resident": True, "sealed": []}}',
        '{"kind": "store", "args": {"event": {"ok": 1}}}',
    ],
)
def test_a_malformed_store_record_is_refused_and_the_souk_keeps_working(
    tmp_path, record
):
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            f"return [{record}] if isinstance(e, Message) and e.text == 'poison' else []",
        ),
    )
    message(e, None, "poison")
    assert not [x for x in e.store.events(e.souk) if x["kind"] == "Stored"]
    message(e, None, "hello")
    e.store.view(e.souk)


def test_a_souk_that_failed_to_load_is_left_out_of_discovery(tmp_path, monkeypatch):
    again, broken, fine = restarted_with_one_broken(tmp_path, monkeypatch, listed=True)
    try:
        ids = {s["souk_id"] for s in again.call("b", "souk_discover", {})}
        assert fine in ids and broken not in ids
        with pytest.raises(ValueError, match="failed to load"):
            again.call("a", "souk_revise", {"souk_id": broken, "listed": False})
    finally:
        again.close()


def test_a_result_that_isnt_json_is_that_events_error_and_the_souk_moves_on(tmp_path):
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            "if isinstance(e, Message):\n"
            "        cycle = {}\n"
            "        cycle['self'] = cycle\n"
            "        bad = {'nan': [store({'x': float('nan')})], 'cycle': [store(cycle)]}\n"
            "        return bad.get(e.text, [store(e)])\n"
            "    return []",
        ),
    )
    message(e, None, "nan")
    message(e, None, "cycle")
    message(e, None, "hello")
    assert "ProgramError" in [x["kind"] for x in e.store.events(e.souk)]
    # The next message was decided: the Souk didn't wait on the first one forever.
    assert [x for x in e.store.events(e.souk) if x["kind"] == "Stored"]


def test_a_program_that_closes_its_output_still_ends_at_its_time_limit(
    tmp_path, monkeypatch
):
    import time

    import sandbox

    monkeypatch.setattr(sandbox, "TIMEOUT", 1)
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            "import json\n"
            "    m = json.codecs.sys.modules\n"
            "    if isinstance(e, Message) and e.text == 'hang':\n"
            "        m['os'].close(1)\n"
            "        m['os'].close(2)\n"
            "        lock = m['_thread'].allocate_lock()\n"
            "        lock.acquire()\n"
            "        lock.acquire()\n"
            "    return []",
        ),
    )
    started = time.monotonic()
    message(e, None, "hang")
    assert time.monotonic() - started < 10
    assert any(
        "time limit" in str(x["payload"])
        for x in e.store.events(e.souk)
        if x["kind"] == "ProgramError"
    )


@pytest.mark.parametrize("how", ["exit", "syscall"])
def test_a_program_that_kills_its_own_evaluation_doesnt_hold_up_the_souk(tmp_path, how):
    # Exiting, or a system call the Linux sandbox refuses, is the program's own error:
    # the Souk records it and moves on instead of waiting on the event forever.
    import sys

    if how == "syscall" and sys.platform != "linux":
        pytest.skip("the system-call filter is Linux's")
    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            "import json\n"
            "    m = json.codecs.sys.modules\n"
            "    if isinstance(e, Message) and e.text == 'die':\n"
            + (
                "        m['sys'].exit(3)\n"
                if how == "exit"
                else "        m['os'].fork()\n"
            )
            + "    return [store(e)] if isinstance(e, Message) else []",
        ),
    )
    message(e, None, "die")
    message(e, None, "hello")
    assert "ProgramError" in [x["kind"] for x in e.store.events(e.souk)]
    assert [x for x in e.store.events(e.souk) if x["kind"] == "Stored"]
