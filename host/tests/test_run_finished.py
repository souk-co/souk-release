from pathlib import Path

import pytest
from helpers import ScriptedAgent
from souk_sdk import RunFinished
from test_host import BASE, engine, message

SOURCE = BASE.replace(
    "return []",
    """if isinstance(e, Message):
        return [store(e), run("prompts/work.md")]
    return []""",
)


def test_finished_is_delivered_silently_and_replays(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)
    assert e.run_next(ScriptedAgent([]))
    (event,) = [x for x in e.store.events(e.souk) if x["kind"] == "RunFinished"]
    assert event["thread"] == t
    assert event["payload"]["prompt"] == "prompts/work.md"
    assert event["payload"]["run_id"] in e.rows("runs")
    assert e.rows("decisions")[str(event["seq"])]["actions"] == []
    assert not any(x["kind"] == "Output" for x in e.inbox("alice"))
    assert not any(t.get("help") for t in e.rows("threads").values())
    assert "text" not in event["payload"]
    assert e.replay() == e.store.view(e.souk)


def test_finished_carries_the_runs_last_text(tmp_path):
    # The program decides whether anyone sees it: nothing is posted for it.
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)
    assert e.run_next(ScriptedAgent([], final_text="Nobody here sells bikes."))
    (event,) = [x for x in e.store.events(e.souk) if x["kind"] == "RunFinished"]
    assert event["payload"]["text"] == "Nobody here sells bikes."
    assert not any(x["kind"] == "Output" for x in e.inbox("alice"))
    assert e.replay() == e.store.view(e.souk)


def test_interruption_and_help_do_not_finish(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)

    class Failing:
        def run(self, request, execute):
            raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError):
        e.run_next(Failing())
    assert any(x["kind"] == "RunInterrupted" for x in e.store.events(e.souk))
    message(e, None, kind="help")
    assert e.run_next(ScriptedAgent([], final_text="Help answer."))
    assert not any(x["kind"] == "RunFinished" for x in e.store.events(e.souk))


def test_old_log_without_completion_event_replays(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)
    (run,) = e.rows("runs").values()
    # Before RunFinished, normal completion persisted only the run's state.
    e.store.put(e.souk, "runs", run["id"], run | {"state": "done"}, t)
    before = list(e.store.events(e.souk))
    assert not any(x["kind"] == "RunFinished" for x in before)
    assert e.replay() == e.store.view(e.souk)
    e.deliver()
    assert e.store.events(e.souk) == before


@pytest.mark.parametrize(
    "path",
    sorted((Path(__file__).resolve().parents[2] / "templates").glob("*/souk.py")),
)
def test_shipped_program_ignores_unrelated_completion(path, tmp_path):
    e = engine(tmp_path, path.read_text())
    t = e.open_thread(["alice"])
    seq = e.receive(RunFinished("1:0", "prompts/unused.md", souk=e.souk, thread=t))
    assert e.rows("decisions")[str(seq)]["actions"] == []
    assert not any(x["kind"] == "ProgramError" for x in e.store.events(e.souk))


def test_runs_start_in_the_order_they_were_queued_past_a_digit_boundary(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    message(e, t)
    (run,) = e.rows("runs").values()
    e.store.db.execute("DELETE FROM runs WHERE souk=?", (e.souk,))
    for id in ("100:0", "99:0"):
        e.put("runs", id, run | {"id": id}, t)
    assert e.run_next(ScriptedAgent([]))
    assert e.rows("runs")["99:0"]["state"] == "done"
    assert e.rows("runs")["100:0"]["state"] == "queued"


def test_timers_fire_in_time_order(tmp_path):
    e = engine(tmp_path, SOURCE, bundle={"prompts/work.md": "Work."})
    t = e.open_thread(["alice"])
    for id, name, at in (
        ("100:0", "second", 20),
        ("99:0", "third", 30),
        ("101:0", "first", 15),
    ):
        e.put(
            "timers",
            id,
            dict(id=id, name=name, at=at, thread=t, souk=e.souk, fired=False),
            t,
        )
    e.advance(40)
    fired = [
        x["payload"]["name"] for x in e.store.events(e.souk) if x["kind"] == "Timer"
    ]
    assert fired == ["first", "second", "third"]
