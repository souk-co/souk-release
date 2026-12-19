import itertools

import pytest
from engine import Engine
from sandbox import Sandbox
from souk_sdk import Joined, Member, Message
from store import Store

SOURCE = """
from souk import *
def on_event(e, s):
    if isinstance(e, Message) and e.thread:
        return [store(e), run("prompts/work.md", tools=TOOLS)]
    return []
def before_tool(c, s):
    if c.tool == "runs" and c.args.get("thread") != c.thread:
        return modify(**dict(c.args, thread=c.thread))
    if c.tool == "record" and c.args.get("finding") == "secret":
        return deny("not that one")
    return allow()
"""
TRAJECTORY = [
    dict(event_type="trace.model_request", payload=dict(provider_request={"key": "x"})),
    dict(
        event_type="trace.item",
        payload=dict(
            item_seq=1,
            item_kind="message",
            content=dict(role="system", content="Runtime base."),
        ),
    ),
    dict(
        event_type="trace.item",
        payload=dict(
            item_seq=3, item_kind="tool_catalog", content=[{"name": "record"}]
        ),
    ),
    dict(
        event_type="trace.item",
        payload=dict(
            item_seq=2,
            item_kind="message",
            content=dict(
                role="user",
                content=[
                    {"type": "text", "text": "Alice asks: " + "a" * 10_000},
                    {
                        "type": "image_url",
                        "image_url": {"url": "data:image/png;base64,AAAA"},
                    },
                ],
            ),
        ),
    ),
    dict(
        event_type="trace.item",
        payload='{"item_seq": 4, "item_kind": "message", "content": {"role": "assistant",'
        ' "content": "Saving.", "reasoning_content": "Because.", "tool_calls": [{"id": "c1",'
        ' "type": "function", "function": {"name": "record", "arguments": "{\\"finding\\": \\"x\\"}"}}]}}',
    ),
    dict(
        event_type="trace.item",
        payload=dict(
            item_seq=5,
            item_kind="message",
            content=dict(
                role="tool",
                tool_call_id="c1",
                name="record",
                content='{"state": "done"}',
            ),
        ),
    ),
    *(
        dict(
            event_type="trace.item",
            payload=dict(
                item_seq=6 + i,
                item_kind="message",
                content=dict(role="assistant", content="b" * 3_000),
            ),
        )
        for i in range(8)
    ),
]


class Runner:
    def __init__(self, e, calls, ref=None):
        self.e, self.calls, self.ref, self.results = e, calls, ref, []

    def run(self, request, execute):
        if self.ref:
            self.e.set_run_ref(request["id"], {"run_id": self.ref})
        self.results = [execute(*call) for call in self.calls]


def souk(store, id, tools):
    ticks = itertools.count(100, 5)
    e = Engine(
        store, id, sandbox=Sandbox(local_unconfined=True), clock=lambda: next(ticks)
    )
    e.install(
        SOURCE.replace("TOOLS", repr(tools)),
        bundle={"prompts/work.md": "Work on the case."},
    )
    for person in ("alice", "bob"):
        e.receive(Joined(Member(person, ()), souk=id))
    e.run_trace = lambda run_id: TRAJECTORY if run_id == "runtime-1" else []
    return e


def ask(e, thread, runner, sender="alice"):
    e.receive(Message(Member(sender), "hello", souk=e.souk, thread=thread))
    assert e.run_next(runner)
    return runner.results


def test_listed_runs_tool_lists_and_reads_this_threads_runs(tmp_path):
    e = souk(Store(tmp_path / "host.sqlite"), "test", ["record", "runs"])
    t, other = e.open_thread(["alice"]), e.open_thread(["bob"])
    record = dict(finding="x", state="saved", reason="r")
    ask(
        e,
        t,
        Runner(
            e,
            [
                ("c1", "record", record),
                ("c2", "record", record | {"finding": "secret"}),
            ],
            "runtime-1",
        ),
    )
    ask(e, other, Runner(e, []), sender="bob")
    first = next(id for id, r in e.rows("runs").items() if r["thread"] == t)

    # The guard pins the thread, whatever the Amin asked for.
    (listed,) = ask(e, t, Runner(e, [("l", "runs", {"thread": other})]))
    assert listed["state"] == "done"
    runs = listed["result"]["runs"]
    assert [r["thread"] for r in runs] == [t, t] and runs[1]["run"] == first
    assert runs[0]["state"] == "active" and runs[1]["state"] == "done"
    assert runs[1]["prompt"] == "prompts/work.md" and runs[1]["seconds"] > 0
    assert runs[1]["calls"] == {"record": {"done": 1, "denied": 1}}

    (read,) = ask(e, t, Runner(e, [("r", "runs", {"run": first})]))
    steps = read["result"]["steps"]
    assert steps[0] == {"prompt": "prompts/work.md", "text": "Work on the case."}
    assert steps[1]["context"].startswith("Alice asks: ")
    assert steps[1]["context"].endswith("more characters]")
    assert steps[2] == {
        "turn": "Saving.",
        "reasoning": "Because.",
        "calls": [{"id": "c1", "tool": "record", "args": {"finding": "x"}}],
    }
    assert steps[3] == {"call": "c1", "tool": "record", "result": '{"state": "done"}'}
    text = repr(read["result"])
    assert "Runtime base" not in text and "base64" not in text and "key" not in text

    # A read is paged: the rest of the run continues where the page stopped.
    following = read["result"]["next"]
    assert following is not None and len(steps) == following
    (rest,) = ask(e, t, Runner(e, [("p", "runs", {"run": first, "after": following})]))
    assert len(steps) + len(rest["result"]["steps"]) == 4 + 8
    assert rest["result"]["next"] is None


def test_runs_tool_is_unavailable_unless_listed(tmp_path):
    e = souk(Store(tmp_path / "host.sqlite"), "test", ["record"])
    with pytest.raises(PermissionError, match="allowlist"):
        ask(e, e.open_thread(["alice"]), Runner(e, [("l", "runs", {})]))


def test_another_souks_run_is_not_found(tmp_path):
    store = Store(tmp_path / "host.sqlite")
    other = souk(store, "other", ["runs"])
    for _ in range(3):  # its run IDs then differ from this Souk's
        other.open_thread(["bob"])
    ask(other, other.open_thread(["alice"]), Runner(other, [], "runtime-1"))
    (foreign,) = other.rows("runs")
    e = souk(store, "test", ["runs"])
    t = e.open_thread(["alice"])
    assert foreign not in e.rows("runs")
    found = ask(
        e,
        t,
        Runner(e, [("a", "runs", {"run": foreign}), ("b", "runs", {"run": "999:9"})]),
    )
    assert (
        found[0]["result"]
        == found[1]["result"]
        == {"error": "no such run in this Souk"}
    )


def test_guard_can_deny_the_runs_tool(tmp_path):
    e = souk(Store(tmp_path / "host.sqlite"), "test", ["runs"])
    e.install(
        SOURCE.replace("TOOLS", '["runs"]').replace(
            "return allow()",
            'return deny("no looking back") if c.tool == "runs" else allow()',
        ),
        bundle={"prompts/work.md": "Work."},
    )
    (denied,) = ask(e, e.open_thread(["alice"]), Runner(e, [("l", "runs", {})]))
    assert denied["state"] == "denied" and denied["reason"] == "no looking back"
