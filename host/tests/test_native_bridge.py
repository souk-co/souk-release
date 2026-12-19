"""Bridged native calls must not starve the handlers they wait for."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

pytest.importorskip("langchain")

from runtime_natives import NativeBridge
from tools import native_dispatch, native_schema


def test_as_many_calls_as_the_loop_has_threads_still_finish():
    async def handler(request):
        # A runtime handler that needs the loop's default executor, as file and DNS work does.
        return await asyncio.to_thread(lambda: request.tool_call["args"]["n"])

    def execute(call_id, name, args):
        return {
            "state": "done",
            "result": native_dispatch.get()(args),
            "call_id": call_id,
        }

    tool = SimpleNamespace(tool_call_schema={"type": "object"})

    class Request(SimpleNamespace):
        def override(self, tool_call):
            return Request(tool_call=tool_call, tool=tool)

    async def main():
        pool = ThreadPoolExecutor(max_workers=2)
        asyncio.get_running_loop().set_default_executor(pool)
        bridge = NativeBridge(execute, {"read_file"})
        calls = [
            bridge.awrap_tool_call(
                Request(
                    tool_call={"id": str(n), "name": "read_file", "args": {"n": n}},
                    tool=tool,
                ),
                handler,
            )
            for n in range(4)
        ]
        return await asyncio.wait_for(asyncio.gather(*calls), timeout=10)

    assert len(asyncio.run(main())) == 4


@pytest.mark.parametrize("old", ["read_message_file", "read_message_image"])
def test_a_renamed_tool_reaches_the_guard_under_the_programs_name(old):
    # Rewriting the program's tool to the new name would let a before_tool written for the
    # old name stop firing: the model calls read_attachment, the guard must see the old name.
    seen = []

    def execute(call_id, name, args):
        seen.append((name, native_schema.get()[0]))
        return {"state": "denied", "call_id": call_id}

    bridge = NativeBridge(execute, {old})
    request = SimpleNamespace(
        tool_call={"id": "1", "name": "read_attachment", "args": {}},
        tool=SimpleNamespace(tool_call_schema={"type": "object"}),
    )
    assert bridge.names == {"read_attachment"}
    bridge.wrap_tool_call(request, lambda r: pytest.fail("a denied call ran"))
    assert seen == [(f"runtime.{old}", f"runtime.{old}")]


def test_a_failed_model_call_records_where_it_was_raised():
    # The runtime logs only an error's class; the run row names its line, not its message.
    from runtime_natives import ModelTimes

    def handler(request):
        return None + request

    times = ModelTimes(lambda: 1.0)
    with pytest.raises(TypeError):
        times.wrap_model_call("secret prompt", handler)
    [call] = times.calls
    assert call["error"] == "TypeError"
    assert call["where"][-1].startswith("tests/test_native_bridge.py:")
    assert call["where"][-1].endswith(" handler")
    assert "secret" not in str(call)
