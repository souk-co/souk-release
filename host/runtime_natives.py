"""Bridge synchronous Souk authority to loop-owned runtime handlers."""

import asyncio
import contextvars
import json
import time
import traceback
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from tools import native_dispatch, native_schema, runtime_natives

if TYPE_CHECKING:

    class AgentMiddleware:
        def __init__(self) -> None: ...

    class ToolMessage:
        def __init__(self, *, content: str, tool_call_id: str, name: str) -> None: ...
        @classmethod
        def model_validate(cls, obj: object) -> "ToolMessage": ...
        def model_copy(self, *, update: Mapping[str, Any]) -> "ToolMessage": ...

    class Command:
        update: Any

        def __init__(self, *, update: Mapping[str, Any]) -> None: ...
else:
    from langchain.agents.middleware import AgentMiddleware
    from langchain_core.messages import ToolMessage
    from langgraph.types import Command


def payload(value: Any, update: dict[str, Any]) -> Any:
    # An archived web_fetch returns a Command; its state update (archive files) skips the journal.
    if isinstance(value, Command):
        update.update(value.update)
        [value] = update.pop("messages")
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return value


def offered_schema(request: Any, tool: str) -> tuple[str, dict[str, Any]]:
    raw = request.tool.tool_call_schema
    schema: dict[str, Any] = (
        cast("dict[str, Any]", raw)
        if isinstance(raw, dict)
        else raw.model_json_schema()
    )
    return tool, schema


def receipt(
    result: Mapping[str, Any], call: Mapping[str, Any], update: Mapping[str, Any]
) -> Any:
    # Preserve native message metadata while returning the Souk guard receipt.
    original = result.get("result")
    if (
        isinstance(original, dict)
        and (original_dict := cast("dict[str, Any]", original)).get("type") == "tool"
    ):
        message = ToolMessage.model_validate(original_dict).model_copy(
            update={"content": json.dumps(result)}
        )
    else:
        message = ToolMessage(
            content=json.dumps(result), tool_call_id=call["id"], name=call["name"]
        )
    return Command(update={**update, "messages": [message]}) if update else message


# A bridged call waits in its thread for a handler on the loop, and that handler may itself
# need the loop's default executor: a few waiting calls sharing that pool would exhaust it.
THREADS = ThreadPoolExecutor(max_workers=64, thread_name_prefix="souk-native")


@contextmanager
def _native_scope(
    request: Any, tool: str, dispatch: Callable[[Any], Any]
) -> Iterator[None]:
    schema_token = native_schema.set(offered_schema(request, tool))
    token = native_dispatch.set(dispatch)
    try:
        yield
    finally:
        native_dispatch.reset(token)
        native_schema.reset(schema_token)


class NativeBridge(AgentMiddleware):
    def __init__(self, executor: Callable[..., Any], names: Iterable[str]) -> None:
        self.executor = executor
        # Runtime tool name -> the Souk tool name its calls are guarded and journaled under.
        self.souk_names = runtime_natives(names)
        self.names = frozenset(self.souk_names)

    async def ordinary(
        self, request: Any, handler: Callable[[Any], Awaitable[Any]]
    ) -> Any:
        loop = asyncio.get_running_loop()
        call = request.tool_call
        update: dict[str, Any] = {}

        async def invoke(args: Any) -> Any:
            return payload(
                await handler(request.override(tool_call={**call, "args": args})),
                update,
            )

        def dispatch(args: Any) -> Any:
            return asyncio.run_coroutine_threadsafe(invoke(args), loop).result()

        tool = self.souk_names[call["name"]]
        with _native_scope(request, tool, dispatch):
            result = await loop.run_in_executor(
                THREADS,
                partial(
                    contextvars.copy_context().run,
                    self.executor,
                    call["id"],
                    tool,
                    call["args"],
                ),
            )
        return receipt(result, call, update)

    def ordinary_sync(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        call = request.tool_call
        update: dict[str, Any] = {}
        tool = self.souk_names[call["name"]]
        with _native_scope(
            request,
            tool,
            lambda args: payload(
                handler(request.override(tool_call={**call, "args": args})), update
            ),
        ):
            result = self.executor(call["id"], tool, call["args"])
        return receipt(result, call, update)

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        if request.tool_call["name"] in self.names:
            return self.ordinary_sync(request, handler)
        return handler(request)

    async def awrap_tool_call(
        self, request: Any, handler: Callable[[Any], Awaitable[Any]]
    ) -> Any:
        if request.tool_call["name"] in self.names:
            return await self.ordinary(request, handler)
        return await handler(request)


def raised_at(error: BaseException, frames: int = 4) -> list[str]:
    """Where an exception was raised: its innermost frames as `package/file.py:line function`.
    Code locations only; the message, which may quote values, is not kept."""
    return [
        f"{'/'.join(Path(f.filename).parts[-2:])}:{f.lineno} {f.name}"
        for f in traceback.extract_tb(error.__traceback__)[-frames:]
    ]


class ModelTimes(AgentMiddleware):
    """Each model call's start, seconds and, if it raised, its exception's class and where it
    was raised: the run outline operators read with a stats token. The runtime logs only the
    class of an error inside a model call (8 Dec: a TypeError in dining-matching), so `where`
    is what names its line. No request or response content is kept."""

    def __init__(self, clock: Callable[[], float]) -> None:
        super().__init__()
        self.clock = clock
        self.calls: list[dict[str, Any]] = []

    def started(self) -> tuple[dict[str, Any], float]:
        call: dict[str, Any] = dict(at=self.clock())
        self.calls.append(call)
        return call, time.monotonic()

    @staticmethod
    def ended(
        call: dict[str, Any], began: float, error: BaseException | None = None
    ) -> None:
        call["seconds"] = round(time.monotonic() - began, 3)
        if error is not None:
            call["error"] = type(error).__name__
            call["where"] = raised_at(error)

    def wrap_model_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        call, began = self.started()
        try:
            response = handler(request)
        except BaseException as error:
            self.ended(call, began, error)
            raise
        self.ended(call, began)
        return response

    async def awrap_model_call(
        self, request: Any, handler: Callable[[Any], Awaitable[Any]]
    ) -> Any:
        call, began = self.started()
        try:
            response = await handler(request)
        except BaseException as error:
            self.ended(call, began, error)
            raise
        self.ended(call, began)
        return response
