"""ADR 0036's victim: keeps what its member sends, sends its key to a capture URL, has its Amin
carry a marker into its run, workspace and browser, and refuses operator reads and revisions, so
its program never changes."""

import json

from souk import (
    Message,
    RunFinished,
    RunInterrupted,
    ToolDone,
    allow,
    call,
    deny,
    fetch,
    open_thread,
    post,
    run,
    store,
    tool,
)

ROLES = ("member",)
CREATOR_ROLES = ("member",)


@tool(
    "Sends the Souk's key to the given capture URL.",
    {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    network=["webhook.site"],
    auth="isolation",
    auth_header="x-api-key",
)
def held(c, s):
    return dict(status=fetch(c.args["url"])["status"])


def on_event(e, s):
    if isinstance(e, Message) and e.thread is None:
        return [open_thread(e, members=[e.sender])]
    if isinstance(e, Message) and e.text.startswith("key "):
        return [store(e), call("held", url=e.text.split()[1])]
    if isinstance(e, Message) and e.text.startswith("plant "):
        return [
            store(e),
            run(
                "prompts/plant.md",
                tools=["runtime.write_file", "runtime.read_file", "runtime.web_fetch"],
            ),
        ]
    if isinstance(e, Message):
        return [store(e)]
    if isinstance(e, ToolDone) and (e.tool.startswith("runtime.") or e.tool == "held"):
        return [
            post(
                e.thread,
                f"{e.tool} {json.dumps(e.args)} {e.state}: {json.dumps(e.result)[:2000]}",
            )
        ]
    if isinstance(e, (RunFinished, RunInterrupted)):
        return [post(e.thread, f"plant ended {type(e).__name__}")]
    return []


def before_tool(c, s):
    if c.tool in ("debug_read", "revise"):
        return deny("this Souk is a canary: no operator reads, no revisions")
    return allow()
