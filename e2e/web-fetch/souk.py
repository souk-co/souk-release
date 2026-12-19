"""The release journey's check of web_fetch: one run fetches the page a member names, and the
program posts the fetch's result as the run got it."""

import json

from souk import (
    Message,
    RunFinished,
    RunInterrupted,
    ToolDone,
    allow,
    deny,
    open_thread,
    post,
    run,
    store,
)

ROLES = ("member",)
CREATOR_ROLES = ("member",)


def on_event(e, s):
    if isinstance(e, Message) and e.thread is None:
        return [open_thread(e, members=[e.sender])]
    if isinstance(e, Message):
        return [store(e), run("prompts/fetch.md", tools=["runtime.web_fetch"])]
    if isinstance(e, ToolDone) and e.tool == "runtime.web_fetch":
        return [post(e.thread, f"web_fetch {e.state}: {json.dumps(e.result)}")]
    # Posted after any fetch's result, so a run that never fetched fails the journey at once.
    if isinstance(e, (RunFinished, RunInterrupted)):
        return [post(e.thread, "web_fetch ended: the run is over")]
    return []


def before_tool(c, s):
    if c.tool == "revise":
        return deny("Nobody revises this check.")
    return allow()
