"""Opt-in member-governed sanitized diagnostic summary kit."""

MAX_EXPORT_LIMIT = 50


def export(limit=20, *, thread=None):
    """Program action requesting a sanitized run and tool-status summary."""
    from souk import call

    payload = {"limit": limit}
    if thread is not None:
        payload["thread"] = thread
    return call("diagnostics.export", thread=thread, **payload)


EXPORT_SCHEMA = {
    "type": "object",
    "description": "Export sanitized run states, timings, interruption reasons, and tool counts.",
    "properties": {
        "limit": {"type": "integer", "minimum": 1, "maximum": MAX_EXPORT_LIMIT},
        "thread": {"type": "string"},
    },
}


def _execute(args, ctx):
    from runs import past_runs

    limit = args.get("limit", 20)
    if type(limit) is not int or not 1 <= limit <= MAX_EXPORT_LIMIT:
        raise ValueError(f"limit must be an integer from 1 to {MAX_EXPORT_LIMIT}")
    thread = args.get("thread")
    if thread is not None and (not isinstance(thread, str) or not thread):
        raise ValueError("thread must be a non-empty string when provided")
    query = {"limit": limit}
    if thread is not None:
        query["thread"] = thread
    summary = past_runs(ctx.engine, query)
    return {
        "souk": ctx.engine.souk,
        "program_sha": ctx.engine.program()[0],
        "runs": summary.get("runs", []),
        "more": bool(summary.get("more", False)),
    }


def register(registry):
    from tools import Tool

    registry.register(
        Tool(
            "diagnostics.export",
            EXPORT_SCHEMA,
            _execute,
            internal=True,
            program_only=True,
            receipt_fields=("limit", "thread"),
        )
    )


def guide_notice(_engine):
    return (
        "Diagnostics: this Souk declares the opt-in `diagnostics` kit (`diagnostics.export`), "
        "governed by `before_tool`, which exports only sanitized run statuses, timings, "
        "interruption reasons, and tool counts—never message text, files, or raw prompts."
    )
