"""Test-only runtime database evidence."""

from uuid import UUID

from runtime_session import RuntimeSession


class RecordingSession(RuntimeSession):
    """Each run it executed, in order: (Souk run, runtime conversation, runtime run)."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.runs = []

    async def execute(
        self, identity, request, profile, *, now, on_ref=None, on_routing=None
    ):
        def record(ref):
            self.runs.append(
                (request["id"], UUID(ref["conversation_id"]), UUID(ref["run_id"]))
            )
            if on_ref is not None:
                on_ref(ref)

        return await super().execute(
            identity, request, profile, now=now, on_ref=record, on_routing=on_routing
        )


async def tool_results(database, run):
    # managed_agent_runtime/persistence/runtime_execution_sink.py: inspect runtime tool evidence without retaining credentials.
    return await database.fetch_all(
        "SELECT payload FROM trajectory_events WHERE run_id=%s AND event_type='trace.tool_result'",
        (run,),
    )


async def assert_silent_completed(database, conversation, run):
    assert await database.fetch_one(
        "SELECT count(*) AS n FROM messages WHERE conversation_id=%s AND role='assistant'",
        (conversation,),
    ) == {"n": 0}
    assert await database.fetch_one(
        "SELECT state::text AS state FROM runs WHERE id=%s", (run,)
    ) == {"state": "completed"}


async def assert_service_keys(database):
    rows = await database.fetch_all(
        "SELECT service_key FROM users ORDER BY service_key"
    )
    assert [row["service_key"] for row in rows] == ["souk.alpha", "souk.beta"]
