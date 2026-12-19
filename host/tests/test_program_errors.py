import pytest
from helpers import managed_host
from souk_sdk import Joined, Member, Message
from test_host import BASE


@pytest.mark.parametrize(
    "function, body, error",
    [
        ("on_event", 'raise ValueError("broken event")', "ValueError at souk.py line"),
        (
            "on_event",
            'return [open_thread(members=["missing"])]',
            "unknown thread member",
        ),
        (
            "before_tool",
            'raise ValueError("broken guard")',
            "ValueError at souk.py line",
        ),
        ("before_tool", "return True", "before_tool must return allow()"),
        ("before_tool", "return None", "before_tool must return allow()"),
        ("before_tool", 'return {"kind": "modify", "args": 5}', "must return allow()"),
        ("on_event", 'return [deny("no")]', "deny() is a before_tool decision"),
        ("on_event", "return [Action(e.text, {})]", "on_event returns admit"),
        (
            "on_event",
            # Bound only in a function that never runs: passes the load check, fails at
            # runtime, and the program can set error.name to member text.
            "try:\n            missing\n        except Exception as x:\n            x.name = e.text\n            raise\n    def never():\n        global missing\n        missing = 1",
            "NameError at souk.py line",
        ),
        ("on_event", "return [store({})] * 65", "more than 64 actions"),
        ("on_event", 'raise ValueError("x" * 600)', "ValueError at souk.py line"),
    ],
)
def test_creator_errors_coalesce_and_replay(tmp_path, function, body, error):
    source = BASE
    if function == "on_event":
        source = source.replace(
            "return []", f"if isinstance(e, Message):\n        {body}\n    return []"
        )
    else:
        source = source.replace("return allow()", body)
    with managed_host(
        tmp_path, tmp_path / "templates", db="errors.sqlite", close=True
    ) as host:
        store = host.store
        souk = host.create(
            "owner", {"bundle": {"guide.md": "A test Souk.", "souk.py": source}}
        )["souk_id"]
        e = host.engines[souk]
        e.receive(Joined(Member("other"), souk=souk))
        for i in range(2):
            if function == "before_tool":
                result = e.guarded(
                    None,
                    "reply",
                    {"member": "other", "text": "hidden"},
                    call_id=f"call-{i}",
                )
                assert result["state"] == "denied"
            else:
                e.receive(Message(Member("other"), "private", souk=souk))
        rows = [
            r
            for r in host.call("owner", "souk_inbox", {"souk_id": souk})
            if r["kind"] == "ProgramError"
        ]
        assert len(rows) == 1
        p = rows[0]["payload"]
        assert p["function"] == function and error in p["error"]
        # A program's exception message can carry private input; only type and line show.
        assert not any(w in p["error"] for w in ("broken", "xxx", "private"))
        assert p.get("action") in (None, "store", "open_thread", "unknown")
        assert len(p["error"]) <= 500
        assert p["count"] == 2
        assert p["program_sha"] == e.program()[0]
        assert p.get("event_seq") or p.get("call_id") or p.get("slot")
        assert not any(
            r["kind"] == "ProgramError"
            for r in host.call("other", "souk_inbox", {"souk_id": souk})
        )
        if error.startswith("unknown thread member"):
            assert (
                len([r for r in store.events(souk) if r["kind"] == "ActionError"]) == 2
            )
        assert e.replay() == store.view(souk)
        store.rebuild()
        assert e.program_errors("owner") == rows
