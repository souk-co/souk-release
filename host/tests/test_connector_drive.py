import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("souk_cli", ROOT / "connector/souk.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)


def row(kind, content, **extra):
    return json.dumps(dict(type=kind, message=dict(role=kind, content=content)) | extra)


def test_a_claude_session_publishes_from_the_drive_without_tool_output():
    secret = "MEMBER-EVIDENCE-7f3a"
    lines = [
        row("user", "fix the unrelated bug in billing.py", uuid="u0"),
        row("assistant", [{"type": "text", "text": "Fixed billing."}], uuid="a0"),
        row(
            "user",
            "<system-reminder>skip me</system-reminder>A run waits for me in Souk S.",
        ),
        row(
            "assistant",
            [
                {"type": "thinking", "thinking": "private reasoning"},
                {"type": "text", "text": "Reading the run."},
                {
                    "type": "tool_use",
                    "id": "t1",
                    "name": "mcp__souk__souk_drive",
                    "input": {"souk_id": "S", "run_id": "R"},
                },
            ],
            uuid="a1",
        ),
        row(
            "user",
            [{"type": "tool_result", "tool_use_id": "t1", "content": secret}],
            uuid="u2",
        ),
        row("assistant", [{"type": "text", "text": "Sidechain."}], isSidechain=True),
        row("assistant", [{"type": "text", "text": "Draft: a 40, b 20."}], uuid="a2"),
        row("assistant", [{"type": "text", "text": "Draft: a 40, b 20."}], uuid="a2"),
    ]
    transcript = connector.claude_transcript(lines, "R")
    assert transcript.startswith("me: A run waits for me in Souk S.")
    assert "billing" not in transcript
    assert secret not in transcript and "private reasoning" not in transcript
    assert "skip me" not in transcript and "Sidechain" not in transcript
    tool = next(line for line in transcript.split("\n\n") if line.startswith("[tool]"))
    assert tool.startswith("[tool] mcp__souk__souk_drive args ")
    assert tool.endswith(connector.short_hash(secret))
    assert transcript.count("Draft: a 40, b 20.") == 1
