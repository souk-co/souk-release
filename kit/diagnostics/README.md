# diagnostics kit

Opt-in member-governed diagnostic summaries (`KITS = ("diagnostics",)`).

`souk_diagnostics.export(limit=20, thread=None)` invokes `diagnostics.export` through `before_tool` (so the Souk's program can require `governance.unanimous(s)` or `approve_by(...)`) and returns sanitized run status, timings, interruption reasons, and per-tool call counts—never member message text, attachment bytes, or model prompts.
