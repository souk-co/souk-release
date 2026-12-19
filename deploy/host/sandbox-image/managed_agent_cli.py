#!/opt/deepagents/bin/python
"""Standalone out-of-TCB DeepAgents CLI harness for Souk gVisor containers.

Runs completely outside souk-host's TCB inside an air-gapped gVisor container,
speaking OpenAI /v1/chat/completions (e.g. teep / RedPill / NEAR / DeepSeek) or
Anthropic /v1/messages over souk-host's stdio proxy and calling Souk tools over
the before_tool-guarded SOUK_MCP_URL HTTP-to-stdio relay.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

HARNESS_VERSION = "1.0.0"
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _ensure_loopback_no_proxy() -> None:
    existing = [
        h.strip()
        for h in (os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "").split(
            ","
        )
        if h.strip()
    ]
    for loop_host in ("127.0.0.1", "localhost", "::1"):
        if loop_host not in existing:
            existing.insert(0, loop_host)
    merged = ",".join(existing)
    os.environ["NO_PROXY"] = merged
    os.environ["no_proxy"] = merged


def _mcp_rpc(
    url: str, token: str, method: str, params: dict[str, Any]
) -> dict[str, Any]:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": f"ma-{method}", "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with _DIRECT_OPENER.open(req, timeout=120) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw.strip() else {}


def _load_mcp_tools(url: str, token: str) -> list[Any]:
    from langchain_core.tools import StructuredTool

    _mcp_rpc(url, token, "initialize", {})
    listed = _mcp_rpc(url, token, "tools/list", {})
    raw_tools = listed.get("result", {}).get("tools", [])
    tools: list[Any] = []
    for entry in raw_tools:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        t_name = str(entry["name"])
        t_desc = str(entry.get("description") or f"Souk tool {t_name}")
        schema = entry.get("inputSchema")
        args_schema = (
            dict(schema)
            if isinstance(schema, dict) and schema.get("type") == "object"
            else {"type": "object", "properties": {}}
        )

        def _make_caller(tool_name: str) -> Any:
            def _call(**kwargs: Any) -> str:
                reply = _mcp_rpc(
                    url,
                    token,
                    "tools/call",
                    {"name": tool_name, "arguments": kwargs},
                )
                if "error" in reply:
                    return json.dumps({"state": "failed", "error": reply["error"]})
                content = reply.get("result", {}).get("content", [])
                if isinstance(content, list) and content:
                    first = content[0]
                    if isinstance(first, dict) and isinstance(first.get("text"), str):
                        return first["text"]
                return json.dumps(reply.get("result", {}))

            return _call

        tools.append(
            StructuredTool.from_function(
                func=_make_caller(t_name),
                name=t_name,
                description=t_desc,
                args_schema=args_schema,
            )
        )
    return tools


def _build_chat_model(model_arg: str | None) -> Any:
    model_name = (
        model_arg
        or os.environ.get("SOUK_MODEL_NAME", "").strip()
        or "deepseek-v4.1-flash-1017"
    )
    anthropic_base = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
    openai_base = os.environ.get("OPENAI_BASE_URL", "").strip()
    has_anthropic_cred = bool(
        os.environ.get("ANTHROPIC_API_KEY")
        or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
        or anthropic_base
    )
    if has_anthropic_cred and not openai_base:
        from langchain_anthropic import ChatAnthropic

        api_key = (
            os.environ.get("ANTHROPIC_API_KEY")
            or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
            or "souk-proxy"
        )
        kwargs: dict[str, Any] = {
            "model": model_name,
            "api_key": api_key,
            "max_retries": 2,
        }
        if anthropic_base:
            kwargs["base_url"] = anthropic_base
        return ChatAnthropic(**kwargs)

    from langchain_openai import ChatOpenAI

    oai_kwargs: dict[str, Any] = {
        "model": model_name,
        "api_key": os.environ.get("OPENAI_API_KEY") or "souk-proxy",
        "streaming": True,
        "max_retries": 2,
    }
    if openai_base:
        oai_kwargs["base_url"] = openai_base
    return ChatOpenAI(**oai_kwargs)


def _extract_last_text(messages: list[Any]) -> str:
    for msg in reversed(messages):
        m_type = getattr(msg, "type", None) or (
            msg.get("role") if isinstance(msg, dict) else None
        )
        if m_type not in ("ai", "assistant"):
            continue
        content = (
            msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
        )
        if isinstance(content, str) and content.strip():
            return content.strip()
        if isinstance(content, list):
            parts = [
                str(b.get("text", ""))
                for b in content
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            joined = "\n".join(p for p in parts if p).strip()
            if joined:
                return joined
    return ""


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="managed-agent")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("-p", "--prompt", default="")
    parser.add_argument("-m", "--model", default=None)
    parser.add_argument("--output-format", default="json")
    parser.add_argument("--yolo", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    _ensure_loopback_no_proxy()
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    if args.version:
        print(f"managed-agent {HARNESS_VERSION}")
        return 0
    prompt = str(args.prompt or "")
    if (not prompt or prompt == "-") and not sys.stdin.isatty():
        prompt = sys.stdin.read()
    if not prompt.strip():
        print(json.dumps({"error": "empty prompt", "is_error": True}))
        return 1
    try:
        from deepagents import create_deep_agent
        from deepagents.backends import LocalShellBackend, StateBackend

        mcp_url = os.environ.get("SOUK_MCP_URL", "").strip()
        mcp_token = os.environ.get("SOUK_MCP_TOKEN", "").strip()
        tools = _load_mcp_tools(mcp_url, mcp_token) if mcp_url else []
        backend = (
            LocalShellBackend(root_dir=os.getcwd(), virtual_mode=True, inherit_env=True)
            if args.yolo
            else StateBackend()
        )
        model = _build_chat_model(args.model)
        agent = create_deep_agent(model=model, tools=tools, backend=backend)
        result = agent.invoke({"messages": [{"role": "user", "content": prompt}]})
        messages = result.get("messages", []) if isinstance(result, dict) else []
        text = _extract_last_text(list(messages))
    except (OSError, ValueError, RuntimeError, urllib.error.URLError) as err:
        print(json.dumps({"error": str(err), "is_error": True}))
        return 1
    if args.output_format == "json":
        print(json.dumps({"result": text, "is_error": False}))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
