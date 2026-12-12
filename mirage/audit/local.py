"""Local open-weight model backend for the auditor, through an Ollama server (no API cost).

The agent loop in ``agent.py`` speaks the Messages API shape (content blocks,
``tool_use`` / ``tool_result``). This adapter translates that history to
Ollama's ``/api/chat`` format, sends it, and translates the reply back, so the
same loop, prompt, tools, policy and budget run unchanged on a local model.
Standard library only.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from types import SimpleNamespace as NS
from typing import Any, Callable

DEFAULT_LOCAL_MODEL = "qwen3:8b"
DEFAULT_HOST = "http://127.0.0.1:11434"
RETRIES = 3
RETRY_WAIT = 10.0


def _get(block: Any, key: str, default: Any = None) -> Any:
    return block.get(key, default) if isinstance(block, dict) else getattr(block, key, default)


def to_ollama_messages(system: str, messages: list) -> list[dict]:
    """Translate Messages-API-shaped history into Ollama chat messages."""
    out: list[dict] = [{"role": "system", "content": system}]
    names: dict[str, str] = {}  # tool_use id -> tool name, for the tool replies
    for msg in messages:
        role, content = msg["role"], msg["content"]
        if isinstance(content, str):
            out.append({"role": role, "content": content})
            continue
        if role == "assistant":
            text, calls = [], []
            for block in content:
                kind = _get(block, "type")
                if kind == "text":
                    text.append(_get(block, "text", ""))
                elif kind == "tool_use":
                    names[_get(block, "id")] = _get(block, "name")
                    calls.append({"function": {"name": _get(block, "name"), "arguments": _get(block, "input") or {}}})
            entry: dict = {"role": "assistant", "content": "\n".join(text)}
            if calls:
                entry["tool_calls"] = calls
            out.append(entry)
        else:
            for block in content:
                if _get(block, "type") == "tool_result":
                    out.append({"role": "tool", "tool_name": names.get(_get(block, "tool_use_id"), ""),
                                "content": str(_get(block, "content", ""))})
                elif _get(block, "type") == "text":
                    out.append({"role": "user", "content": _get(block, "text", "")})
    return out


def to_ollama_tools(tools: list[dict]) -> list[dict]:
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                              "parameters": t["input_schema"]}} for t in tools]


def from_ollama_reply(reply: dict, turn: int) -> NS:
    """Translate an Ollama chat reply into the response shape the agent loop reads."""
    msg = reply.get("message", {})
    blocks: list[NS] = []
    if msg.get("content", "").strip():
        blocks.append(NS(type="text", text=msg["content"]))
    for i, call in enumerate(msg.get("tool_calls") or []):
        fn = call.get("function", {})
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"_unparsed": args}
        blocks.append(NS(type="tool_use", id=f"call_{turn}_{i}", name=fn.get("name", ""), input=args))
    stop = "tool_use" if any(b.type == "tool_use" for b in blocks) else (
        "max_tokens" if reply.get("done_reason") == "length" else "end_turn")
    usage = NS(input_tokens=reply.get("prompt_eval_count", 0), output_tokens=reply.get("eval_count", 0))
    return NS(content=blocks, stop_reason=stop, usage=usage)


def merge_stream(lines, deadline: float | None = None) -> dict:
    """Fold Ollama's streamed NDJSON chunks into one reply shaped like a non-streamed one.

    ``deadline`` is a ``time.monotonic()`` value: a stream that keeps sending past it is cut,
    because a socket timeout only catches a stream that goes silent.
    """
    text: list[str] = []
    calls: list[dict] = []
    last: dict = {}
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("model reply took longer than the model timeout")
        chunk = json.loads(raw)
        if "error" in chunk:
            raise RuntimeError(f"Ollama error: {chunk['error']}")
        msg = chunk.get("message") or {}
        text.append(msg.get("content") or "")
        calls += msg.get("tool_calls") or []
        last = chunk
    reply = {k: v for k, v in last.items() if k != "message"}
    reply["message"] = {"role": "assistant", "content": "".join(text), "tool_calls": calls}
    return reply


def _is_local(host: str) -> bool:
    return any(h in host for h in ("://127.0.0.1", "://localhost", "://[::1]"))


def ollama_caller(tools: list[dict], model: str = DEFAULT_LOCAL_MODEL, host: str = DEFAULT_HOST,
                  num_ctx: int = 16384, think: bool = False, timeout: float = 900.0,
                  max_reply_tokens: int = 8192) -> Callable:
    """Return a function with the same signature as ``agent.anthropic_caller``'s.

    A remote host (for example a GPU notebook behind a tunnel) gets a streamed reply,
    because tunnels drop a request that sends nothing back for about 100 seconds.
    ``timeout`` bounds the whole reply, and ``max_reply_tokens`` stops a model that never
    stops thinking.
    """
    url = host.rstrip("/") + "/api/chat"
    ollama_tools = to_ollama_tools(tools)
    stream = not _is_local(host)
    turn = 0

    def call(system: str, messages: list) -> NS:
        nonlocal turn
        turn += 1
        body = {
            "model": model,
            "messages": to_ollama_messages(system, messages),
            "tools": ollama_tools,
            "stream": stream,
            "think": think,
            "options": {"num_ctx": num_ctx, "temperature": 0.2, "num_predict": max_reply_tokens},
        }
        data = json.dumps(body).encode()
        for attempt in range(1, RETRIES + 1):
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    deadline = time.monotonic() + timeout
                    reply = (merge_stream((line.decode() for line in resp), deadline) if stream
                             else json.loads(resp.read()))
                return from_ollama_reply(reply, turn)
            except urllib.error.HTTPError as e:
                # A tunnel answers 502/524 when the model is still loading and sends nothing for ~100 s.
                if e.code in (502, 524) and attempt < RETRIES:
                    time.sleep(RETRY_WAIT)
                    continue
                raise RuntimeError(f"Ollama returned {e.code}: {e.read().decode(errors='replace')[:300]}") from e
            except urllib.error.URLError as e:
                raise RuntimeError(f"Ollama not reachable at {host} ({e.reason}); is it running?") from e
        raise AssertionError("unreachable")

    return call
