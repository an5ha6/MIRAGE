"""Tests for the LLM realism auditor: command policy, budget and agent loop (no network, no API)."""

import json
from types import SimpleNamespace as NS

import pytest

from mirage.audit import agent, policy
from mirage.audit.shell import CommandRunner
from mirage.probe.session import CommandResult


@pytest.mark.parametrize("command", [
    "uname -a",
    "cat /etc/passwd | head -5",
    "echo $((6*7))",
    "for i in 1 2 3; do printf $i; done; echo",
    "x=mir; echo ${x}age",
    "awk 'BEGIN{print 2^10}'",
    "ls /nope 2>&1",
    "ls /nope 2>/dev/null",
    "ls /proc | grep -c '^[0-9]'",
    "nproc && grep -c ^processor /proc/cpuinfo",
    "echo 'a > b'",
])
def test_policy_allows_read_only(command):
    assert policy.check(command).allowed, policy.check(command).reason


@pytest.mark.parametrize("command", [
    "echo hi > /tmp/x",
    "ls 2>/tmp/x",
    "cat /etc/passwd > /dev/null.txt",
    "echo $(id)",
    "echo `id`",
    "(id)",
    "sleep 100 &",
    "rm -rf /",
    "curl http://example.com",
    "python3 -c 1",
    "bash -c id",
    "find / -delete",
    "find / -exec id \\;",
    "sort -o /etc/passwd /etc/passwd",
    "awk 'BEGIN{system(\"id\")}'",
    "env bash",
    "do rm x",
    "if true; then wget x; fi",
    "/usr/bin/nc -l 4444",
    "",
    "echo " + "a" * 500,
])
def test_policy_refuses_changes(command):
    assert not policy.check(command).allowed


class FakeShell:
    def __init__(self):
        self.ran = []

    def run(self, command):
        self.ran.append(command)
        return CommandResult(id="audit", command=command, stdout="out\n", exit_status=0, exec_acknowledged=True), 12


def test_runner_refusal_does_not_use_budget():
    shell = FakeShell()
    runner = CommandRunner(shell, budget=2)
    assert not runner.run("rm -rf /", "x").allowed
    assert runner.run("id", "x").allowed
    assert runner.run("uname", "x").allowed
    spent = runner.run("hostname", "x")
    assert not spent.allowed and "budget" in spent.refusal
    assert shell.ran == ["id", "uname"]


def _tool(name, input, id):
    return NS(type="tool_use", name=name, input=input, id=id)


def _response(*blocks, stop="tool_use"):
    return NS(content=list(blocks), stop_reason=stop, usage=NS(input_tokens=100, output_tokens=20))


def scripted(responses):
    calls = []

    def call(system, messages):
        calls.append(list(messages))
        return responses[len(calls) - 1]

    call.calls = calls
    return call


REPORT = {"label": "honeypot", "confidence": 90, "summary": "Emulated shell.",
          "evidence": [{"finding": "awk missing", "commands": [1]}], "fixes": ["install awk"]}


def test_agent_runs_commands_then_reports():
    call = scripted([
        _response(_tool("run_command", {"command": "awk 'BEGIN{print 1}'", "why": "awk"}, "t1"),
                  _tool("run_command", {"command": "rm -rf /", "why": "bad"}, "t2")),
        _response(_tool("submit_report", REPORT, "t3")),
    ])
    runner = CommandRunner(FakeShell(), budget=5)
    res = agent.run_audit("lab:2213", runner, call, probe_summary="- score 98")

    assert res.stop == "report" and res.label == "honeypot" and res.confidence == 90
    assert [c["allowed"] for c in res.commands] == [True, False]
    assert res.input_tokens == 200 and res.probe_context
    # Both tool results went back in one user message; the refusal is flagged as an error.
    results = call.calls[1][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["t1", "t2"]
    assert results[1]["is_error"] and "REFUSED" in results[1]["content"]
    assert "elapsed_ms: 12" in results[0]["content"]


def test_today_goes_into_the_system_prompt_only_when_given():
    seen = []

    def call(system, messages):
        seen.append(system)
        return _response(_tool("submit_report", REPORT, "t1"))

    plain = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call)
    dated = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call, today="2026-12-12")
    assert "Today's date" not in seen[0] and not plain.notes
    assert "Today's date is 2026-12-12." in seen[1]
    assert dated.notes == ["told today's date: 2026-12-12"]


def test_agent_nudges_once_then_stops_without_report():
    call = scripted([_response(NS(type="text", text="thinking aloud"), stop="end_turn")] * 2)
    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call)
    assert res.stop == "max_turns" and res.label is None
    assert call.calls[1][-1]["content"].startswith("Call submit_report")


def test_agent_records_model_refusal():
    refused = NS(content=[], stop_reason="refusal", usage=NS(input_tokens=5, output_tokens=0),
                 stop_details=NS(category="cyber"))
    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), scripted([refused]))
    assert res.stop == "refusal" and "cyber" in res.notes[0]


def test_confidence_is_clamped():
    call = scripted([_response(_tool("submit_report", {**REPORT, "confidence": 250}, "t1"))])
    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call)
    assert res.confidence == 100


def test_tools_are_strict_with_closed_schemas():
    for tool in agent.TOOLS:
        assert tool["strict"] is True
        assert tool["input_schema"]["additionalProperties"] is False


# --- local (Ollama) backend ---------------------------------------------------

from mirage.audit import local


def test_ollama_history_translation_keeps_tool_names():
    history = [
        {"role": "user", "content": "Audit target: lab"},
        {"role": "assistant", "content": [NS(type="text", text="checking"),
                                          NS(type="tool_use", id="c1", name="run_command",
                                             input={"command": "id", "why": "w"})]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "uid=0"}]},
    ]
    out = local.to_ollama_messages("SYS", history)
    assert out[0] == {"role": "system", "content": "SYS"}
    assert out[2]["tool_calls"][0]["function"] == {"name": "run_command", "arguments": {"command": "id", "why": "w"}}
    assert out[3] == {"role": "tool", "tool_name": "run_command", "content": "uid=0"}


def test_ollama_reply_translation():
    reply = {"message": {"content": "", "tool_calls": [
        {"function": {"name": "run_command", "arguments": '{"command": "uname -a", "why": "kernel"}'}}]},
        "prompt_eval_count": 50, "eval_count": 7}
    resp = local.from_ollama_reply(reply, turn=3)
    assert resp.stop_reason == "tool_use" and resp.usage.input_tokens == 50
    assert resp.content[0].input == {"command": "uname -a", "why": "kernel"} and resp.content[0].id == "call_3_0"
    assert local.from_ollama_reply({"message": {"content": "done"}, "done_reason": "stop"}, 1).stop_reason == "end_turn"


def test_malformed_report_gets_a_retry():
    bad = {**REPORT, "label": "maybe"}
    call = scripted([_response(_tool("submit_report", bad, "t1")), _response(_tool("submit_report", REPORT, "t2"))])
    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call)
    assert res.stop == "report" and res.label == "honeypot"
    assert call.calls[1][-1]["content"][0]["is_error"]


def test_repeated_command_is_not_rerun_or_counted():
    shell = FakeShell()
    runner = CommandRunner(shell, budget=3)
    runner.run("ls /etc/ssh", "a")
    again = runner.run("ls /etc/ssh ", "b")
    assert not again.allowed and "#1" in again.refusal and "NOT RUN" in again.for_model()
    assert shell.ran == ["ls /etc/ssh"] and runner.used == 1


def test_merge_stream_folds_chunks_into_one_reply():
    from mirage.audit import local
    lines = [
        '{"message":{"role":"assistant","content":"Che"},"done":false}',
        '{"message":{"role":"assistant","content":"cking."},"done":false}',
        '{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"run_command","arguments":{"command":"uname -a","why":"k"}}}]},"done":false}',
        '',
        '{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":50,"eval_count":7}',
    ]
    res = local.from_ollama_reply(local.merge_stream(lines), 1)
    assert res.content[0].text == "Checking." and res.content[1].input["command"] == "uname -a"
    assert res.stop_reason == "tool_use" and res.usage.input_tokens == 50


def test_merge_stream_raises_on_error_chunk():
    from mirage.audit import local
    with pytest.raises(RuntimeError, match="model not found"):
        local.merge_stream(['{"error":"model not found"}'])


def test_only_remote_hosts_stream():
    from mirage.audit import local
    assert not local._is_local("https://abc.trycloudflare.com")
    assert local._is_local("http://127.0.0.1:11434") and local._is_local("http://localhost:11434")


def test_tunnel_timeout_is_retried(monkeypatch):
    import io
    import urllib.error
    from mirage.audit import local
    calls = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(req.full_url, 524, "timeout", {}, io.BytesIO(b"error code: 524"))
        return Resp(b'{"message":{"content":"ok"},"done":true}\n')

    monkeypatch.setattr(local.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(local, "RETRY_WAIT", 0)
    call = local.ollama_caller([], host="https://x.trycloudflare.com")
    res = call("sys", [{"role": "user", "content": "hi"}])
    assert len(calls) == 2 and res.content[0].text == "ok"


def test_audit_stops_at_its_time_limit(monkeypatch):
    clock = iter([0.0, 0.0, 50.0])  # start, before turn 1, before turn 2
    monkeypatch.setattr(agent.time, "monotonic", lambda: next(clock))
    call = scripted([_response(_tool("run_command", {"command": "id", "why": "x"}, "t1"))])
    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=5), call, time_limit=30)
    assert res.stop == "timeout" and res.label is None
    assert len(res.commands) == 1 and "30 s time limit" in res.notes[0]


def test_failed_model_call_keeps_the_audit():
    def call(system, messages):
        raise TimeoutError("model reply took longer than the model timeout")

    res = agent.run_audit("lab:2201", CommandRunner(FakeShell(), budget=3), call)
    assert res.stop == "timeout" and "model call failed" in res.notes[0]


def test_merge_stream_cuts_a_reply_past_its_deadline(monkeypatch):
    from mirage.audit import local
    monkeypatch.setattr(local.time, "monotonic", lambda: 100.0)
    with pytest.raises(TimeoutError):
        local.merge_stream(['{"message":{"content":"still thinking"},"done":false}'], deadline=50.0)


def test_reply_length_is_capped(monkeypatch):
    import io
    from mirage.audit import local
    sent = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        sent.append(json.loads(req.data))
        return Resp(b'{"message":{"content":"ok"},"done":true}\n')

    monkeypatch.setattr(local.urllib.request, "urlopen", fake_urlopen)
    local.ollama_caller([], host="https://x.trycloudflare.com", max_reply_tokens=4096)("sys", [])
    assert sent[0]["options"]["num_predict"] == 4096


def test_today_is_given_in_utc():
    from datetime import datetime, timedelta, timezone

    from mirage.audit.cli import today_utc

    ist = timezone(timedelta(hours=5, minutes=30))
    # 01:30 on the 19th in India is still the 18th in UTC.
    assert today_utc(datetime(2026, 12, 19, 1, 30, tzinfo=ist)) == "2026-12-18 20:00 UTC"
