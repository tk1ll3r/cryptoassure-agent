"""Offline tests for OpenAICompatBackend (DeepSeek reasoning_content, OpenAI, Gemini, Ollama) & retry/compaction."""
from __future__ import annotations

import json

import httpx
import pytest

from t3agent.agent.backends.openai_compat import OpenAICompatBackend, to_openai_messages
from t3agent.agent.llm import LLM
from t3agent.agent.loop import run_agent
from t3agent.agent.protocol import AuthError, ContextLengthError, RateLimitError
from t3agent.agent.providers import Connection
from t3agent.harness.steering import RetryPolicy


def _sse(*chunks: dict) -> bytes:
    lines = [f"data: {json.dumps(c)}\n\n" for c in chunks]
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode("utf-8")


def test_deepseek_reasoning_content_preserved_in_active_turn_and_cleared_across_turns():
    msgs = [
        {"role": "user", "content": "First user prompt"},
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "old thought", "reasoning_content": "old thought"},
            {"type": "text", "text": "old reply"},
        ]},
        {"role": "user", "content": "Second user prompt"},
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "active step 1", "reasoning_content": "active step 1"},
            {"type": "tool_use", "id": "call_1", "name": "search_code", "input": {"target_id": "x", "query": "random"}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": '{"evidence_id":"R1:E0001","result":{}}'},
        ]},
    ]
    wire = to_openai_messages("sys", msgs, echo_reasoning_in_active_turn=True)
    # Assistant from old cycle must NOT carry reasoning_content
    assert wire[2]["role"] == "assistant" and "reasoning_content" not in wire[2]
    # Assistant inside active tool-calling cycle MUST carry reasoning_content verbatim (DeepSeek API rule)
    assert wire[4]["role"] == "assistant" and wire[4]["reasoning_content"] == "active step 1"
    assert wire[4]["tool_calls"][0]["function"]["name"] == "search_code"
    assert wire[5]["role"] == "tool" and wire[5]["tool_call_id"] == "call_1"


def test_deepseek_sse_streaming_tool_calls_and_cache_usage(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-fake-deepseek")
    captured_payloads = []
    call_no = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_no
        call_no += 1
        payload = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(payload)

        if call_no == 1:
            body = _sse(
                {"id": "ds_1", "model": "deepseek-reasoner", "choices": [{"delta": {"reasoning_content": "Let me search for PRNG usage."}}]},
                {"id": "ds_1", "model": "deepseek-reasoner", "choices": [{"delta": {"tool_calls": [{"index": 0, "id": "call_a", "function": {"name": "search_code", "arguments": '{"target_id": "productsim-flawed",'}}]}}]},
                {"id": "ds_1", "model": "deepseek-reasoner", "choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '"query": "random"}'}}]}, "finish_reason": "tool_calls"}]},
                {"id": "ds_1", "model": "deepseek-reasoner", "choices": [], "usage": {"prompt_tokens": 2000, "completion_tokens": 300, "prompt_cache_hit_tokens": 1500, "prompt_cache_miss_tokens": 500, "completion_tokens_details": {"reasoning_tokens": 180}}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        # Turn 2: verify reasoning_content was echoed back in the active tool cycle!
        assistant_msgs = [m for m in payload["messages"] if m["role"] == "assistant"]
        assert assistant_msgs[-1].get("reasoning_content") == "Let me search for PRNG usage."
        body = _sse(
            {"id": "ds_2", "model": "deepseek-reasoner", "choices": [{"delta": {"reasoning_content": "Found it; submitting report."}}]},
            {"id": "ds_2", "model": "deepseek-reasoner", "choices": [{"delta": {"tool_calls": [{"index": 0, "id": "call_b", "function": {"name": "submit_report", "arguments": json.dumps({"summary": "DeepSeek found weak PRNG", "verdict_recommendation": "FAIL"})}}]}}]},
            {"id": "ds_2", "model": "deepseek-reasoner", "choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
            {"id": "ds_2", "model": "deepseek-reasoner", "choices": [], "usage": {"prompt_tokens": 2400, "completion_tokens": 120, "prompt_cache_hit_tokens": 2000, "prompt_cache_miss_tokens": 400}},
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    conn = Connection("ds", "deepseek")
    llm = LLM(conn, "deepseek-reasoner", http_client=client)
    ctx = run_agent("productsim-flawed", options={"no_report": True, "no_dynamic": True, "coverage_advisory": False}, llm=llm)

    assert len(captured_payloads) == 2
    assert captured_payloads[0]["thinking"] == {"type": "enabled"}
    assert ctx.artifacts["agent"]["stop"] == "submitted"
    assert ctx.manifest.usage["cache_read_input_tokens"] == 3500
    assert ctx.manifest.usage["reasoning_tokens"] == 180
    assert ctx.manifest.usage["cost_usd"] > 0
    assert ctx.evidence.verify()["ok"]


def test_openai_compat_error_classification_and_retry(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "deepseek-chat"}, {"id": "deepseek-reasoner"}]})
        if attempts == 1:
            return httpx.Response(429, headers={"retry-after": "0.01"}, text="rate limited")
        if attempts == 2:
            return httpx.Response(200, headers={"content-type": "application/json"}, json={
                "id": "ok_1", "model": "deepseek-chat",
                "choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2},
            })
        if attempts == 3:
            return httpx.Response(400, text="This model's maximum context length is 128000 tokens")
        return httpx.Response(401, text="invalid api key")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    b = OpenAICompatBackend(Connection("ds", "deepseek"), "deepseek-chat", http_client=client)
    models = b.list_models()
    assert [m["id"] for m in models] == ["deepseek-chat", "deepseek-reasoner"]
    attempts = 0

    # Retry policy recovers from 429 automatically
    sleeps = []
    rp = RetryPolicy(max_retries=2, sleep_fn=lambda s: sleeps.append(s))
    resp = rp.run(lambda: b.stream_turn("sys", [], [{"role": "user", "content": "hi"}]))
    assert resp.stop_reason == "end_turn" and len(sleeps) == 1

    with pytest.raises(ContextLengthError):
        b.stream_turn("sys", [], [{"role": "user", "content": "huge"}])
    with pytest.raises(AuthError):
        b.stream_turn("sys", [], [{"role": "user", "content": "unauth"}])


def test_openai_compat_reasoning_effort_custom_and_openrouter_models():
    msgs = [{"role": "user", "content": "hi"}]
    # Custom / OpenRouter models (self.info is None) forward reasoning_effort when supported
    p_or = OpenAICompatBackend(Connection("or", "openrouter"), "deepseek/deepseek-r1", effort="medium").request_payload("sys", [], msgs)
    assert p_or["reasoning_effort"] == "medium"

    p_oai = OpenAICompatBackend(Connection("oai", "openai"), "o3-custom", effort="xhigh").request_payload("sys", [], msgs)
    assert p_oai["reasoning_effort"] == "high"

    p_gem = OpenAICompatBackend(Connection("gem", "gemini"), "gemini-custom", effort="low").request_payload("sys", [], msgs)
    assert p_gem["reasoning_effort"] == "low"

    p_compat = OpenAICompatBackend(Connection("c", "openai-compat"), "custom-model", effort="max").request_payload("sys", [], msgs)
    assert p_compat["reasoning_effort"] == "high"

    # effort="off" must NOT send reasoning_effort
    p_off = OpenAICompatBackend(Connection("or", "openrouter"), "deepseek/deepseek-r1", effort="off").request_payload("sys", [], msgs)
    assert "reasoning_effort" not in p_off

    # Ollama with self.info is None must NOT send reasoning_effort
    p_ol = OpenAICompatBackend(Connection("ol", "ollama"), "llama3:latest", effort="high").request_payload("sys", [], msgs)
    assert "reasoning_effort" not in p_ol


def test_deepseek_effort_thinking_toggle():
    msgs = [{"role": "user", "content": "hi"}]
    assert OpenAICompatBackend(Connection("ds", "deepseek"), "deepseek-chat", effort="off").request_payload("sys", [], msgs)["thinking"] == {"type": "disabled"}
    assert OpenAICompatBackend(Connection("ds", "deepseek"), "deepseek-chat", effort="high").request_payload("sys", [], msgs)["thinking"] == {"type": "enabled"}
    assert OpenAICompatBackend(Connection("ds", "deepseek"), "deepseek-reasoner", effort="off").request_payload("sys", [], msgs)["thinking"] == {"type": "disabled"}
    custom_ds = OpenAICompatBackend(Connection("ds", "deepseek"), "deepseek-v3-custom", effort="off")
    assert custom_ds.info is None
    assert custom_ds.request_payload("sys", [], msgs)["thinking"] == {"type": "disabled"}
    assert (
        OpenAICompatBackend(Connection("ds", "deepseek", {"thinking_mode": "disabled"}), "deepseek-reasoner", effort="high")
        .request_payload("sys", [], msgs)["thinking"]
        == {"type": "disabled"}
    )
