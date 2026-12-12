"""Agent loop with a scripted fake Anthropic client: request shape, append-only history, parallel tools,
schema validation, nudge, refusal, max_tokens, fallback echo rules, cost accounting. No network."""
from __future__ import annotations

import json

import pytest
from anthropic.types.beta import BetaMessage, BetaTextBlock, BetaThinkingBlock, BetaToolUseBlock, BetaUsage

from t3agent.agent import llm_catalog as cat
from t3agent.agent.llm import FALLBACK_BETA, LLM
from t3agent.agent.loop import dump_block, run_agent, split_content
from t3agent.agent.providers import Connection

TARGET = "productsim-flawed"


def usage(i=1000, o=200, r=500, w=100):
    return BetaUsage.model_construct(input_tokens=i, output_tokens=o, cache_read_input_tokens=r, cache_creation_input_tokens=w, cache_creation=None, iterations=None)


def msg(content, stop="tool_use", stop_details=None):
    return BetaMessage.model_construct(id="msg_test", type="message", role="assistant", model="claude-opus-5-5", content=content, stop_reason=stop,
                                       stop_sequence=None, stop_details=stop_details, usage=usage())


def tu(i, name, inp):
    return BetaToolUseBlock.model_construct(type="tool_use", id=f"toolu_{i}", name=name, input=inp)


def text(t):
    return BetaTextBlock.model_construct(type="text", text=t, citations=None)


class FakeStream:
    def __init__(self, m):
        self.m = m

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __iter__(self):
        return iter([])

    def get_final_message(self):
        return self.m


class FakeClient:
    def __init__(self, script):
        self.script = script
        self.calls = []
        outer = self

        class _M:
            def stream(self, **kw):
                outer.calls.append(json.loads(json.dumps(kw, default=lambda o: dump_block(o))))
                return FakeStream(outer.script(len(outer.calls), kw))

        class _B:
            messages = _M()

        self.beta = _B()


def last_results(kw):
    return [b for b in kw["messages"][-1]["content"] if isinstance(b, dict) and b.get("type") == "tool_result"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))


def make(script, provider="anthropic", model="claude-opus-5-5"):
    client = FakeClient(script)
    return LLM(Connection("t", provider), model, effort="high", client=client), client


def test_run_agent_preserves_explicit_no_state_change(env, monkeypatch):
    seen = {}
    monkeypatch.setattr("t3agent.agent.discovery.bootstrap_discovery",
                        lambda ctx, prof, options: seen.update(options) or {})
    llm, _ = make(lambda n, kw: msg([tu(1, "submit_report", {
        "summary": "scope test", "verdict_recommendation": "CONDITIONAL"})]))
    run_agent("deepfixture-flawed", options={"allow_state_change": False, "coverage_advisory": False,
                                             "no_report": True, "llm": {"max_turns": 1}}, llm=llm)
    assert seen["allow_state_change"] is False


def test_full_run(env):
    seen = {}

    def script(n, kw):
        if n == 1:
            return msg([BetaThinkingBlock.model_construct(type="thinking", thinking="plan", signature="sig"), text("Checking secrets and the flawed impl."),
                        tu(1, "scan_secrets", {"target_id": TARGET}), tu(2, "read_file", {"path": "lab/productsim/flawed_impl.py", "start_line": 1, "end_line": 30})])
        if n == 2:
            res = last_results(kw)
            assert [r["tool_use_id"] for r in res] == ["toolu_1", "toolu_2"]  # all results in one user message
            seen["ev"] = json.loads(res[1]["content"])["evidence_id"]
            return msg([tu(3, "list_files", {"target_id": 5}),
                        tu(4, "record_finding", {"weakness": "weak_prng", "title": "API key from random", "description": "x", "evidence_ids": [seen["ev"]],
                                                 "file": "lab/productsim/flawed_impl.py", "line": 10, "confidence": "high"})])
        if n == 3:
            res = last_results(kw)
            assert res[0]["is_error"] and "INVALID_JSON" in res[0]["content"]
            assert not res[1].get("is_error")
            return msg([text("Done.")], stop="end_turn")
        if n == 4:
            assert "submit_report" in kw["messages"][-1]["content"]  # the nudge
            return msg([tu(5, "submit_report", {"summary": "tóm tắt", "verdict_recommendation": "FAIL", "key_risks": ["weak PRNG"]})])
        raise AssertionError("no more turns expected")

    llm, client = make(script)
    ctx = run_agent(TARGET, options={"no_report": True, "no_dynamic": True, "coverage_advisory": False}, llm=llm)

    kw = client.calls[0]
    assert kw["model"] == "claude-opus-5-5" and kw["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert kw["output_config"] == {"effort": "high"} and kw["cache_control"] == {"type": "ephemeral"}
    assert kw["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert all(t["eager_input_streaming"] for t in kw["tools"])
    assert kw["betas"] == [FALLBACK_BETA] and kw["fallbacks"] == "default"
    # append-only: every request starts with the previous request's messages
    for a, b in zip(client.calls, client.calls[1:]):
        assert b["messages"][: len(a["messages"])] == a["messages"]
        assert b["system"] == a["system"] and b["tools"] == a["tools"]
    assert ctx.manifest.gate is not None and ctx.manifest.status == "done"
    llm_f = [f for f in ctx.findings if f.origin == "llm"]
    assert llm_f and llm_f[0].grounding == "supported" and llm_f[0].cwe
    a = ctx.artifacts["agent"]
    assert a["stop"] == "submitted" and a["turns"] == 4 and a["report"]["verdict_recommendation"] == "FAIL"
    per_turn = (1000 * 4 + 200 * 20 + 500 * 0.2 + 100 * 4 * 1.25) / 1e6
    assert ctx.manifest.usage["cost_usd"] == pytest.approx(4 * per_turn, abs=1e-4)
    kinds = [r.kind for r in ctx.evidence.records()]
    assert kinds.count("llm_turn") == 4 and ctx.evidence.verify()["ok"]
    assert "transcript" in ctx.artifacts and len(ctx.artifacts["transcript"]["messages"]) == 9  # 4 turns + their replies + the first prompt


def test_refusal_and_max_tokens(env):
    def script(n, kw):
        if n == 1:
            return msg([tu(1, "describe_target", {"target_id": TARGET})], stop="max_tokens")
        if n == 2:
            res = last_results(kw)
            assert res[0]["tool_use_id"] == "toolu_1" and res[0]["is_error"]
            return msg([], stop="refusal", stop_details=type("SD", (), {"category": "cyber", "explanation": None, "model_dump": lambda self, **k: {"category": "cyber"}})())
        raise AssertionError

    llm, _ = make(script)
    ctx = run_agent(TARGET, options={"no_report": True}, llm=llm)
    assert ctx.artifacts["agent"]["stop"] == "refusal:cyber"
    assert ctx.manifest.gate is not None  # the gate still runs on what was collected


def test_split_content_after_fallback():
    fb = {"type": "fallback", "from": {"model": "claude-opus-5-5"}, "to": {"model": "claude-opus-4-8"}}
    content = [{"type": "thinking", "thinking": ""}, {"type": "tool_use", "id": "a", "name": "x", "input": {}}, {"type": "text", "text": "partial"}, fb,
               {"type": "text", "text": "go"}, {"type": "tool_use", "id": "b", "name": "y", "input": {}}]
    echo, runs = split_content(content)
    assert [b["type"] for b in echo] == ["text", "fallback", "text", "tool_use"]
    assert [b["id"] for b in runs] == ["b"]


def test_middleware_platform_request_shape():
    llm, client = make(lambda n, kw: msg([text("ok")], stop="end_turn"), provider="bedrock")
    assert llm.api_model == "anthropic.claude-opus-5-5" and llm.fallback_mode == "middleware:claude-opus-4-8"
    kw = llm.request("s", [], [{"role": "user", "content": "hi"}])
    assert "fallbacks" not in kw and "betas" not in kw


def test_effort_and_cost_helpers():
    assert cat.clamp_effort("claude-opus-4-6", "xhigh") in ("high", "max")
    assert cat.clamp_effort("claude-haiku-4-5", "high") is None
    assert cat.canonical_id("global.anthropic.claude-opus-5-5") == "claude-opus-5-5"
    m = {"model": "claude-opus-5-5", "usage": {"iterations": [
        {"type": "message", "model": "claude-opus-5-5", "input_tokens": 100, "output_tokens": 0, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
        {"type": "fallback_message", "model": "claude-opus-4-8", "input_tokens": 100, "output_tokens": 1000, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}]}}
    t = cat.CostMeter().add(m)
    assert t["fallback"] and t["cost_usd"] == pytest.approx((100 * 4 + 100 * 5 + 1000 * 25) / 1e6)


def test_report_has_agent_section(env):
    from t3agent.report.render import _ctx, _env

    def script(n, kw):
        if n == 1:
            return msg([tu(1, "submit_report", {"summary": "Không có bằng chứng lỗi.", "verdict_recommendation": "CONDITIONAL", "next_steps": ["chạy dynamic"]})])
        raise AssertionError

    llm, _ = make(script)
    ctx = run_agent(TARGET, options={"no_report": True, "coverage_advisory": False}, llm=llm)
    c = _ctx(ctx.run_id)
    md = _env().get_template("report.md.j2").render(**c)
    html = _env().get_template("report.html.j2").render(**c)
    assert "## Agent LLM" in md and "submit_report×1" in md and "Không có bằng chứng lỗi." in md
    assert "Agent LLM" in html and "CONDITIONAL" in html
    # nothing was checked: the gate must not PASS an agent run that skipped the target's interfaces
    assert ctx.manifest.gate.verdict != "PASS"
    assert any("static crypto-misuse rules were not run" in r for r in ctx.manifest.gate.reasons)
    assert any("dynamic tests were not run" in r for r in ctx.manifest.gate.reasons)


def test_clamp_effort_off_and_anthropic_llm_off():
    from t3agent.agent.backends.anthropic_backend import AnthropicBackend

    assert cat.clamp_effort("claude-opus-5-5", "off") is None
    assert cat.clamp_effort("claude-haiku-4-5", "off") is None
    assert cat.clamp_effort("deepseek-chat", "off") == "off"
    assert cat.clamp_effort("deepseek-reasoner", "off") == "off"
    assert cat.clamp_effort("deepseek-chat", "xhigh") == "high"
    assert cat.clamp_effort("gpt-4.1", "off") is None
    assert cat.clamp_effort("qwen3-coder:30b", "off") is None
    assert cat.clamp_effort("deepseek-r1:32b", "off") is None
    assert cat.clamp_effort("custom/unknown-model", "off") is None

    client = FakeClient(lambda n, kw: msg([text("ok")], stop="end_turn"))
    direct = AnthropicBackend(Connection("t", "anthropic"), "claude-opus-5-5", effort="off", client=client)
    direct_kw = direct.request("sys", [], [{"role": "user", "content": "hi"}])
    assert "output_config" not in direct_kw

    llm = LLM(Connection("t", "anthropic"), "claude-opus-5-5", effort="off", client=client)
    assert llm.effort == "off"
    assert llm.describe()["effort"] == "off"
    kw = llm.request("sys", [], [{"role": "user", "content": "hi"}])
    assert "output_config" not in kw


def test_agent_loop_cooperative_cancel_mid_tool_turn_and_resume(env):
    import threading
    from t3agent.agent.loop import resume_agent

    ev = threading.Event()

    def script1(n, kw):
        if n == 1:
            return msg([tu(1, "search_code", {"target_id": TARGET, "query": "random"})])
        if n == 2:
            ev.set()
            return msg([tu(2, "read_file", {"path": "lab/productsim/flawed_impl.py", "start_line": 1, "end_line": 20})])
        raise AssertionError("cancel should stop loop before turn 3")

    llm1 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", effort="low", client=FakeClient(script1))
    ctx = run_agent(TARGET, options={"no_report": True, "no_dynamic": True}, llm=llm1, cancel_event=ev)
    assert ctx.manifest.status == "cancelled"
    assert ctx.artifacts["agent"]["stop"] == "cancelled"
    assert ctx.evidence.verify()["ok"]

    # checkpoint.json must have synthetic tool_result for toolu_2 so resume never sees a dangling tool_use
    ck = json.loads((ctx.dir / "checkpoint.json").read_text(encoding="utf-8"))
    assert ck["llm"]["effort"] == "low"
    last_node_msg = ck["surface"]["nodes"][-1]["message"]
    assert last_node_msg["role"] == "user"
    assert any(b.get("type") == "tool_result" and b.get("tool_use_id") == "toolu_2" and b.get("is_error") is True for b in last_node_msg["content"])

    prog = [json.loads(line) for line in (ctx.dir / "progress.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    stages = [p["stage"] for p in prog]
    assert "cancelled" in stages and stages[-1] == "done"

    # Resume with empty effort override preserves checkpoint effort and completes cleanly
    def script2(n, kw):
        return msg([tu(3, "submit_report", {"summary": "Resumed after cancel", "verdict_recommendation": "FAIL"})])

    llm2 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", effort="low", client=FakeClient(script2))
    ctx2 = resume_agent(ctx.run_id, extra_turns=3, llm_override={"effort": ""}, llm=llm2)
    assert ctx2.manifest.status == "done"
    assert ctx2.artifacts["agent"]["stop"] == "submitted"
    assert ctx2.manifest.usage["effort"] == "low"
    assert ctx2.evidence.verify()["ok"]


def test_resume_agent_with_task_after_mid_tool_cancel_avoids_consecutive_user_roles(env):
    import threading
    from t3agent.agent.loop import resume_agent

    ev = threading.Event()

    def script1(n, kw):
        if n == 1:
            return msg([tu(1, "search_code", {"target_id": TARGET, "query": "random"})])
        if n == 2:
            ev.set()
            return msg([tu(2, "read_file", {"path": "lab/productsim/flawed_impl.py", "start_line": 1, "end_line": 20})])
        raise AssertionError("cancel should stop loop before turn 3")

    llm1 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", effort="low", client=FakeClient(script1))
    ctx = run_agent(TARGET, options={"no_report": True, "no_dynamic": True}, llm=llm1, cancel_event=ev)
    assert ctx.manifest.status == "cancelled"

    captured_msgs: list[list[dict]] = []

    def script2(n, kw):
        captured_msgs.append(kw["messages"])
        return msg([tu(3, "submit_report", {"summary": "Resumed with task", "verdict_recommendation": "FAIL"})])

    llm2 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", effort="low", client=FakeClient(script2))
    ctx2 = resume_agent(ctx.run_id, extra_turns=3, task="Finish audit and submit", llm=llm2)
    assert ctx2.manifest.status == "done"
    assert captured_msgs
    msgs = captured_msgs[0]
    roles = [m["role"] for m in msgs]
    assert roles == ["user", "assistant", "user", "assistant", "user"]
    assert all(a != b for a, b in zip(roles, roles[1:]))
    last_content = msgs[-1]["content"]
    assert isinstance(last_content, list)
    assert any(b.get("type") == "tool_result" and b.get("tool_use_id") == "toolu_2" for b in last_content)
    assert any(b.get("type") == "text" and b.get("text") == "Finish audit and submit" for b in last_content)


def test_run_pipeline_cooperative_cancel_preserves_partial_findings(env):
    import threading
    from t3agent.agent.pipeline import run_pipeline
    from t3agent.core.runs import RunIndex
    from t3agent.core.config import get_settings

    ev = threading.Event()
    seen_steps: list[tuple[str, str | None]] = []

    def on_prog(item):
        if item.get("stage") == "step":
            seen_steps.append((item.get("step"), item.get("status")))
            if item.get("step") == "static" and item.get("status") == "PASS":
                ev.set()

    ctx = run_pipeline(TARGET, options={"no_dynamic": True, "no_report": True}, progress=on_prog, cancel_event=ev)
    assert ctx.manifest.status == "cancelled"
    assert len(ctx.findings) > 0
    assert ("static", "PASS") in seen_steps
    idx_row = RunIndex(get_settings().evidence_dir / "runs.db").get(ctx.run_id)
    assert idx_row is not None
    assert idx_row["status"] == "cancelled"
    assert isinstance(idx_row["summary"], dict)
    assert idx_row["summary"]["steps"]["static"] == "PASS"
    assert ctx.evidence.verify()["ok"]
