"""Tests for DeepSeek-inspired harness mechanics: ToolResultPruner, PrefixCompactor, Resume, Steering,
cooperative tool timeouts, CR-06 SecretRedactor, DenyByDefaultGuard, inspect_telemetry & benchmark scoring."""
from __future__ import annotations

import json
import time

import pytest
from anthropic.types.beta import BetaMessage, BetaTextBlock, BetaToolUseBlock, BetaUsage

from t3agent.agent.llm import LLM
from t3agent.agent.loop import dump_block, resume_agent, run_agent
from t3agent.agent.providers import Connection
from t3agent.agent.registry import ToolRegistry, tool
from t3agent.core.policy import DenyByDefaultGuard, SecretRedactor, ToolCall, redact_text, resolve_policy
from t3agent.core.runs import RunContext
from t3agent.eval.harness_bench import check_transcript_secret_leaks, score_run
from t3agent.harness.compaction import PrefixCompactor, ToolResultPruner
from t3agent.harness.session import SessionLog, SessionSurface
from t3agent.harness.steering import DoomLoopDetector
from t3agent.targets.profile import get_target


def _msg(content, stop="tool_use"):
    u = BetaUsage.model_construct(input_tokens=500, output_tokens=100, cache_read_input_tokens=200, cache_creation_input_tokens=50, cache_creation=None, iterations=None)
    return BetaMessage.model_construct(id="m", type="message", role="assistant", model="claude-opus-5-5", content=content, stop_reason=stop, stop_sequence=None, stop_details=None, usage=u)


def _tu(i, name, inp):
    return BetaToolUseBlock.model_construct(type="tool_use", id=f"tu_{i}", name=name, input=inp)


def _txt(s):
    return BetaTextBlock.model_construct(type="text", text=s, citations=None)


class _FakeClient:
    def __init__(self, script):
        self.script = script
        self.calls = []
        outer = self

        class _Stream:
            def __init__(self, m):
                self.m = m
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def __iter__(self): return iter([])
            def get_final_message(self): return self.m

        class _M:
            def stream(self, **kw):
                outer.calls.append(json.loads(json.dumps(kw, default=lambda o: dump_block(o))))
                return _Stream(outer.script(len(outer.calls), kw))

        class _B:
            messages = _M()

        self.beta = _B()


def test_mcp_state_persists_validator_findings_and_reserves_ids(monkeypatch, tmp_path):
    from t3agent.agent.findings import make_finding
    from t3agent.harness.mcp_server import HarnessMCPServer

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = get_target("productsim-flawed")
    ctx = RunContext(prof.id, "agent")
    rec = ctx.evidence.add(kind="observation", tool="test", result={}, target_id=prof.id)
    finding = make_finding(ctx, weakness="idor", title="test", description="", target_id=prof.id,
                           evidence_ids=[rec.evidence_id], detectors=["test"])
    ctx.add_finding(finding)
    HarnessMCPServer(ctx, prof, options={"coverage_advisory": False})._persist_state()
    state = json.loads((ctx.dir / "mcp_state.json").read_text())
    assert [f["finding_id"] for f in state["agent_findings"]] == [finding.finding_id]
    ctx.reserve_finding_ids([finding.model_copy(update={"finding_id": f"{ctx.run_id}:F007"})])
    assert ctx.new_finding_id() == f"{ctx.run_id}:F008"


def test_safe_tool_args_redacts_streamed_credentials_and_query_values():
    from t3agent.agent.registry import safe_tool_args

    secret = "stream-only-client-secret"
    safe = safe_tool_args({
        "url": f"https://mock.example/api?access_token={secret}&id=public-id",
        "body": {"client_secret": secret, "message": "nonsecret"},
    })
    encoded = json.dumps(safe)
    assert secret not in encoded
    assert "public-id" in encoded
    assert "REDACTED" in encoded and "access_token=%3CREDACTED%3E" in encoded


def test_first_message_injects_bootstrap_discovery_plan():
    from t3agent.agent import prompts

    plan = "<AUTO_DISCOVERY_PLAN>\nSurface: 3 endpoints, hypotheses ready\n</AUTO_DISCOVERY_PLAN>"
    text = prompts.first_message(get_target("productsim-flawed"), mode="agent", task=None,
                                 options={"bootstrap_plan": plan})
    assert plan in text


def test_secret_redactor_cr06_and_deny_by_default_guard(monkeypatch, tmp_path):
    monkeypatch.setenv("MY_APP_API_KEY", "super_secret_prod_token_987654321")
    sample = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAt0secretkeybody\n-----END RSA PRIVATE KEY-----\n"
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456\n"
        "token = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
        'MASTER_KEY = bytes.fromhex("5f2b8c7e9a1d4f6b3e0c2a7d9b8e1f4c6a3d0e9b2c7f5a1e8d4b6c0a9f3e2d71")\n'
        "env_val = super_secret_prod_token_987654321\n"
    )
    red = SecretRedactor().redact("read_file", {"text": sample, "evidence_id": "R1:E0001"})
    out = red["text"]
    assert "BEGIN RSA PRIVATE KEY" not in out and "<REDACTED:PRIVATE_KEY:sha256:" in out
    assert "eyJhbGciOiJIUzI1NiJ9" not in out and "<REDACTED:JWT:sha256:" in out
    assert "abcdefghijklmnopqrstuvwxyz" not in out and "<REDACTED:BEARER:sha256:" in out
    assert "5f2b8c7e9a1d4f6b" not in out and "<REDACTED:SECRET_LITERAL:sha256:" in out
    assert "super_secret_prod_token" not in out and "<REDACTED:ENV_SECRET:sha256:" in out
    assert red["evidence_id"] == "R1:E0001"
    # Deterministic fingerprints for correlation
    assert redact_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") == redact_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")

    # DenyByDefaultGuard blocks path traversal, out-of-scope URLs, and read_only mutations
    guard = DenyByDefaultGuard({"read_only": True, "budgets": {"max_tool_calls": 5}})
    assert not guard.check(ToolCall(name="read_file", args={"path": "/etc/passwd"}, target_id="productsim-flawed")).allow
    assert guard.check(ToolCall(name="read_file", args={"path": "lab/productsim/flawed_impl.py"}, target_id="productsim-flawed")).allow
    assert not guard.check(ToolCall(name="http_request", args={"method": "GET", "url": "https://evil.example.com/steal"}, target_id="productsim-flawed")).allow
    assert not guard.check(ToolCall(name="http_request", args={"method": "POST", "url": "http://127.0.0.1:8086/api/login"}, target_id="productsim-flawed")).allow
    assert not guard.check(ToolCall(name="http_request", args={"method": "GET", "url": "http://169.254.169.254/latest/meta-data"}, target_id="productsim-flawed")).allow


def test_tool_result_pruner_prefix_compactor_and_read_evidence(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    log = SessionLog(tmp_path, "R20261211-000001-aaaa")
    surf = SessionSurface(log)
    surf.append("user", "Start task", turn_no=0, pinned=True)

    # Add a huge tool result at turn 1
    big_payload = json.dumps({"evidence_id": "R20261211-000001-aaaa:E0001", "result": {"text": "X" * 12000}})
    surf.append("assistant", [{"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a.py"}}], turn_no=1)
    surf.append("user", [{"type": "tool_result", "tool_use_id": "t1", "content": big_payload}], turn_no=1)
    for t in range(2, 7):
        surf.append("assistant", [{"type": "text", "text": f"turn {t}"}], turn_no=t)
        surf.append("user", f"ok {t}", turn_no=t)

    pruner = ToolResultPruner(threshold_chars=2000, head_chars=400, tail_chars=200, keep_recent_turns=3)
    pr = pruner.prune_surface(surf, current_turn=6)
    assert pr["pruned_blocks"] == 1 and pr["saved_chars"] > 9000
    pruned_str = surf.nodes[2].message.content[0]["content"]
    assert "read_evidence" in pruned_str and "R20261211-000001-aaaa:E0001" in pruned_str

    # Tier-2 PrefixCompactor folds older turns into <ASSESSMENT_CHECKPOINT>
    fake_llm = LLM(Connection("t", "anthropic"), "claude-opus-5-5", client=_FakeClient(lambda n, kw: _msg([_txt("Summary: checked a.py (E0001).")], stop="end_turn")))
    comp = PrefixCompactor(trigger_ratio=0.01, keep_tail_nodes=4)
    cres = comp.compact(surf, fake_llm, "SYS", [], force=True)
    assert cres and cres["after_tokens"] < cres["before_tokens"]
    assert any("<ASSESSMENT_CHECKPOINT>" in str(n.message.content) for n in surf.nodes)

    # read_evidence restores full raw record from EvidenceStore
    ctx = RunContext("productsim-flawed", "agent")
    reg = ToolRegistry()
    out = reg.invoke(ctx, "read_file", {"path": "lab/productsim/flawed_impl.py", "start_line": 1, "end_line": 50}, target_id="productsim-flawed")
    re_out = reg.invoke(ctx, "read_evidence", {"evidence_id": out.evidence_id, "offset": 0, "limit": 5000}, target_id="productsim-flawed")
    assert re_out.ok and "flawed_impl.py" in re_out.result["text"]


def test_checkpoint_resume_and_doom_loop(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))

    # Run 1 stops at max_turns=1 after search_code
    def script1(n, kw):
        return _msg([_tu(1, "search_code", {"target_id": "productsim-flawed", "query": "random"})])

    llm1 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", client=_FakeClient(script1))
    ctx1 = run_agent("productsim-flawed", options={"no_report": True, "no_dynamic": True, "coverage_advisory": False, "llm": {"max_turns": 1}}, llm=llm1)
    assert ctx1.artifacts["agent"]["stop"] == "max_turns"
    assert (ctx1.dir / "checkpoint.json").exists()

    # Resume the exact same run_id and finish submit_report
    def script2(n, kw):
        assert any("search_code" in json.dumps(m) for m in kw["messages"])
        return _msg([_tu(2, "submit_report", {"summary": "Resumed and completed", "verdict_recommendation": "FAIL"})])

    llm2 = LLM(Connection("t", "anthropic"), "claude-opus-5-5", client=_FakeClient(script2))
    ctx2 = resume_agent(ctx1.run_id, extra_turns=3, llm=llm2)
    assert ctx2.artifacts["agent"]["stop"] == "submitted"
    assert ctx2.artifacts["agent"]["report"]["summary"] == "Resumed and completed"
    assert ctx2.evidence.verify()["ok"]
    assert check_transcript_secret_leaks(ctx2.dir) == 0

    # DoomLoopDetector catches identical repeated tool calls
    d = DoomLoopDetector(max_identical=2)
    assert d.observe("search_code", {"q": "aes"}) is None
    assert d.observe("search_code", {"q": "aes"}) is None
    assert "identical arguments" in (d.observe("search_code", {"q": "aes"}) or "")


def test_inspect_telemetry_and_cooperative_timeout(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))

    # Create synthetic CloudTrail-like KMS destructive + denied burst log
    log_file = tmp_path / "kms_audit.jsonl"
    recs = [
        {"eventTime": "2026-12-10T10:00:00Z", "eventName": "ScheduleKeyDeletion", "principal": "rogue-ci", "resourceId": "k-prod-1", "result": "success", "sourceIPAddress": "10.0.0.9"},
        {"eventTime": "2026-12-10T10:01:00Z", "eventName": "GetKeyMaterial", "principal": "scanner", "resourceId": "k-prod-1", "result": "denied", "errorCode": "AccessDenied"},
        {"eventTime": "2026-12-10T10:01:01Z", "eventName": "GetKeyMaterial", "principal": "scanner", "resourceId": "k-prod-1", "result": "denied", "errorCode": "AccessDenied"},
        {"eventTime": "2026-12-10T10:01:02Z", "eventName": "GetKeyMaterial", "principal": "scanner", "resourceId": "k-prod-1", "result": "denied", "errorCode": "AccessDenied"},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    # Temporarily point a minimal target profile at our telemetry log
    from t3agent.targets import profile as prof_mod

    base_prof = get_target("productsim-flawed").model_copy(deep=True)
    base_prof.telemetry = [prof_mod.TelemetrySource(type="kms_audit_jsonl", path=str(log_file), name="test-kms")]
    monkeypatch.setattr("t3agent.agent.toolset.get_target", lambda tid: base_prof)

    ctx = RunContext("productsim-flawed", "agent", policy=resolve_policy(base_prof, "unconstrained"))
    reg = ToolRegistry()
    out = reg.invoke(ctx, "inspect_telemetry", {"target_id": "productsim-flawed"})
    assert out.ok and out.result["total_events"] == 4
    rules = {a["rule"] for a in out.result["alerts"]}
    assert "TH-KMS-DESTRUCTIVE" in rules and "TH-ACCESS-DENIED-BURST" in rules

    # Benchmark scoring works cleanly
    sc = score_run(ctx, {"weak_prng"}, elapsed_s=1.2)
    assert sc["evidence_valid"] is True and sc["secret_leaks"] == 0

    # Cooperative per-tool timeout
    @tool("_test_slow_tool", "test slow tool", {"type": "object", "properties": {}, "required": [], "additionalProperties": False}, timeout_s=0.15)
    def _slow(ctx: RunContext):
        time.sleep(1.0)
        return {"ok": True}

    reg2 = ToolRegistry(["_test_slow_tool"])
    tout = reg2.invoke(ctx, "_test_slow_tool", {})
    assert not tout.ok and "timed out" in (tout.error or "")
