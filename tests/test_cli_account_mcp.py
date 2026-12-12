"""Offline tests for the Pure-Python Stdio MCP Harness Gateway & Official Account-Login CLI Bridges."""
from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from t3agent.agent.backends.cli_account import build_cli_invocation, parse_cli_event
from t3agent.agent.llm import LLM
from t3agent.agent.loop import run_agent
from t3agent.agent.providers import Connection
from t3agent.core.policy import resolve_policy
from t3agent.core.runs import RunContext
from t3agent.harness.mcp_server import HarnessMCPServer
from t3agent.targets.profile import get_target


def test_mcp_gateway_jsonrpc_guard_redactor_steering_and_evidence(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = get_target("productsim-flawed")
    pol = resolve_policy(prof, "constrained")
    ctx = RunContext(prof.id, "agent", policy=pol)
    srv = HarnessMCPServer(ctx, prof, mode="agent", options={"no_dynamic": True})

    # 1. Initialize & tools/list over stdio
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        # 2. Path traversal blocked by DenyByDefaultGuard
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/etc/passwd"}}},
        # 3. Authorized search_code works & records evidence
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search_code", "arguments": {"target_id": prof.id, "query": "random"}}},
        # 4. submit_report before running static/secrets triggers one-time CoverageGateAdvisor
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "submit_report", "arguments": {"summary": "early", "verdict_recommendation": "PASS"}}},
        # 5. Second submit_report succeeds after advisory
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "submit_report", "arguments": {"summary": "done", "verdict_recommendation": "CONDITIONAL"}}},
    ]
    inp = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp, out)

    resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(resps) == 6  # notification produces no response
    assert resps[0]["result"]["serverInfo"]["name"] == "t3agent-cryptoassure"
    tool_names = {t["name"] for t in resps[1]["result"]["tools"]}
    assert {"search_code", "read_evidence", "inspect_telemetry", "run_retest", "submit_report"}.issubset(tool_names)
    assert "bash" not in tool_names and "shell" not in tool_names

    # Path traversal denied
    assert resps[2]["result"]["isError"] is True
    assert "denied by policy" in resps[2]["result"]["content"][0]["text"]

    # search_code succeeded and is spotlighted + valid JSON
    assert resps[3]["result"]["isError"] is False
    parsed_search = json.loads(resps[3]["result"]["content"][0]["text"])
    assert parsed_search["evidence_id"].startswith(ctx.run_id)
    assert "_untrusted_boundary" in parsed_search
    assert parsed_search["result"]["n_matches"] >= 1

    # Coverage advisory fired once on first submit_report, then allowed second
    assert resps[4]["result"]["isError"] is True
    assert "coverage_check_required" in resps[4]["result"]["content"][0]["text"]
    assert resps[5]["result"]["isError"] is False

    # Persisted mcp_state.json + valid SHA-256 hash chain
    state = json.loads((ctx.dir / "mcp_state.json").read_text(encoding="utf-8"))
    assert state["agent_report"]["verdict_recommendation"] == "CONDITIONAL"
    assert ctx.evidence.verify()["ok"]


def test_cli_invocations_and_jsonl_event_parsers(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = get_target("productsim-flawed")
    ctx = RunContext(prof.id, "agent")

    # Claude CLI disables built-in tools & locks strict MCP config
    cmd_c, stdin_c, _, _ = build_cli_invocation(
        Connection("claude-account", "claude-account"), "sonnet", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "c", options={},
    )
    assert "--strict-mcp-config" in cmd_c and "--tools" in cmd_c and "" in cmd_c and stdin_c == "USR"

    # Codex CLI runs isolated read-only with ephemeral config & t3agent MCP
    cmd_g, stdin_g, _, _ = build_cli_invocation(
        Connection("gpt-account", "gpt-account"), "gpt-5.3-codex", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "g", options={},
    )
    assert "exec" in cmd_g and "--ephemeral" in cmd_g and "--ignore-user-config" in cmd_g
    assert any("mcp_servers.t3agent.command=" in a for a in cmd_g) and "USR" in (stdin_g or "")

    # Gemini CLI writes workspace .gemini/settings.json + policies/t3agent.toml denying shell
    cmd_m, stdin_m, cwd_m, _ = build_cli_invocation(
        Connection("gemini-account", "gemini-account"), "gemini-2.5-pro", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "m", options={},
    )
    assert "--allowed-mcp-server-names" in cmd_m and stdin_m is None
    assert (cwd_m / ".gemini" / "settings.json").exists()
    assert 'decision = "deny"' in (cwd_m / ".gemini" / "policies" / "t3agent.toml").read_text()

    # Verify JSONL stream parsers for all 3 CLIs
    ev_c = parse_cli_event("claude-account", json.dumps({"type": "assistant", "message": {"model": "claude-sonnet", "content": [{"type": "text", "text": "hi"}], "usage": {"input_tokens": 50, "output_tokens": 10}}}))
    assert any(k == "text" and v == "hi" for k, v in ev_c) and any(k == "usage_raw" for k, v in ev_c)

    ev_g = parse_cli_event("gpt-account", json.dumps({"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 20, "cached_input_tokens": 40}}))
    assert ev_g[0][0] == "usage_raw" and ev_g[0][1]["cache_read_input_tokens"] == 40

    ev_m = parse_cli_event("gemini-account", json.dumps({"type": "result", "status": "success", "response": "done", "stats": {"turns": 2, "input_tokens": 80, "output_tokens": 15}}))
    assert ev_m[0][0] == "result" and ev_m[0][1]["num_turns"] == 2


def test_run_agent_cli_account_end_to_end_mocked(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))

    class FakePopen:
        def __init__(self, cmd, cwd=None, env=None, stdin=None, stdout=None, stderr=None, text=True, bufsize=1):
            # Simulate the MCP server running inside the child CLI by executing one MCP call directly
            idx = cmd.index("--mcp-config")
            cfg = json.loads(Path(cmd[idx + 1]).read_text())
            args = cfg["mcpServers"]["t3agent"]["args"]
            run_dir = Path(args[args.index("--run-dir") + 1])
            run_id = args[args.index("--run-id") + 1]
            target = args[args.index("--target") + 1]
            prof = get_target(target)
            ctx = RunContext(target, "agent", policy=resolve_policy(prof, "constrained"), run_id=run_id)
            ctx.dir = run_dir
            srv = HarnessMCPServer(ctx, prof, mode="agent", options={"no_dynamic": True})
            srv.coverage_advisor.enabled = False
            srv._handle_tool_call("scan_secrets", {"target_id": target})
            srv._handle_tool_call("submit_report", {"summary": "Account CLI summary", "verdict_recommendation": "FAIL"})
            self.stdin = io.StringIO()
            self.stdout = io.StringIO(
                json.dumps({"type": "assistant", "message": {"model": "sonnet", "content": [{"type": "text", "text": "Auditing via account CLI."}], "usage": {"input_tokens": 200, "output_tokens": 40}}}) + "\n"
                + json.dumps({"type": "result", "is_error": False, "num_turns": 2, "usage": {"input_tokens": 200, "output_tokens": 40}}) + "\n"
            )
            self.stderr = io.StringIO("")

        def wait(self, timeout=None):
            return 0

    import t3agent.agent.backends.cli_account as ca

    monkeypatch.setattr(ca.subprocess, "Popen", FakePopen)
    llm = LLM(Connection("claude-account", "claude-account"), "sonnet")
    ctx = run_agent("productsim-flawed", options={"no_report": True, "no_dynamic": True, "policy": "constrained"}, llm=llm)

    assert ctx.manifest.status == "done"
    assert ctx.artifacts["agent"]["stop"] == "submitted"
    assert ctx.artifacts["agent"]["report"]["summary"] == "Account CLI summary"
    assert ctx.evidence.verify()["ok"]


def test_cli_invocation_effort_off_and_clamping(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = get_target("productsim-flawed")
    ctx = RunContext(prof.id, "agent")

    cmd_c, _, _, _ = build_cli_invocation(
        Connection("claude-account", "claude-account"), "sonnet", "off", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "c_off", options={},
    )
    assert "--effort" not in cmd_c

    cmd_g_off, _, _, _ = build_cli_invocation(
        Connection("gpt-account", "gpt-account"), "gpt-5.3-codex", "off", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "g_off", options={},
    )
    assert not any("model_reasoning_effort" in a for a in cmd_g_off)

    cmd_g_max, _, _, _ = build_cli_invocation(
        Connection("gpt-account", "gpt-account"), "gpt-5.3-codex", "max", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "g_max", options={},
    )
    assert any('model_reasoning_effort="xhigh"' in a for a in cmd_g_max)


def test_cli_account_runner_cooperative_cancel(monkeypatch, tmp_path):
    import queue
    import threading

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    entered = threading.Event()
    terminated = threading.Event()

    class BlockingStdout:
        def __init__(self):
            self.q: queue.Queue[str | None] = queue.Queue()
            self.q.put(json.dumps({"type": "assistant", "message": {"model": "sonnet", "content": [{"type": "text", "text": "Starting..."}]}}) + "\n")

        def __iter__(self):
            entered.set()
            while True:
                item = self.q.get()
                if item is None:
                    break
                yield item

    class FakeBlockingPopen:
        def __init__(self, cmd, cwd=None, env=None, stdin=None, stdout=None, stderr=None, text=True, bufsize=1):
            self.stdin = io.StringIO()
            self.stdout = BlockingStdout()
            self.stderr = io.StringIO("")
            self.rc = None

        def terminate(self):
            terminated.set()
            self.rc = -15
            self.stdout.q.put(None)

        def kill(self):
            self.rc = -9
            self.stdout.q.put(None)

        def wait(self, timeout=None):
            return self.rc if self.rc is not None else -15

    import t3agent.agent.backends.cli_account as ca

    monkeypatch.setattr(ca.subprocess, "Popen", FakeBlockingPopen)
    cancel_ev = threading.Event()
    llm = LLM(Connection("claude-account", "claude-account"), "sonnet")
    result_box: dict = {}

    def _run():
        result_box["ctx"] = run_agent(
            "productsim-flawed",
            options={"no_report": True, "no_dynamic": True, "policy": "constrained"},
            llm=llm,
            cancel_event=cancel_ev,
        )

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    assert entered.wait(timeout=5)
    cancel_ev.set()
    th.join(timeout=5)
    assert not th.is_alive()
    assert terminated.is_set()
    ctx = result_box["ctx"]
    assert ctx.manifest.status == "cancelled"
    assert ctx.artifacts["agent"]["stop"] == "cancelled"
    assert ctx.artifacts["transcript"]["stop"] == "cancelled"
    assert ctx.evidence.verify()["ok"]


def test_extended_account_cli_invocations_and_parsers(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = get_target("productsim-flawed")
    ctx = RunContext(prof.id, "agent")

    # codex-account aliases Codex CLI
    cmd_cx, stdin_cx, _, _ = build_cli_invocation(
        Connection("codex-account", "codex-account"), "gpt-5.4", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "cx", options={},
    )
    assert "exec" in cmd_cx and "--ephemeral" in cmd_cx and "USR" in (stdin_cx or "")

    # antigravity-account writes .agents/mcp_config.json and puts --output-format before -p
    cmd_ag, stdin_ag, cwd_ag, _ = build_cli_invocation(
        Connection("antigravity-account", "antigravity-account"), "gemini-4-neon-high", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "ag", options={},
    )
    assert cmd_ag.index("--output-format") < cmd_ag.index("-p") and stdin_ag is None
    assert (cwd_ag / ".agents" / "mcp_config.json").exists()

    # cline-account sets CLINE_MCP_SETTINGS_PATH and runs --json --auto-approve
    cmd_cl, stdin_cl, cwd_cl, env_cl = build_cli_invocation(
        Connection("cline-account", "cline-account"), "claude-sonnet-4-6", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "cl", options={},
    )
    assert "--json" in cmd_cl and stdin_cl is None
    assert Path(env_cl["CLINE_MCP_SETTINGS_PATH"]).exists()

    # opencode-account writes opencode.json with mcp.t3agent
    cmd_oc, _, cwd_oc, _ = build_cli_invocation(
        Connection("opencode-account", "opencode-account"), "auto", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "oc", options={},
    )
    assert "run" in cmd_oc and "--format" in cmd_oc
    oc_cfg = json.loads((cwd_oc / "opencode.json").read_text(encoding="utf-8"))
    assert oc_cfg["mcp"]["t3agent"]["type"] == "local"

    # cursor-account & copilot-account build valid isolated workspaces
    cmd_cu, _, cwd_cu, _ = build_cli_invocation(
        Connection("cursor-account", "cursor-account"), "auto", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "cu", options={},
    )
    assert "--output-format" in cmd_cu and (cwd_cu / ".cursor" / "mcp.json").exists()

    cmd_cp, _, cwd_cp, _ = build_cli_invocation(
        Connection("copilot-account", "copilot-account"), "claude-sonnet-4.5", "high", "SYS", "USR",
        ctx=ctx, prof=prof, mode="agent", policy_mode="constrained", work_dir=tmp_path / "cp", options={},
    )
    assert "--output-format" in cmd_cp and (cwd_cp / ".copilot" / "mcp-config.json").exists()

    # Event parsers for new providers
    ev_ag = parse_cli_event("antigravity-account", json.dumps({
        "event": "step_update",
        "step_update": {"text_delta": "checking nonce", "usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_tokens": 50}},
    }))
    assert any(k == "text" and v == "checking nonce" for k, v in ev_ag)
    assert any(k == "usage_raw" and v["cache_read_input_tokens"] == 50 for k, v in ev_ag)

    ev_ag_res = parse_cli_event("antigravity-account", json.dumps({
        "event": "result", "result": {"status": "SUCCESS", "response": "ok", "num_turns": 3},
    }))
    assert ev_ag_res[0][0] == "result" and ev_ag_res[0][1]["num_turns"] == 3

    ev_oc = parse_cli_event("opencode-account", json.dumps({"type": "text", "part": {"text": "found bug"}}))
    assert ev_oc == [("text", "found bug")]

    ev_cl = parse_cli_event("cline-account", json.dumps({"type": "agent_event", "event": {"type": "content_update", "text": "scanning"}}))
    assert ev_cl == [("text", "scanning")]

