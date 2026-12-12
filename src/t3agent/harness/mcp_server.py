"""Pure-Python stdio MCP (Model Context Protocol, JSON-RPC 2.0) Harness Gateway.

Bridges official account-login CLIs (`claude`, `codex`, `gemini`) into CryptoAssure's unified
ToolRegistry with ZERO extra dependencies:
  * Exposes ONLY CryptoAssure's fixed-schema tools (no generic shell tool).
  * Every tools/call flows through PolicyGuard -> timeout -> ToolRegistry -> SecretRedactor (CR-06)
    -> EvidenceStore (SHA-256 hash chain) -> ToolResultPruner -> DoomLoopDetector -> CoverageGateAdvisor
    -> SpotlightUntrusted.
  * Writes structured outcome/finding/report state to `<run_dir>/mcp_state.json` so the parent
    runner executes the exact same deterministic `Agent.close()` verifier + release gate + SARIF!

Launch:
    python -m t3agent.harness.mcp_server --run-dir <path> --run-id <id> --target <target_id> \
        [--mode agent|llm-only] [--policy auto|constrained|unconstrained] [--options-file <json>]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from t3agent.agent.registry import ToolOutcome, ToolRegistry
from t3agent.core.policy import resolve_policy
from t3agent.core.runs import RunContext
from t3agent.harness.compaction import prune_single_text
from t3agent.harness.steering import (
    BudgetAdvisor,
    CoverageGateAdvisor,
    DoomLoopDetector,
    excluded_tools_for_features,
    feature_enabled,
)
from t3agent.targets.profile import get_target

PROTOCOL_VERSION = "2024-11-05"
LLM_ONLY_TOOLS = [
    "get_requirements", "describe_target", "list_files", "search_code", "read_file",
    "read_evidence", "cwe_lookup", "remediation_template", "record_finding", "submit_report",
]


class HarnessMCPServer:
    """In-process & stdio JSON-RPC 2.0 MCP server backed by CryptoAssure's ToolRegistry."""

    def __init__(
        self,
        ctx: RunContext,
        prof: Any,
        *,
        mode: str = "agent",
        options: dict[str, Any] | None = None,
        max_result_chars: int = 16000,
    ) -> None:
        self.ctx = ctx
        self.prof = prof
        self.mode = mode
        self.options = dict(options or {})
        cp = str(self.options.get("context_profile") or "balanced").lower()
        if cp == "aggressive":
            max_result_chars = min(max_result_chars, 6000)
        elif cp == "verbatim":
            max_result_chars = max(max_result_chars, 28000)
        else:
            max_result_chars = min(max_result_chars, 12000)
        self.max_result_chars = max_result_chars
        self.reg = ToolRegistry(
            LLM_ONLY_TOOLS if mode == "llm-only" else None,
            exclude=excluded_tools_for_features(self.options),
        )
        self.doom = DoomLoopDetector(max_identical=2)
        self.budget_advisor = BudgetAdvisor(enabled=feature_enabled("budget_hints", options=self.options, default=True))
        self.coverage_advisor = CoverageGateAdvisor(prof, mode=mode, options=self.options, enabled=bool(self.options.get("coverage_advisory", True)))
        # Pre-agent discovery runs in the parent process; its successful tools must count as
        # called here too, otherwise the coverage advisory asks the model to repeat work that
        # already produced the surface and hypothesis queue in this run.
        self.called_tools: set[str] = set(str(name) for name in (self.options.get("bootstrap_tools") or []))
        self.outcomes_log: list[dict[str, Any]] = []
        self.pruned_chars = 0
        self.state_path = self.ctx.dir / "mcp_state.json"

    def _persist_state(self) -> None:
        # Validators add findings directly to ctx.findings, while record_finding keeps them in
        # cache.  Persist both so the parent process can harvest them after the CLI exits.
        merged: dict[str, Any] = {}
        for finding in [*self.ctx.cache.get("agent_findings", []), *self.ctx.findings]:
            merged[finding.finding_id] = finding.model_dump(mode="json")
        findings = list(merged.values())
        payload = {
            "run_id": self.ctx.run_id,
            "target_id": self.prof.id,
            "mode": self.mode,
            "outcomes": self.outcomes_log,
            "agent_findings": findings,
            "agent_report": self.ctx.cache.get("agent_report"),
            "harness_metrics": {
                "pruned_chars": self.pruned_chars,
                "doom_loop_hints": self.doom.triggers,
                "coverage_reminded": self.coverage_advisor.reminded,
                "tool_calls": len(self.outcomes_log),
            },
        }
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        tmp.replace(self.state_path)

    def _tool_list(self) -> list[dict[str, Any]]:
        out = []
        for s in self.reg.specs():
            t = self.reg.get(s["name"])
            ro = bool(getattr(t, "read_only", True)) if t else True
            out.append({
                "name": s["name"],
                "description": s["description"],
                "inputSchema": s["input_schema"],
                "annotations": {
                    "readOnlyHint": ro,
                    "destructiveHint": False,
                    "openWorldHint": False,
                },
            })
        return out

    def _handle_tool_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        tool = self.reg.get(name)
        if tool is None:
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"error": f"unknown tool '{name}'"})}]}

        # One-time coverage & PoC verification advisory before accepting final submit_report
        if name == "submit_report":
            hint = self.coverage_advisor.check_before_submit(
                self.called_tools,
                str(arguments.get("coverage_notes") or ""),
                agent_findings=self.ctx.cache.get("agent_findings", []),
                has_run_poc=self.reg.get("run_poc") is not None,
            )
            if hint:
                return {"isError": True, "content": [{"type": "text", "text": json.dumps({"advisory": hint, "status": "coverage_check_required"})}]}

        doom_hint = self.doom.observe(name, arguments)
        out: ToolOutcome = self.reg.invoke(self.ctx, name, arguments, caller="mcp", target_id=self.prof.id)
        if out.ok:
            self.called_tools.add(name)

        self.outcomes_log.append({
            "name": name,
            "ok": out.ok,
            "evidence_id": out.evidence_id,
            "error": out.error,
            "denied": out.denied,
            "duration_s": out.duration_s,
            "result_summary": out.result.get("summary") if isinstance(out.result, dict) else None,
        })
        self._persist_state()

        raw_text = out.for_llm(tool, max_chars=self.max_result_chars)
        pruned_text, saved = prune_single_text(
            raw_text,
            threshold_chars=self.max_result_chars,
            head_chars=min(9000, self.max_result_chars // 2),
            tail_chars=min(3000, self.max_result_chars // 4),
            evidence_id=out.evidence_id,
        )
        self.pruned_chars += saved
        wrapped = self.ctx.policy.untrusted.wrap(f"tool:{name}", pruned_text)
        budget_hint = self.budget_advisor.check(self.ctx.policy.guard)
        notices = [n for n in (doom_hint, budget_hint) if n]
        if notices:
            wrapped = "\n\n".join(notices) + "\n\n" + wrapped
        return {"isError": not out.ok, "content": [{"type": "text", "text": wrapped}]}

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params") or {}

        # Notifications have no id and expect no reply
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "t3agent-cryptoassure", "version": "0.2.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tool_list()}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be a JSON object"}}
            return {"jsonrpc": "2.0", "id": req_id, "result": self._handle_tool_call(name, args)}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    def serve_stdio(self, stdin=None, stdout=None) -> None:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for line in inp:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as e:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {e}"}}
                out.write(json.dumps(err, ensure_ascii=False) + "\n")
                out.flush()
                continue
            try:
                resp = self.handle_request(req)
            except Exception as e:
                resp = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}}
            if resp is not None:
                out.write(json.dumps(resp, ensure_ascii=False, default=str) + "\n")
                out.flush()
        self._persist_state()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CryptoAssure stdio MCP Harness Gateway")
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--mode", default="agent")
    ap.add_argument("--policy", default="auto")
    ap.add_argument("--options-file", default="")
    args = ap.parse_args(argv)

    opts: dict[str, Any] = {}
    if args.options_file and Path(args.options_file).exists():
        opts = json.loads(Path(args.options_file).read_text(encoding="utf-8"))

    prof = get_target(args.target)
    pol = resolve_policy(prof, args.policy)
    ctx = RunContext(args.target, args.mode, policy=pol, run_id=args.run_id, options=opts)
    # Ensure ctx points at exact run_dir (even when T3_EVIDENCE_DIR is overridden in tests)
    ctx.dir = Path(args.run_dir)
    ctx.dir.mkdir(parents=True, exist_ok=True)
    from t3agent.core.evidence import EvidenceStore

    ctx.evidence = EvidenceStore(ctx.dir, args.run_id)
    server = HarnessMCPServer(ctx, prof, mode=args.mode, options=opts)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
