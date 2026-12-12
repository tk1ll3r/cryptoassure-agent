"""The CryptoAssure Agent loop & unified harness driver (modeled after deepseek-harness).

Supports two execution transports through one deterministic evidence & release-gate funnel:
  1. Direct API / Local (Anthropic SDK, DeepSeek SSE, OpenAI, Gemini, OpenRouter, Ollama):
       SessionLog + SessionSurface -> ToolResultPruner (Tier 1) -> PrefixCompactor (Tier 2)
       -> RetryPolicy -> LLM.turn() -> schema validation -> ToolRegistry.invoke() -> DoomLoop / Coverage steering
       -> durable checkpointing (`t3 agent resume <run_id>`)
  2. Official Account-Login CLIs (`claude-account`, `gpt-account`, `gemini-account`):
       CliAccountRunner -> isolated official CLI <-> stdio MCP Harness Gateway (mcp_server.py)
       -> identical PolicyGuard, SecretRedactor (CR-06), EvidenceStore (SHA-256), and Agent.close()!
"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

import jsonschema

from t3agent.agent import findings as F
from t3agent.agent import gate as G
from t3agent.agent import prompts
from t3agent.agent.pipeline import prepare_run, requirement_coverage
from t3agent.agent.protocol import ContextLengthError, MalformedToolJsonError, part_to_dict
from t3agent.agent.registry import ToolOutcome, ToolRegistry, safe_tool_args
from t3agent.agent.verifier import fuse
from t3agent.core.models import Finding
from t3agent.core.policy import resolve_policy
from t3agent.core.runs import RunContext
from t3agent.harness.compaction import PrefixCompactor, ToolResultPruner
from t3agent.harness.session import SessionLog, SessionSurface
from t3agent.harness.steering import (
    BudgetAdvisor,
    CoverageGateAdvisor,
    DoomLoopDetector,
    RetryPolicy,
    excluded_tools_for_features,
    feature_enabled,
)
from t3agent.targets.profile import get_target
from t3agent.targets.safety import resolve_operation_mode

LLM_ONLY_TOOLS = [
    "get_requirements", "describe_target", "list_files", "search_code", "read_file",
    "read_evidence", "cwe_lookup", "remediation_template", "record_finding", "submit_report",
]
StreamFn = Callable[[str, Any], None]


class _CancelledError(Exception):
    """Internal sentinel exception raised to abort RetryPolicy cleanly on cooperative cancel."""


# ---------------------------------------------------------------- message helpers
def dump_block(block: Any) -> dict[str, Any]:
    return part_to_dict(block)


def btype(block: Any) -> str:
    return block.get("type", "") if isinstance(block, dict) else getattr(block, "type", "")


def split_content(content: list[Any]) -> tuple[list[Any], list[Any]]:
    """(blocks to echo back, tool_use blocks to run).

    After a refusal fallback mid-output, the thinking / tool_use blocks that precede the last `fallback`
    block belong to the declined attempt: they are not echoed and their tools are not run. The fallback
    block itself stays where it is."""
    last_fb = max((i for i, b in enumerate(content) if btype(b) == "fallback"), default=-1)
    echo = [b for i, b in enumerate(content) if not (i < last_fb and btype(b) in ("thinking", "redacted_thinking", "tool_use", "server_tool_use"))]
    runs = [b for i, b in enumerate(content) if i > last_fb and btype(b) == "tool_use"]
    return echo, runs


def _attr(b: Any, k: str) -> Any:
    return b.get(k) if isinstance(b, dict) else getattr(b, k, None)


def validate_input(schema: dict[str, Any], value: Any) -> str | None:
    if not isinstance(value, dict):
        return "tool input is not a JSON object"
    errs = sorted(jsonschema.Draft202012Validator(schema).iter_errors(value), key=lambda e: list(e.path))
    return "; ".join(f"{'/'.join(map(str, e.path)) or '(root)'}: {e.message}" for e in errs[:5]) or None


# ---------------------------------------------------------------- the harness-powered agent
class Agent:
    def __init__(
        self,
        ctx: RunContext,
        prof: Any,
        llm: Any,
        *,
        mode: str = "agent",
        options: dict[str, Any] | None = None,
        stream: StreamFn | None = None,
        max_turns: int = 80,
        budget_usd: float | None = None,
        parallel_tools: bool = True,
        pruner: ToolResultPruner | None = None,
        compactor: PrefixCompactor | None = None,
        retry_policy: RetryPolicy | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.ctx, self.prof, self.llm, self.mode = ctx, prof, llm, mode
        self.options = options or {}
        self.stream = stream
        self.max_turns = max_turns
        self.budget_usd = budget_usd
        self.parallel_tools = parallel_tools
        self.cancel_event = cancel_event
        self.reg = ToolRegistry(
            LLM_ONLY_TOOLS if mode == "llm-only" else None,
            exclude=excluded_tools_for_features(self.options),
        )
        self.tools = self.reg.specs()
        from t3agent.core.config import get_settings

        self.system = prompts.system_prompt(get_settings().llm.report_language)
        self.session_log = SessionLog(ctx.dir, ctx.run_id)
        self.surface = SessionSurface(self.session_log)
        ctx_profile = str(self.options.get("context_profile") or "balanced").lower()
        if ctx_profile == "aggressive":
            p_thresh, p_head, p_tail, p_keep, c_ratio = 1500, 500, 300, 2, 0.55
        elif ctx_profile == "verbatim":
            p_thresh, p_head, p_tail, p_keep, c_ratio = 999_999, 900, 500, 999, 0.98
        else:
            p_thresh, p_head, p_tail, p_keep, c_ratio = 3000, 900, 500, 4, 0.72
        self.pruner = pruner if pruner is not None else ToolResultPruner(
            threshold_chars=int(self.options.get("prune_threshold_chars") or p_thresh),
            head_chars=int(self.options.get("prune_head_chars") or p_head),
            tail_chars=int(self.options.get("prune_tail_chars") or p_tail),
            keep_recent_turns=int(self.options.get("prune_keep_recent_turns") or p_keep),
        )
        self.compactor = compactor if compactor is not None else PrefixCompactor(
            trigger_ratio=float(self.options.get("compact_trigger_ratio") or c_ratio),
        )
        self.retry_policy = retry_policy or RetryPolicy()
        self.doom = DoomLoopDetector(max_identical=int(self.options.get("doom_max_identical") or 2))
        self.budget_advisor = BudgetAdvisor(enabled=feature_enabled("budget_hints", options=self.options, default=True))
        self.coverage_advisor = CoverageGateAdvisor(
            prof,
            mode=mode,
            options=self.options,
            enabled=bool(self.options.get("coverage_advisory", True)),
        )
        self.transcript: list[dict[str, Any]] = []
        self.outcomes: list[tuple[str, ToolOutcome]] = []
        self.called_tools: set[str] = set()
        self._state_lock = threading.Lock()
        self.turn_no = 0
        self.stop_reason = "not_started"
        self.harness_metrics: dict[str, Any] = {
            "pruned_blocks": 0,
            "pruned_chars": 0,
            "compactions": 0,
            "doom_loop_hints": 0,
            "coverage_reminded": False,
            "retries": 0,
        }

    @property
    def messages(self) -> list[dict[str, Any]]:
        return self.surface.to_messages()

    def _say(self, kind: str, data: Any) -> None:
        if self.stream:
            try:
                self.stream(kind, data)
            except Exception:
                pass

    def _append(self, role: str, content: Any, *, pinned: bool = False) -> None:
        self.surface.append(role, content, turn_no=self.turn_no, pinned=pinned)
        self.transcript.append({"role": role, "content": content if isinstance(content, str) else [dump_block(b) for b in content]})

    # ------------------------------------------------------------ tools
    @staticmethod
    def _cancelled_tool_results(blocks: list[Any]) -> list[dict[str, Any]]:
        return [{"type": "tool_result", "tool_use_id": _attr(b, "id"), "is_error": True, "content": "cancelled by user"} for b in blocks]

    def _run_one(self, block: Any) -> dict[str, Any]:
        name, args, tid = _attr(block, "name"), _attr(block, "input"), _attr(block, "id")
        if self.cancel_event is not None and self.cancel_event.is_set():
            return {"type": "tool_result", "tool_use_id": tid, "is_error": True, "content": "cancelled by user"}
        tool = self.reg.get(name)
        if tool is None:
            return {"type": "tool_result", "tool_use_id": tid, "is_error": True, "content": json.dumps({"error": f"unknown tool '{name}'"})}
        err = validate_input(tool.input_schema, args)
        if err:
            return {"type": "tool_result", "tool_use_id": tid, "is_error": True, "content": json.dumps({"INVALID_JSON": json.dumps(args, default=str), "error": err})}

        # Optional one-time coverage & PoC verification check before accepting submit_report
        if name == "submit_report":
            adv = self.coverage_advisor.check_before_submit(
                self.called_tools,
                str(args.get("coverage_notes") or ""),
                agent_findings=self.ctx.cache.get("agent_findings", []),
                has_run_poc=self.reg.get("run_poc") is not None,
            )
            if adv:
                self.harness_metrics["coverage_reminded"] = True
                self.session_log.append("steering/coverage", {"turn_no": self.turn_no, "advisory": adv})
                return {"type": "tool_result", "tool_use_id": tid, "is_error": True, "content": json.dumps({"advisory": adv, "status": "coverage_check_required"})}

        with self._state_lock:
            doom_hint = self.doom.observe(name, args)
            if doom_hint:
                self.harness_metrics["doom_loop_hints"] = self.doom.triggers
                self.session_log.append("steering/doom_loop", {"turn_no": self.turn_no, "tool": name})

        self._say("tool_call", {
            "id": tid,
            "name": name,
            "args": self.ctx.policy.redactor.redact(f"{name}:args", safe_tool_args(args)),
        })
        out = self.reg.invoke(self.ctx, name, args, caller="agent", target_id=self.prof.id)
        with self._state_lock:
            self.outcomes.append((name, out))
            if out.ok:
                self.called_tools.add(name)
        self._say("tool_done", {"id": tid, "name": name, "ok": out.ok, "evidence_id": out.evidence_id, "error": out.error, "seconds": out.duration_s})
        if name == "record_finding" and out.ok and isinstance(out.result, dict):
            self.ctx.emit(
                "finding",
                str(args.get("title") or out.result.get("weakness") or "finding"),
                finding_id=out.result.get("finding_id"),
                severity=out.result.get("severity"),
                cwe=out.result.get("cwe"),
            )
        text = self.ctx.policy.untrusted.wrap(f"tool:{name}", out.for_llm(tool))
        budget_hint = self.budget_advisor.check(self.ctx.policy.guard)
        notices = [n for n in (doom_hint, budget_hint) if n]
        if notices:
            text = "\n\n".join(notices) + "\n\n" + text
        res: dict[str, Any] = {"type": "tool_result", "tool_use_id": tid, "content": text}
        if not out.ok:
            res["is_error"] = True
        return res

    def run_tools(self, blocks: list[Any]) -> list[dict[str, Any]]:
        if self.cancel_event is not None and self.cancel_event.is_set():
            return self._cancelled_tool_results(blocks)
        all_ro = all(getattr(self.reg.get(_attr(b, "name")), "read_only", True) for b in blocks)
        if self.parallel_tools and all_ro and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=min(8, len(blocks))) as ex:
                return list(ex.map(self._run_one, blocks))
        out_results: list[dict[str, Any]] = []
        for i, b in enumerate(blocks):
            if self.cancel_event is not None and self.cancel_event.is_set():
                out_results.extend(self._cancelled_tool_results(blocks[i:]))
                break
            out_results.append(self._run_one(b))
        return out_results

    # ------------------------------------------------------------ checkpoints & persistence
    def _record_turn(self, msg: Any, usage: dict[str, Any]) -> None:
        content = [dump_block(b) for b in msg.content]
        tools = [c.get("name") for c in content if c.get("type") == "tool_use"]
        sd = getattr(msg, "stop_details", None)
        self.ctx.evidence.add(
            kind="llm_turn",
            tool=f"llm:{self.llm.model}",
            tool_version=self.llm.api_model,
            args={"turn": self.turn_no, "connection": self.llm.conn.name, "provider": self.llm.conn.provider},
            result={
                "stop_reason": msg.stop_reason,
                "stop_details": dump_block(sd) if sd else None,
                "model": getattr(msg, "model", None),
                "content": content,
                "usage": usage,
            },
            summary=f"turn {self.turn_no}: {msg.stop_reason}; tools {tools}; in {usage['input_tokens']}+{usage['cache_read_input_tokens']}c out {usage['output_tokens']}",
            target_id=self.prof.id,
        )
        self.transcript[-1]["usage"] = usage
        self.transcript[-1]["stop_reason"] = msg.stop_reason

    def _save_transcript(self) -> None:
        self.harness_metrics.update({
            "pruned_blocks": self.surface.stats["pruned_blocks"],
            "pruned_chars": self.surface.stats["pruned_chars"],
            "compactions": self.surface.stats["compactions"],
            "doom_loop_hints": self.doom.triggers,
            "coverage_reminded": self.coverage_advisor.reminded,
        })
        self.ctx.save_artifact(
            "transcript",
            {
                "llm": self.llm.describe(),
                "system": self.system,
                "tools": [t["name"] for t in self.tools],
                "messages": self.transcript,
                "usage": self.llm.meter.totals(),
                "harness_metrics": dict(self.harness_metrics),
                "stop": self.stop_reason,
            },
        )
        self.ctx.save_artifact(
            "checkpoint",
            {
                "run_id": self.ctx.run_id,
                "target_id": self.prof.id,
                "mode": self.mode,
                "turn_no": self.turn_no,
                "stop_reason": self.stop_reason,
                "called_tools": sorted(self.called_tools),
                "surface": self.surface.snapshot(),
                "meter_turns": self.llm.meter.turns,
                "harness_metrics": dict(self.harness_metrics),
                "llm": {"connection": self.llm.conn.name, "model": self.llm.model, "effort": self.llm.effort},
                "options": self.options,
                "policy_mode": self.ctx.policy.mode,
                "created_objects": list(self.ctx.cache.get("created_objects") or []),
            },
        )

    def _apply_harness_compaction(self, *, force_compact: bool = False) -> None:
        if not self.options.get("disable_pruner"):
            pr = self.pruner.prune_surface(self.surface, self.turn_no)
            if pr["saved_chars"] > 0:
                self.ctx.emit("harness", f"pruned {pr['pruned_blocks']} older tool output(s), saved {pr['saved_chars']:,} chars")
        if not self.options.get("disable_compaction"):
            res = self.compactor.compact(self.surface, self.llm, self.system, self.tools, force=force_compact)
            if res:
                self.ctx.evidence.add(
                    kind="decision",
                    tool="harness:compaction",
                    result=res,
                    summary=f"compacted context: ~{res['before_tokens']:,} -> ~{res['after_tokens']:,} tokens",
                    target_id=self.prof.id,
                )
                self.ctx.emit("harness", f"context compacted: ~{res['before_tokens']:,} -> ~{res['after_tokens']:,} tokens")

    # ------------------------------------------------------------ main loop
    def run(self, task: str | None = None, *, resuming: bool = False) -> str:
        if not resuming:
            self.session_log.append("session/start", {"target_id": self.prof.id, "mode": self.mode, "llm": self.llm.describe()})
            self._append("user", prompts.first_message(self.prof, mode=self.mode, task=task, options=self.options,
                                                       operation_mode=resolve_operation_mode(self.ctx, self.prof)), pinned=True)
        else:
            self.session_log.append("session/resume", {"from_turn": self.turn_no, "task": task})
            follow = task.strip() if task else "Resuming assessment from persisted checkpoint. Continue with the next unchecked step and call submit_report when done."
            if not self.surface.nodes or self.surface.nodes[-1].message.role == "assistant":
                self._append("user", follow)
            elif task and task.strip():
                last_msg = self.surface.nodes[-1].message
                if isinstance(last_msg.content, list):
                    last_msg.content.append({"type": "text", "text": follow})
                elif isinstance(last_msg.content, str):
                    last_msg.content = f"{last_msg.content}\n\n{follow}" if last_msg.content else follow
                else:
                    self._append("user", follow)
                self.transcript.append({"role": "user", "content": follow})

        nudges = truncations = json_retries = 0
        while True:
            if self.cancel_event is not None and self.cancel_event.is_set():
                self.stop_reason = "cancelled"
                break
            if self.max_turns and self.turn_no >= self.max_turns:
                self.stop_reason = "max_turns"
                break
            if self.budget_usd is not None and self.llm.meter.totals()["cost_usd"] >= self.budget_usd:
                self.stop_reason = "budget"
                break

            # Proactive Tier-1 pruning + Tier-2 prefix compaction before issuing the model turn
            self._apply_harness_compaction(force_compact=False)

            self.turn_no += 1
            self._say("turn", self.turn_no)
            try:
                def _call_turn():
                    if self.cancel_event is not None and self.cancel_event.is_set():
                        raise _CancelledError()
                    return self.llm.turn(self.system, self.tools, self.surface.to_messages(), on_event=self._say)

                def _on_retry(attempt: int, delay: float, err: Exception) -> None:
                    if self.cancel_event is not None and self.cancel_event.is_set():
                        raise _CancelledError()
                    self.harness_metrics["retries"] += 1
                    self.ctx.emit("llm", f"retryable error ({type(err).__name__}), retry {attempt} in {delay:.1f}s")

                orig_sleep = self.retry_policy.sleep_fn
                if self.cancel_event is not None and orig_sleep is time.sleep:
                    def _cancellable_sleep(delay: float) -> None:
                        if self.cancel_event is not None and self.cancel_event.wait(delay):
                            raise _CancelledError()
                    self.retry_policy.sleep_fn = _cancellable_sleep
                try:
                    msg = self.retry_policy.run(_call_turn, on_retry=_on_retry)
                finally:
                    self.retry_policy.sleep_fn = orig_sleep
            except _CancelledError:
                self.turn_no -= 1
                self.stop_reason = "cancelled"
                break
            except ContextLengthError as e:
                self.turn_no -= 1
                self.ctx.emit("harness", f"context window exceeded ({e}); forcing prefix compaction")
                comp = self.compactor.compact(self.surface, self.llm, self.system, self.tools, force=True)
                if not comp:
                    raise
                continue
            except MalformedToolJsonError as e:
                self.turn_no -= 1
                json_retries += 1
                self.ctx.emit("llm", f"unparseable tool input, re-issuing turn ({json_retries}/2): {e}")
                if json_retries > 2:
                    raise
                continue

            json_retries = 0
            usage = self.llm.meter.turns[-1]
            echo, runs = split_content(list(msg.content))
            self._append("assistant", echo)
            self._record_turn(msg, usage)
            self.ctx.emit(
                "llm",
                f"turn {self.turn_no}: {msg.stop_reason}, {len(runs)} tool call(s), ${self.llm.meter.totals()['cost_usd']:.4f} so far",
                turn=self.turn_no,
                stop_reason=msg.stop_reason,
                tools=[_attr(b, "name") for b in runs],
            )
            if self.cancel_event is not None and self.cancel_event.is_set():
                if runs:
                    self._append("user", self._cancelled_tool_results(runs))
                self.stop_reason = "cancelled"
                break
            sr = msg.stop_reason
            if sr == "refusal":
                sd = getattr(msg, "stop_details", None)
                self.stop_reason = f"refusal:{getattr(sd, 'category', None)}"
                break
            if sr == "pause_turn":
                continue
            if sr == "max_tokens":
                truncations += 1
                if runs:
                    self._append(
                        "user",
                        [{"type": "tool_result", "tool_use_id": _attr(b, "id"), "is_error": True,
                          "content": "tool input truncated at max_tokens; not executed"} for b in runs]
                        + [{"type": "text", "text": prompts.TRUNCATED}],
                    )
                else:
                    self._append("user", prompts.TRUNCATED)
                if truncations > 3:
                    self.stop_reason = "max_tokens"
                    break
                continue
            if runs:
                results = self.run_tools(runs)
                self._append("user", results)
                self._save_transcript()
                if "agent_report" in self.ctx.cache and any(_attr(b, "name") == "submit_report" for b in runs):
                    self.stop_reason = "submitted"
                    break
                if self.cancel_event is not None and self.cancel_event.is_set():
                    self.stop_reason = "cancelled"
                    break
                continue
            if "agent_report" in self.ctx.cache:
                self.stop_reason = "submitted"
                break
            if nudges >= 2:
                self.stop_reason = "end_turn_without_report"
                break
            nudges += 1
            self._append("user", prompts.NUDGE)

        self.session_log.append("session/end", {"stop_reason": self.stop_reason, "turns": self.turn_no})
        self._save_transcript()
        return self.stop_reason

    # ------------------------------------------------------------ deterministic close (shared by API & CLI-Account)
    def harvest(self) -> tuple[list[Finding], list[dict[str, Any]], dict[str, str]]:
        ctx, tid = self.ctx, self.prof.id
        raw: list[Finding] = []
        ran: dict[str, list[bool]] = {}

        # Also harvest tool_call records written by MCP subprocess (cli_account), a resumed
        # session, or pre-agent discovery.  Merge by evidence id so bootstrap outcomes do not
        # hide later tool calls from the report.
        known_evidence = {out.evidence_id for _, out in self.outcomes if out.evidence_id}
        for rec in ctx.evidence.records():
            if rec.kind != "tool_call" or not rec.tool or rec.evidence_id in known_evidence:
                continue
            res = ctx.evidence.load_result(rec.evidence_id)
            ok = not (isinstance(res, dict) and "error" in res and len(res) <= 3)
            self.outcomes.append((rec.tool, ToolOutcome(ok, rec.tool, rec.evidence_id, res)))
            known_evidence.add(rec.evidence_id)

        for name, out in self.outcomes:
            # a detector that "succeeded" with an error payload (e.g. semgrep not installed) did not run
            tool_error = name in ("run_static_scan", "scan_secrets", "collect_sbom") and isinstance(out.result, dict) and bool(out.result.get("error"))
            ran.setdefault(name, []).append(out.ok and not tool_error)
            if not out.ok or not isinstance(out.result, dict):
                continue
            if name == "run_static_scan":
                raw += [F.from_static(ctx, tid, h, out.evidence_id) for h in out.result.get("findings", []) if h.get("weakness")]
            elif name == "scan_secrets":
                raw += [F.from_secret(ctx, tid, h, out.evidence_id) for h in out.result.get("findings", [])]
            elif name == "crawl_target":
                raw += F.from_js_intel(ctx, tid, out.result.get("js_intel") or {}, out.evidence_id)
            elif name == "inspect_telemetry":
                for al in out.result.get("alerts", []):
                    raw.append(
                        F.make_finding(
                            ctx,
                            weakness=al.get("weakness") or "expired_key_use",
                            title=f"[{al.get('attack_technique', 'ATT&CK')}] {al.get('summary', 'Telemetry anomaly')}",
                            description=f"Rule {al.get('rule')} mapped to MITRE ATT&CK {al.get('attack_technique')}. Raw refs: {', '.join(al.get('raw_refs') or [])}",
                            target_id=tid,
                            evidence_ids=[out.evidence_id] if out.evidence_id else [],
                            detectors=[al.get("rule", "inspect_telemetry")],
                            confidence="high" if al.get("raw_refs") else "medium",
                            severity=al.get("severity") or "medium",
                            origin="detector",
                            extra={"attack_technique": al.get("attack_technique"), "raw_refs": al.get("raw_refs", [])},
                        )
                    )

        dyn_art = ctx.artifacts.get("dynamic") or {}
        dynamic = dyn_art.get("results", [])
        for t in dynamic:
            for issue in t.get("issues", []):
                raw.append(F.from_dynamic(ctx, tid, t, issue))
        if dyn_art.get("requests") is not None:
            ctx.manifest.target_info["requests"] = dyn_art.get("requests")
        raw += ctx.cache.get("agent_findings", [])

        def st(*names: str) -> str:
            oks = [ok for n in names for ok in ran.get(n, [])]
            return "SKIPPED" if not oks else ("PASS" if any(oks) else "ERROR")

        steps = {
            "scope": st("describe_target"),
            "inventory": st("collect_sbom"),
            "requirement_plan": st("get_requirements"),
            "static": st("run_static_scan") if ran.get("run_static_scan") else ("PARTIAL" if ran.get("scan_secrets") or ran.get("read_file") or ran.get("search_code") else "SKIPPED"),
            "dynamic": st("run_dynamic_suite"),
            "vuln_enrichment": "SKIPPED",
            "threat_hunting": st("inspect_telemetry"),
            "remediation": st("run_retest"),
        }
        return raw, dynamic, steps

    def close(self, status: str = "done") -> None:
        ctx = self.ctx
        raw, dynamic, steps = self.harvest()
        if self.prof.source:
            from t3agent.tools.static.languages import language_gaps

            lg = language_gaps(self.prof)
            ctx.manifest.target_info["languages"] = lg["detected"]
            self.options["language_gaps"] = lg["gaps"]
        gaps = []
        if self.prof.source and steps["static"] in ("SKIPPED", "PARTIAL", "ERROR"):
            gaps.append(f"agent run: static crypto-misuse rules were not run on the source (static {steps['static']})")
        if self.prof.service and not self.options.get("no_dynamic") and steps["dynamic"] in ("SKIPPED", "ERROR"):
            gaps.append(f"agent run: dynamic tests were not run against {self.prof.service.base_url} (dynamic {steps['dynamic']})")
        if self.prof.sbom and steps["inventory"] in ("SKIPPED", "ERROR"):
            gaps.append("agent run: the SBOM was not collected")
        if self.stop_reason != "submitted":
            gaps.append(f"agent run ended without a report ({self.stop_reason})")
        self.options["extra_gaps"] = gaps
        fused, vrep = fuse(ctx, raw, dynamic)
        ctx.evidence.add(
            kind="decision",
            tool="verifier",
            result=vrep,
            target_id=self.prof.id,
            summary=f"verifier: {vrep['input']} -> {vrep['output']} findings ({sum(1 for f in raw if f.origin == 'llm')} recorded by the agent)",
        )
        ctx.findings = fused
        steps["evidence_fusion"] = "PASS"
        cov = requirement_coverage(ctx, dynamic, steps, self.options)
        ctx.save_artifact("coverage", cov)
        verdict = G.evaluate(ctx.findings, dynamic_results=dynamic, coverage=cov, policy=ctx.policy, options=self.options)
        ctx.evidence.add(kind="decision", tool="gate", result=verdict.model_dump(), summary=f"gate {verdict.verdict}: {'; '.join(verdict.reasons)[:400]}", target_id=self.prof.id)
        rep = ctx.cache.get("agent_report")
        totals = self.llm.meter.totals()
        ctx.manifest.usage = {**totals, **self.llm.describe()}
        ctx.save_artifact(
            "agent",
            {
                "llm": self.llm.describe(),
                "usage": totals,
                "turns": self.turn_no,
                "stop": self.stop_reason,
                "report": rep,
                "harness_metrics": dict(self.harness_metrics),
                "recommendation_vs_gate": {"agent": rep.get("verdict_recommendation") if rep else None, "gate": verdict.verdict},
                "tool_calls": [n for n, _ in self.outcomes],
                "steps": steps,
            },
        )
        ctx.manifest.notes.append(f"agent stop: {self.stop_reason}; turns {self.turn_no}; steps {steps}")
        ctx.finish(
            status,
            verdict,
            summary={
                "steps": steps,
                "dynamic": {r["test_id"]: r["status"] for r in dynamic},
                "llm": {k: totals[k] for k in ("turns", "cost_usd")},
                "harness": dict(self.harness_metrics),
                "requests": (ctx.manifest.target_info.get("requests") or {}).get("requests"),
            },
        )


def make_llm(llm_opts: dict[str, Any]):
    from t3agent.agent.llm import LLM
    from t3agent.agent.providers import get_connection, load_config
    from t3agent.core.config import get_settings

    cfg = load_config()
    s = get_settings().llm
    conn = get_connection(llm_opts.get("connection"), cfg)
    d = cfg["default"]
    model = (
        llm_opts.get("model")
        or conn.get("model")
        or (d.get("model") if conn.name == d.get("connection") else None)
        or conn.kind.default_model
        or s.model
    )
    effort = llm_opts.get("effort") or (d.get("effort") if conn.name == d.get("connection") else None) or s.effort
    return LLM(conn, model, effort=effort, max_tokens=int(llm_opts.get("max_tokens") or s.max_tokens), fallbacks=s.fallbacks)


def _finalize_object_cleanup(ctx: RunContext) -> None:
    """Best-effort cleanup of test objects created during the run."""
    if not ctx.cache.get("created_objects"):
        return
    try:
        from t3agent.tools.recon import cleanup_created_objects

        results = cleanup_created_objects(ctx)
        ctx.manifest.notes.append(f"object cleanup finalizer: {len(results)} object(s) processed")
    except Exception as e:  # pragma: no cover - never mask the run result
        ctx.manifest.notes.append(f"object cleanup finalizer failed: {type(e).__name__}: {e}")


def run_agent(
    target_id: str,
    *,
    mode: str = "agent",
    options: dict[str, Any] | None = None,
    progress: Callable[[dict[str, Any]], None] | None = None,
    ctx: RunContext | None = None,
    llm: Any = None,
    stream: StreamFn | None = None,
    cancel_event: threading.Event | None = None,
) -> RunContext:
    """Run CryptoAssure Agent against a target (supports Direct API, Local, and Account-Login CLIs)."""
    from t3agent.core.config import get_settings

    options = dict(options or {})
    llm_opts = dict(options.pop("llm", None) or {})
    prof = get_target(target_id)
    llm = llm or make_llm(llm_opts)
    pol = resolve_policy(prof, options.get("policy"))
    ctx = ctx or RunContext(target_id, mode, policy=pol, progress=progress, options={**options, "llm": {k: v for k, v in llm_opts.items() if k != "task"}})
    ctx.manifest.model = llm.model
    ctx.manifest.usage = llm.describe()
    prepare_run(ctx, prof, options)
    s = get_settings().llm
    agent = Agent(
        ctx,
        prof,
        llm,
        mode=mode,
        options=options,
        stream=stream,
        max_turns=int(llm_opts.get("max_turns") or s.max_turns),
        budget_usd=llm_opts.get("budget_usd"),
        parallel_tools=s.parallel_tools,
        cancel_event=cancel_event,
    )
    if mode != "llm-only" and not (cancel_event is not None and cancel_event.is_set()):
        from t3agent.agent.discovery import bootstrap_discovery

        bootstrap = bootstrap_discovery(ctx, prof, options)
        if bootstrap:
            options["bootstrap_plan"] = bootstrap.get("plan") or ""
            for name, outcome in bootstrap.get("outcomes") or []:
                agent.outcomes.append((name, outcome))
                if outcome.ok:
                    agent.called_tools.add(name)
            options["bootstrap_tools"] = sorted(agent.called_tools & {"crawl_target", "generate_hypotheses"})
            if bootstrap.get("plan"):
                ctx.evidence.add(
                    kind="decision",
                    tool="bootstrap:discovery",
                    result={"plan": bootstrap["plan"], "tools": [n for n, _ in bootstrap.get("outcomes") or []]},
                    summary="pre-agent surface discovery and hypothesis plan",
                    target_id=prof.id,
                )
    ctx.evidence.add(
        kind="decision",
        summary=f"agent start: {llm.conn.provider}/{llm.model} transport={llm.transport} effort={llm.effort} policy={ctx.policy.mode} mode={mode} tools={len(agent.tools)}",
        result={"llm": llm.describe(), "policy": ctx.policy.mode, "tools": [t["name"] for t in agent.tools], "task": llm_opts.get("task")},
        target_id=prof.id,
    )
    status = "done"
    try:
        if cancel_event is not None and cancel_event.is_set():
            agent.stop_reason = "cancelled"
        elif llm.transport == "cli_account":
            from t3agent.agent.backends.cli_account import CliAccountRunner

            runner = CliAccountRunner(ctx, prof, llm, mode=mode, options=options, stream=stream, cancel_event=cancel_event)
            state = runner.run(llm_opts.get("task"))
            agent.turn_no = runner.turn_no
            agent.stop_reason = runner.stop_reason
            agent.harness_metrics.update(state.get("harness_metrics") or {})
            if runner.stop_reason == "timeout":
                status = "partial"
                ctx.emit("error", f"wall clock exceeded ({runner.timeout_s}s); keeping the partial results", turns=agent.turn_no)
        else:
            agent.run(llm_opts.get("task"))
        if agent.stop_reason == "cancelled" or (cancel_event is not None and cancel_event.is_set() and agent.stop_reason != "submitted"):
            agent.stop_reason = "cancelled"
            status = "cancelled"
            ctx.emit("cancelled", "Run cancelled by user", turns=agent.turn_no)
    except Exception as e:
        if cancel_event is not None and cancel_event.is_set():
            agent.stop_reason = "cancelled"
            status = "cancelled"
            ctx.emit("cancelled", "Run cancelled by user", turns=agent.turn_no)
            if llm.transport != "cli_account":
                agent._save_transcript()
        else:
            ctx.manifest.notes.append(f"agent error: {type(e).__name__}: {e}")
            ctx.emit("error", f"{type(e).__name__}: {e}")
            if llm.transport != "cli_account":
                agent._save_transcript()
            if agent.turn_no <= 1 and not agent.outcomes:
                _finalize_object_cleanup(ctx)
                ctx.finish("error")
                raise
            status = "partial"
            agent.stop_reason = f"error:{type(e).__name__}"
    _finalize_object_cleanup(ctx)
    agent.close(status)
    if not options.get("no_report"):
        from t3agent.report.render import render_run

        render_run(ctx.run_id)
    return ctx


def build_run_handoff_context(run_id: str) -> str:
    """Compile a compact, evidence-grounded <ASSESSMENT_CHECKPOINT> from a prior run for cross-model handoff."""
    from t3agent.core.runs import load_run

    r = load_run(run_id)
    m = r["manifest"]
    findings = r.get("findings") or []
    dyn = (r.get("dynamic") or {}).get("results", [])
    rep = (r.get("agent") or {}).get("report") or {}
    lines = [
        f"<ASSESSMENT_CHECKPOINT source_run=\"{run_id}\" target=\"{m.get('target_id')}\">",
        f"Prior verdict: {(m.get('gate') or {}).get('verdict', 'NONE')} ({len(findings)} findings, {len(r.get('evidence', []))} evidence records).",
    ]
    if rep.get("summary"):
        lines.append(f"Prior summary: {rep['summary'][:600]}")
    if findings:
        lines.append("Key verified findings so far (do NOT re-run unchanged checks unless requested):")
        for f in findings[:15]:
            loc = f.get("location") or {}
            where = f"{Path(loc['file']).name}:{loc.get('line', '')}" if loc.get("file") else "-"
            eids = ",".join(e.split(":")[-1] for e in (f.get("evidence_ids") or [])[:3])
            lines.append(f"  - [{f.get('severity')}] {f.get('weakness')} ({(f.get('cwe') or {}).get('id', '-')}) @ {where} [ev:{eids}]")
    if dyn:
        ds = ", ".join(f"{t['test_id']}={t['status']}" for t in dyn[:20])
        lines.append(f"Dynamic tests already run: {ds}")
    lines.append("</ASSESSMENT_CHECKPOINT>")
    return "\n".join(lines)


def resume_agent(
    run_id: str,
    *,
    extra_turns: int = 30,
    budget_usd: float | None = None,
    task: str | None = None,
    llm_override: dict[str, Any] | None = None,
    force_compact: bool = False,
    context_profile: str | None = None,
    llm: Any = None,
    progress: Callable[[dict[str, Any]], None] | None = None,
    stream: StreamFn | None = None,
    cancel_event: threading.Event | None = None,
) -> RunContext:
    """Resume an interrupted run from checkpoint.json, supporting live model switch & forced context compaction."""
    from t3agent.core.config import get_settings

    s = get_settings()
    run_dir = s.evidence_dir / run_id
    ck_path = run_dir / "checkpoint.json"
    if not ck_path.exists():
        raise FileNotFoundError(f"no checkpoint found for run '{run_id}' ({ck_path})")
    ck = json.loads(ck_path.read_text(encoding="utf-8"))
    prof = get_target(ck["target_id"])
    opts = dict(ck.get("options") or {})
    if context_profile:
        opts["context_profile"] = context_profile
    merged_llm = {**(ck.get("llm") or {}), **{k: v for k, v in (llm_override or {}).items() if v not in (None, "")}}
    llm = llm or make_llm(merged_llm)
    opts["llm"] = {k: v for k, v in merged_llm.items() if v not in (None, "")}
    pol = resolve_policy(prof, ck.get("policy_mode") or opts.get("policy"))
    ctx = RunContext(prof.id, ck.get("mode", "agent"), policy=pol, run_id=run_id, progress=progress, options=opts)
    ctx.manifest.model = llm.model
    ctx.manifest.usage = llm.describe()
    ctx.cache["created_objects"] = list(ck.get("created_objects") or [])
    agent = Agent(
        ctx,
        prof,
        llm,
        mode=ck.get("mode", "agent"),
        options=opts,
        stream=stream,
        max_turns=int(ck.get("turn_no", 0)) + max(1, int(extra_turns)),
        budget_usd=budget_usd,
        parallel_tools=s.llm.parallel_tools,
        cancel_event=cancel_event,
    )
    if ck.get("surface"):
        agent.surface = SessionSurface.from_snapshot(ck["surface"], log=agent.session_log)
    else:
        agent.surface = SessionSurface.replay_log(agent.session_log)
    agent.turn_no = int(ck.get("turn_no", 0))
    agent.called_tools = set(ck.get("called_tools") or [])
    agent.harness_metrics.update(ck.get("harness_metrics") or {})
    agent.llm.meter.turns = list(ck.get("meter_turns") or [])

    if force_compact and llm.transport != "cli_account":
        agent._apply_harness_compaction(force_compact=True)

    status = "done"
    try:
        if cancel_event is not None and cancel_event.is_set():
            agent.stop_reason = "cancelled"
        elif llm.transport == "cli_account":
            from t3agent.agent.backends.cli_account import CliAccountRunner

            handoff = build_run_handoff_context(run_id)
            combined_task = f"{handoff}\n\nFollow-up instruction:\n{task or 'Continue the assessment and submit the updated report.'}"
            runner = CliAccountRunner(ctx, prof, llm, mode=ck.get("mode", "agent"), options=opts, stream=stream, cancel_event=cancel_event)
            state = runner.run(combined_task)
            agent.turn_no += runner.turn_no
            agent.stop_reason = runner.stop_reason
            agent.harness_metrics.update(state.get("harness_metrics") or {})
        else:
            agent.run(task=task, resuming=True)
        if agent.stop_reason == "cancelled" or (cancel_event is not None and cancel_event.is_set() and agent.stop_reason != "submitted"):
            agent.stop_reason = "cancelled"
            status = "cancelled"
            ctx.emit("cancelled", "Run cancelled by user", turns=agent.turn_no)
    except Exception as e:
        if cancel_event is not None and cancel_event.is_set():
            agent.stop_reason = "cancelled"
            status = "cancelled"
            ctx.emit("cancelled", "Run cancelled by user", turns=agent.turn_no)
            if llm.transport != "cli_account":
                agent._save_transcript()
        else:
            ctx.manifest.notes.append(f"resume error: {type(e).__name__}: {e}")
            ctx.emit("error", f"{type(e).__name__}: {e}")
            if llm.transport != "cli_account":
                agent._save_transcript()
            status = "partial"
            agent.stop_reason = f"error:{type(e).__name__}"
    _finalize_object_cleanup(ctx)
    agent.close(status)
    if not opts.get("no_report"):
        from t3agent.report.render import render_run

        render_run(ctx.run_id)
    return ctx
