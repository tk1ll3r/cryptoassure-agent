"""Agent harness steering, doom-loop prevention, coverage advisory, and retry policy.

Improves recall, tool discipline, and cost efficiency across every provider (especially DeepSeek,
OpenAI, Gemini, and local models) without changing deterministic gate semantics.
"""
from __future__ import annotations

import json
import random
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

from t3agent.agent.protocol import LlmError, RateLimitError

T = TypeVar("T")


def feature_enabled(name: str, *, options: dict[str, Any] | None = None, default: bool = True) -> bool:
    """Resolve harness feature flags from run options or configs/agent.yaml `features`."""
    feats: dict[str, Any] = {}
    try:
        from t3agent.core.config import get_settings

        raw_f = (get_settings().raw or {}).get("features")
        if isinstance(raw_f, dict):
            feats.update(raw_f)
    except Exception:
        pass
    if options and isinstance(options.get("features"), dict):
        feats.update(options["features"])
    if name in feats:
        return bool(feats[name])
    if f"no_{name}" in feats and feats[f"no_{name}"]:
        return False
    return default


def excluded_tools_for_features(options: dict[str, Any] | None = None) -> list[str]:
    excl: list[str] = []
    if not feature_enabled("hotspots", options=options, default=True):
        excl += ["crypto_hotspots", "read_symbol"]
    if not feature_enabled("run_poc", options=options, default=True):
        excl += ["run_poc"]
    return excl


class BudgetAdvisor:
    """Emit concise, non-spammy tool-budget reminders at 75% and 90% of max_tool_calls."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._warned_75 = False
        self._warned_90 = False

    def check(self, guard: Any) -> str | None:
        if not self.enabled or guard is None:
            return None
        cap = int(getattr(guard, "max_tool_calls", 0) or 0)
        used = int(getattr(guard, "_calls", 0) or 0)
        if cap <= 0 or used <= 0:
            return None
        rem = max(0, cap - used)
        ratio = used / cap
        if ratio >= 0.90 and not self._warned_90:
            self._warned_90 = True
            self._warned_75 = True
            return (
                f"Harness budget notice: {rem}/{cap} tool calls remaining. "
                "Stop exploratory reads now, call record_finding for every established weakness (with exact file, line, function), and call submit_report."
            )
        if ratio >= 0.75 and not self._warned_75:
            self._warned_75 = True
            return (
                f"Harness budget notice: {rem}/{cap} tool calls remaining. "
                "Prioritize PoC verification (run_poc) for your strongest suspects, then call record_finding and submit_report."
            )
        return None


class DoomLoopDetector:
    """Detects identical repeated tool calls or consecutive invalid-argument loops."""

    def __init__(self, max_identical: int = 2, window: int = 8) -> None:
        self.max_identical = max_identical
        self.recent: deque[tuple[str, str]] = deque(maxlen=window)
        self.triggers = 0

    def observe(self, tool_name: str, args: dict[str, Any]) -> str | None:
        sig = (tool_name, json.dumps(args or {}, sort_keys=True, ensure_ascii=False, default=str))
        count = sum(1 for x in self.recent if x == sig)
        self.recent.append(sig)
        if count >= self.max_identical:
            self.triggers += 1
            return (
                f"Harness notice: you already called '{tool_name}' with identical arguments {count + 1} times. "
                "Reuse the previous evidence_id (or call read_evidence) instead of repeating the same call, and advance to the next unchecked step."
            )
        return None


class CoverageGateAdvisor:
    """One-time completeness check before accepting submit_report on an authorized target.

    If the target exposes an interface (source, SBOM, live service, telemetry) that was neither
    checked nor explained in coverage_notes, returns a concise reminder once so the agent closes
    the gap before finishing.
    """

    def __init__(self, prof: Any, *, mode: str = "agent", options: dict[str, Any] | None = None, enabled: bool = True) -> None:
        self.prof = prof
        self.mode = mode
        self.options = options or {}
        self.enabled = enabled and mode != "llm-only"
        self.reminded = False

    def missing_interfaces(self, called_tools: set[str]) -> list[str]:
        if not self.enabled or self.prof is None:
            return []
        missing: list[str] = []
        if self.prof.source and not self.options.get("no_static"):
            if "run_static_scan" not in called_tools:
                missing.append("static analysis (`run_static_scan`)")
            if "scan_secrets" not in called_tools:
                missing.append("secret scanning (`scan_secrets`)")
        if self.prof.sbom and "collect_sbom" not in called_tools:
            missing.append("SBOM inventory (`collect_sbom`)")
        if self.prof.service and not self.options.get("no_dynamic"):
            if "crawl_target" not in called_tools:
                missing.append(f"surface discovery (`crawl_target` against {self.prof.service.base_url})")
            if "generate_hypotheses" not in called_tools:
                missing.append("hypothesis planning (`generate_hypotheses`)")
            if "run_dynamic_suite" not in called_tools:
                missing.append(f"dynamic crypto tests (`run_dynamic_suite` against {self.prof.service.base_url})")
        if self.prof.telemetry and "inspect_telemetry" not in called_tools:
            missing.append("telemetry threat hunting (`inspect_telemetry`)")
        return missing

    def check_before_submit(self, called_tools: set[str], coverage_notes: str = "", *, agent_findings: list[Any] | None = None, has_run_poc: bool = False) -> str | None:
        if not self.enabled or self.reminded:
            return None
        missing = self.missing_interfaces(called_tools)
        notes_low = (coverage_notes or "").lower()
        unexplained = [m for m in missing if m.split("(")[0].strip().lower() not in notes_low]
        if unexplained:
            self.reminded = True
            return (
                "Harness coverage advisory (one-time check): this target exposes unchecked interface(s): "
                + "; ".join(unexplained)
                + ". Run these tools now (or explain clearly in coverage_notes why they cannot run) and then call submit_report again."
            )
        # One-time PoC falsification reminder on source-only targets when the agent recorded
        # high/critical/medium LLM vulnerability findings without running any sandbox PoC.
        if (
            has_run_poc
            and self.prof is not None
            and self.prof.source
            and not self.prof.service
            and "run_poc" not in called_tools
            and feature_enabled("verify_advisory", options=self.options, default=True)
            and "sandbox" not in notes_low
            and "poc" not in notes_low
        ):
            vuln_f = [
                f for f in (agent_findings or [])
                if (getattr(f, "extra", None) or {}).get("finding_kind") != "hardening"
                and getattr(getattr(f, "severity", None), "value", "medium") in ("critical", "high", "medium")
            ]
            if vuln_f:
                try:
                    from t3agent.tools.sandbox import docker_available

                    if docker_available():
                        self.reminded = True
                        return (
                            f"Harness PoC verification advisory (one-time check): you recorded {len(vuln_f)} vulnerability finding(s) "
                            "without testing them in the sandbox. Run a minimal falsification PoC with `run_poc` (exit 0 only if the exploit triggers) "
                            "for your strongest finding — or explain in coverage_notes why a sandbox PoC is not feasible (e.g. missing native build deps) — then call submit_report again."
                        )
                except Exception:
                    pass
        return None


@dataclass
class RetryPolicy:
    """Exponential backoff + jitter for transient LLM/network/429 errors."""

    max_retries: int = 3
    base_delay_s: float = 1.5
    max_delay_s: float = 30.0
    sleep_fn: Callable[[float], None] = field(default=time.sleep)

    def run(self, fn: Callable[[], T], *, on_retry: Callable[[int, float, Exception], None] | None = None) -> T:
        attempt = 0
        while True:
            try:
                return fn()
            except LlmError as e:
                if not e.retryable or attempt >= self.max_retries:
                    raise
                attempt += 1
                delay = getattr(e, "retry_after_s", None)
                if delay is None or delay <= 0:
                    delay = min(self.max_delay_s, self.base_delay_s * (2 ** (attempt - 1)) * (0.8 + 0.4 * random.random()))
                else:
                    delay = min(self.max_delay_s, float(delay))
                if on_retry:
                    on_retry(attempt, delay, e)
                self.sleep_fn(delay)
