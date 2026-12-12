"""Deterministic release gate (workflow step 10): PASS / CONDITIONAL / FAIL.

The human-approval step is a policy hook (ReleaseApprover); this build auto-approves.
"""
from __future__ import annotations

from typing import Any

from t3agent.core.models import Finding, GateVerdict
from t3agent.core.policy import Policy

DEMO_CONTEXTS = {"attack_demo", "teaching_demo", "test_code"}


def evaluate(findings: list[Finding], *, dynamic_results: list[dict[str, Any]] | None = None, coverage: dict[str, Any] | None = None, policy: Policy | None = None, options: dict[str, Any] | None = None) -> GateVerdict:
    options = options or {}
    reasons: list[str] = []
    open_f = [f for f in findings if f.status in ("open",)]
    candidates = [f for f in open_f if f.verification == "candidate" and f.extra.get("finding_kind") != "hardening"]
    confirmed_f = [f for f in open_f if f.verification == "confirmed" and f.extra.get("finding_kind") != "hardening"]
    prod = [f for f in confirmed_f if f.context not in DEMO_CONTEXTS]
    demo = [f for f in confirmed_f if f.context in DEMO_CONTEXTS]
    blocking = [f for f in prod if f.severity.value in ("critical", "high") and f.confidence in ("high", "medium") and f.grounding != "unsupported"]
    conditional: list[str] = []
    if blocking:
        reasons.append(f"{len(blocking)} unresolved high/critical findings with supporting evidence")
    med = [f for f in prod if f.severity.value == "medium" or (f.severity.value in ("critical", "high") and f not in blocking)]
    if med:
        conditional.append(f"{len(med)} medium (or low-confidence high) findings need review")
    if demo:
        n_hi = sum(1 for f in demo if f.severity.value in ("critical", "high"))
        conditional.append(f"{len(demo)} findings in demo/test code ({n_hi} high/critical) - not production paths, require human confirmation")
    errs = [r["test_id"] for r in (dynamic_results or []) if r["status"] == "ERROR"]
    if errs:
        conditional.append(f"dynamic tests errored: {', '.join(errs)}")
    if options.get("no_dynamic"):
        conditional.append("dynamic testing was explicitly skipped; this is not a full assurance result")
    for gap in (coverage or {}).get("gating_gaps", []):
        conditional.append(gap)
    if blocking:
        verdict = "FAIL"
        reasons += conditional
    elif conditional:
        verdict = "CONDITIONAL"
        reasons = conditional
    else:
        verdict = "PASS"
        reasons = ["no confirmed open findings; all executed tests passed"]
    if candidates:
        reasons.append(f"{len(candidates)} candidate finding(s) need deterministic verification before they affect the verdict")
    gv = GateVerdict(verdict=verdict, reasons=reasons, blocking_findings=[f.finding_id for f in blocking])
    if policy is not None:
        ok, who = policy.approver.approve(gv, {"findings": len(findings)})
        gv.approved, gv.approver = ok, who
    return gv
