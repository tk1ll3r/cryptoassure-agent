"""Tools that only the LLM agent uses: record a finding it established, and hand in its report.

Findings from the deterministic detectors (static rules, secrets scan, dynamic tests) are harvested
from the tool results by the loop itself; record_finding is for what the agent concludes on top of
them (for example from reading code). Every recorded finding must cite evidence ids returned by
earlier tool calls; the verifier marks a finding whose ids do not exist as unsupported.
"""
from __future__ import annotations

from typing import Any

from t3agent import knowledge
from t3agent.agent.registry import obj, tool
from t3agent.core.models import Location
from t3agent.core.runs import RunContext

S = {"type": "string"}
SL = {"type": "array", "items": {"type": "string"}}


def _weakness_enum() -> list[str]:
    return sorted(knowledge.weaknesses()) + ["other"]


@tool("record_finding",
      "Record a security finding you established, citing the evidence ids (from earlier tool results) that support it. "
      "Do not re-record what a detector already reported (static rule hits, secret hits and failed dynamic tests are collected automatically); "
      "record findings you derived yourself, e.g. from reading code or correlating results. weakness is a label from the weakness table "
      "(see cwe_lookup); use 'other' with a cwe when none fits.",
      obj({"weakness": {"type": "string", "enum": _weakness_enum()}, "title": S, "description": S, "evidence_ids": SL,
           "file": S, "line": {"type": "integer"}, "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
           "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]}, "cwe": S,
           "context": {"type": "string", "enum": ["production", "test_code", "teaching_demo", "attack_demo", "vendored", "config"]}},
          ["weakness", "title", "description", "evidence_ids"]),
      read_only=True, category="agent", summarize=lambda r: f"recorded {r.get('finding_id')} {r.get('weakness')}")
def record_finding(ctx: RunContext, weakness: str, title: str, description: str, evidence_ids: list[str], file: str = "", line: int | None = None,
                   confidence: str = "medium", severity: str = "", cwe: str = "", context: str = "") -> dict[str, Any]:
    from t3agent.agent.findings import make_finding

    known_label = weakness in knowledge.weaknesses()
    f = make_finding(
        ctx,
        weakness=weakness if known_label else "other",
        title=title,
        description=description,
        target_id=ctx.manifest.target_id,
        location=Location(file=file, line=line) if file else None,
        evidence_ids=evidence_ids,
        detectors=[f"llm:{ctx.manifest.model or 'agent'}"],
        confidence=confidence,
        context=context or None,
        origin="llm",
        severity=severity or None,
        cwe_override=None if known_label else (cwe.upper() or None),
        extra={"llm_cwe": cwe.upper()} if cwe else {},
    )
    if f.cwe and not known_label:
        f.cwe.source = "llm"
    ctx.cache.setdefault("agent_findings", []).append(f)
    known = ctx.evidence.ids()
    missing = [e for e in evidence_ids if e not in known]
    return {"finding_id": f.finding_id, "weakness": f.weakness, "cwe": f.cwe.id if f.cwe else None, "severity": f.severity.value,
            "requirements": f.requirement_ids, "unknown_evidence_ids": missing}


@tool("submit_report",
      "Hand in the assessment when you are done. The release verdict itself is computed by the deterministic gate from the findings and "
      "coverage; give your recommendation and the reasoning behind it.",
      obj({"summary": S, "verdict_recommendation": {"type": "string", "enum": ["PASS", "CONDITIONAL", "FAIL"]}, "key_risks": SL,
           "coverage_notes": S, "next_steps": SL}, ["summary", "verdict_recommendation"]),
      read_only=True, category="agent", summarize=lambda r: f"report submitted ({r.get('verdict_recommendation')})")
def submit_report(ctx: RunContext, summary: str, verdict_recommendation: str, key_risks: list[str] | None = None, coverage_notes: str = "",
                  next_steps: list[str] | None = None) -> dict[str, Any]:
    rep = {"summary": summary, "verdict_recommendation": verdict_recommendation, "key_risks": key_risks or [], "coverage_notes": coverage_notes,
           "next_steps": next_steps or []}
    ctx.cache["agent_report"] = rep
    ctx.save_artifact("agent_report", rep)
    return {"status": "received", "verdict_recommendation": verdict_recommendation}
