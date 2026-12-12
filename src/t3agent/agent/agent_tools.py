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
      "record findings you derived yourself, e.g. from reading code or proving via run_poc. Always provide exact file, line, end_line, and function. "
      "If you verified the exploit in the sandbox via run_poc (demonstrated=true), pass its evidence id in poc_evidence_id so the finding is upgraded to confirmed. "
      "Use finding_kind='hardening' for defense-in-depth / API-policy suggestions when no exploitable defect exists (and 'vulnerability' for concrete security flaws).",
      obj({"weakness": {"type": "string", "enum": _weakness_enum()}, "title": S, "description": S, "evidence_ids": SL,
           "file": S, "line": {"type": "integer"}, "end_line": {"type": "integer"}, "function": S,
           "poc_evidence_id": S,
           "finding_kind": {"type": "string", "enum": ["vulnerability", "hardening"]},
           "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
           "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]}, "cwe": S,
           "context": {"type": "string", "enum": ["production", "test_code", "teaching_demo", "attack_demo", "vendored", "config"]}},
          ["weakness", "title", "description", "evidence_ids"]),
      read_only=True, category="agent", summarize=lambda r: f"recorded {r.get('finding_id')} {r.get('weakness')}")
def record_finding(ctx: RunContext, weakness: str, title: str, description: str, evidence_ids: list[str], file: str = "", line: int | None = None,
                   end_line: int | None = None, function: str = "", poc_evidence_id: str = "", finding_kind: str = "vulnerability",
                   confidence: str = "medium", severity: str = "", cwe: str = "", context: str = "") -> dict[str, Any]:
    import json as _json
    from t3agent.agent.findings import make_finding

    ev_ids = list(dict.fromkeys([e for e in (evidence_ids or []) if e]))
    extra: dict[str, Any] = {}
    if cwe:
        extra["llm_cwe"] = cwe.upper()
    if function:
        extra["function"] = function.strip()
    kind = finding_kind if finding_kind in ("vulnerability", "hardening") else "vulnerability"
    extra["finding_kind"] = kind

    verification = "candidate"
    eff_confidence = confidence
    if poc_evidence_id:
        if poc_evidence_id not in ev_ids:
            ev_ids.append(poc_evidence_id)
        seq = poc_evidence_id.split(":")[-1]
        raw_p = ctx.dir / "raw" / f"{seq}.json"
        if raw_p.exists():
            try:
                raw_res = _json.loads(raw_p.read_text(encoding="utf-8"))
                if isinstance(raw_res, dict) and raw_res.get("demonstrated") is True:
                    extra["poc"] = {
                        "evidence_id": poc_evidence_id,
                        "language": raw_res.get("language", "python"),
                        "duration_s": raw_res.get("duration_s"),
                        "stdout": str(raw_res.get("stdout") or "")[:1200],
                        "code_sha256": raw_res.get("code_sha256"),
                    }
                    if kind == "vulnerability":
                        verification = "confirmed"
                        eff_confidence = "high"
            except Exception:
                pass

    known_label = weakness in knowledge.weaknesses()
    loc = Location(file=file, line=line, end_line=end_line, symbol=function.strip() or None) if file else None
    f = make_finding(
        ctx,
        weakness=weakness if known_label else "other",
        title=title,
        description=description,
        target_id=ctx.manifest.target_id,
        location=loc,
        evidence_ids=ev_ids,
        detectors=[f"llm:{ctx.manifest.model or 'agent'}"],
        confidence=eff_confidence,
        context=context or None,
        origin="llm",
        verification=verification,
        severity=severity or ("low" if kind == "hardening" else None),
        cwe_override=None if known_label else (cwe.upper() or None),
        extra=extra,
    )
    if f.cwe and not known_label:
        f.cwe.source = "llm"
    ctx.cache.setdefault("agent_findings", []).append(f)
    known = ctx.evidence.ids()
    missing = [e for e in ev_ids if e not in known]
    return {"finding_id": f.finding_id, "weakness": f.weakness, "cwe": f.cwe.id if f.cwe else None, "severity": f.severity.value,
            "verification": f.verification, "finding_kind": kind, "poc_verified": bool(extra.get("poc")),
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
