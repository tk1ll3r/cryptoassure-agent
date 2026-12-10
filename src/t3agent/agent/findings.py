"""Turn tool outputs (static hits, secret hits, dynamic test issues) into Finding objects with a
rule-based CWE (weakness table -> most specific CWE) and requirement links."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from t3agent import knowledge
from t3agent.core.models import CWERef, Finding, Location, Remediation, Severity
from t3agent.core.runs import RunContext
from t3agent.knowledge import cwe_catalog

DEMO_CONTEXTS = {"attack_demo", "teaching_demo", "test_code"}


def cwe_ref(weakness: str, source: str = "rule", override: str | None = None) -> CWERef | None:
    w = knowledge.weakness(weakness)
    cid = override or w.get("cwe")
    if not cid:
        return None
    meta = cwe_catalog.get(cid) or {}
    alt = [a for a in w.get("alt", []) if a != cid]
    rationale = f"weakness '{weakness}' ({w.get('name')}) maps to {cid} as the most specific mapping-friendly CWE"
    if alt:
        rationale += f"; parents/siblings considered: {', '.join(alt)}"
    return CWERef(id=cid, name=meta.get("name"), usage=meta.get("usage"), rationale=rationale, source=source)


def make_finding(
    ctx: RunContext,
    *,
    weakness: str,
    title: str,
    target_id: str,
    evidence_ids: list[str],
    detectors: list[str],
    description: str = "",
    location: Location | None = None,
    confidence: str = "medium",
    context: str | None = None,
    origin: str = "deterministic",
    severity: str | None = None,
    track: str | None = None,
    extra: dict[str, Any] | None = None,
    cwe_override: str | None = None,
) -> Finding:
    w = knowledge.weakness(weakness)
    rem_id = w.get("remediation")
    rem = knowledge.remediations().get(rem_id or "", {})
    return Finding(
        finding_id=ctx.new_finding_id(),
        run_id=ctx.run_id,
        track=track or w.get("track", "B"),
        title=title,
        weakness=weakness,
        description=description,
        target_id=target_id,
        location=location,
        cwe=cwe_ref(weakness, override=cwe_override),
        severity=Severity(severity or w.get("severity", "medium")),
        confidence=confidence if confidence in ("high", "medium", "low") else "medium",
        evidence_ids=list(dict.fromkeys(evidence_ids)),
        detectors=list(dict.fromkeys(detectors)),
        context=context,
        requirement_ids=list(w.get("req", [])),
        remediation=Remediation(remediation_id=rem_id, title=rem.get("title")) if rem_id else None,
        origin=origin,
        extra=extra or {},
    )


def _rel(ctx: RunContext, path: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(ctx.settings.root.parent))
    except ValueError:
        return path


def from_static(ctx: RunContext, target_id: str, hit: dict[str, Any], evidence_id: str) -> Finding:
    w = knowledge.weakness(hit["weakness"] or "")
    loc = Location(file=hit["file"], line=hit["line"], end_line=hit.get("end_line"), snippet=hit.get("snippet"))
    return make_finding(
        ctx,
        weakness=hit["weakness"] or "unknown",
        title=f"{w.get('name', hit['weakness'])} ({Path(hit['file']).name}:{hit['line']})",
        description=hit.get("message") or "",
        target_id=target_id,
        location=loc,
        evidence_ids=[evidence_id],
        detectors=[hit["rule_id"]],
        confidence=hit.get("confidence", "medium"),
        context=hit.get("context"),
        track=hit.get("track"),
        extra={"rule_cwe": hit.get("cwe")},
    )


def from_secret(ctx: RunContext, target_id: str, hit: dict[str, Any], evidence_id: str) -> Finding:
    w = knowledge.weakness(hit["weakness"])
    return make_finding(
        ctx,
        weakness=hit["weakness"],
        title=f"{w.get('name', hit['weakness'])} ({Path(hit['file']).name}:{hit['line']})",
        description=hit.get("message", ""),
        target_id=target_id,
        location=Location(file=hit["file"], line=hit["line"]),
        evidence_ids=[evidence_id],
        detectors=[hit["rule_id"]],
        confidence=hit.get("confidence", "medium"),
        context=hit.get("context"),
        extra={"secret_meta": hit.get("detail", {})},
    )


def from_dynamic(ctx: RunContext, target_id: str, test: dict[str, Any], issue: dict[str, Any]) -> Finding:
    w = knowledge.weakness(issue["weakness"])
    prof_url = None
    try:
        from t3agent.targets.profile import get_target

        p = get_target(target_id)
        prof_url = p.service.base_url if p.service else None
        if test["test_id"] == "DT-TLS-CERT" and p.service and p.service.tls:
            prof_url = f"tls://{p.service.tls.host}:{p.service.tls.port}"
    except Exception:
        pass
    sampler = (test.get("observations") or {}).get("sampler")
    if sampler and prof_url:
        path = sampler["path"] if sampler["path"].startswith("http") else prof_url.rstrip("/") + sampler["path"]
        prof_url = f"{sampler['method']} {path} #{sampler['id']}"
    return make_finding(
        ctx,
        weakness=issue["weakness"],
        title=f"{w.get('name', issue['weakness'])} [{test['test_id']}]",
        description=issue["summary"],
        target_id=target_id,
        location=Location(file=prof_url or target_id) if prof_url else None,
        evidence_ids=[test["evidence_id"]],
        detectors=[test["test_id"]],
        confidence="high",
        extra={"dynamic": {"test_id": test["test_id"], "summary": issue["summary"], **({"examples_hex": issue["examples_hex"]} if issue.get("examples_hex") else {}),
                           **({"sampler": sampler} if sampler else {})}},
    )
