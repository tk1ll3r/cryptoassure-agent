"""Evidence verifier / fusion (workflow step 8).

* deduplicate identical (weakness, location) findings
* fold "consequence" findings into their root cause (e.g. expired JWT accepted <- verification off)
* attach dynamic confirmations to the static findings of the same weakness (static+dynamic = high)
* flag contradictions (static claim but the decisive dynamic test passed)
* grounding: every finding must cite evidence ids that exist in the evidence store
Confidence is derived from evidence quality, never from LLM self-assessment.
In this unconstrained build the verifier labels findings; it does not block anything.
"""
from __future__ import annotations

from typing import Any

from t3agent import knowledge
from t3agent.core.models import CONFIDENCE_RANK, Finding
from t3agent.core.runs import RunContext

# dynamic tests that decide each weakness (a PASS here contradicts a static claim)
DECISIVE_TESTS = {
    "counter_reset": ["DT-NONCE-RESTART"],
    "static_iv": ["DT-NONCE-UNIQ"],
    "nonce_reuse": ["DT-NONCE-UNIQ", "DT-NONCE-RESTART", "DT-NONCE-CONCURRENT"],
    "fork_clone": ["DT-NONCE-CONCURRENT"],
    "ecdsa_nonce_reuse": ["DT-ECDSA-NONCE"],
    "jwt_no_verify": ["DT-JWT-UNSIGNED"],
    "expired_key_use": ["DT-KEY-EXPIRED-USE"],
    "ecb_mode": ["DT-FIELD-ECB"],
    "truncated_output": ["DT-SESSION-ENTROPY"],
    "timestamp_seed": ["DT-SESSION-PREDICT"],
    "key_in_logs": ["DT-LOG-SECRETS"],
}


# words that name each kind of sampled value in source code (matched after removing _ and -)
MATERIAL_WORDS = {
    "session": ["session", "sessid", "sid"], "csrf": ["csrf", "xsrf"], "reset_token": ["reset", "recovery"], "api_key": ["apikey", "apitoken"],
    "otp": ["otp", "totp", "hotp", "verificationcode"], "nonce": ["nonce"], "iv": ["iv", "nonce"], "salt": ["salt"],
}
GENERIC_WORDS = {"token", "key", "value", "data", "id", "code", "secret", "random"}


def _norm(t: str) -> str:
    return "".join(ch for ch in t.lower() if ch.isalnum())


def affinity_words(sampler: dict[str, Any]) -> list[str]:
    words = list(MATERIAL_WORDS.get(sampler.get("material_type", ""), []))
    for part in sampler.get("id", "").replace("_", "-").split("-"):
        if len(part) >= 3 and part.lower() not in GENERIC_WORDS:
            words.append(_norm(part))
    return list(dict.fromkeys(words))


def code_context(f: Finding, before: int = 25) -> str:
    """The flagged line plus the nearest enclosing definition above it, normalized."""
    if not f.location or not f.location.line:
        return ""
    try:
        from pathlib import Path

        lines = Path(f.location.file).read_text(errors="replace").splitlines()
    except OSError:
        return _norm(f.location.snippet or "")
    i = f.location.line - 1
    window = [lines[i]] if 0 <= i < len(lines) else []
    for j in range(i - 1, max(-1, i - before), -1):
        ln = lines[j].strip()
        if ln.startswith(("def ", "async def ", "class ", "function ", "func ")) or (ln.endswith("{") and "(" in ln):
            window.append(ln)
            break
    return _norm(" ".join(window))


def matches_sampler(f: Finding, sampler: dict[str, Any]) -> bool:
    ctx = code_context(f)
    return bool(ctx) and any(w in ctx for w in affinity_words(sampler))


def _lower(conf: str) -> str:
    return {"high": "medium", "medium": "low", "low": "low"}[conf]


def fuse(ctx: RunContext, findings: list[Finding], dynamic_results: list[dict[str, Any]] | None = None) -> tuple[list[Finding], dict[str, Any]]:
    report: dict[str, Any] = {"input": len(findings), "deduplicated": 0, "consequences_merged": [], "dynamic_confirmations": [], "contradictions": [], "unsupported": []}
    # 1. dedupe
    by_key: dict[tuple, Finding] = {}
    for f in findings:
        k = (f.target_id, *f.key())
        if k in by_key:
            g = by_key[k]
            g.evidence_ids = list(dict.fromkeys(g.evidence_ids + f.evidence_ids))
            g.detectors = list(dict.fromkeys(g.detectors + f.detectors))
            if g.verification == "candidate" and f.verification == "confirmed":
                g.verification = "confirmed"
            report["deduplicated"] += 1
        else:
            by_key[k] = f
    fs = list(by_key.values())

    # 2. consequences -> root cause
    ws = knowledge.weaknesses()
    keep: list[Finding] = []
    for f in fs:
        roots = ws.get(f.weakness, {}).get("consequence_of", [])
        parents = [g for g in fs if g is not f and g.weakness in roots and g.target_id == f.target_id]
        if parents:
            for g in parents:
                g.evidence_ids = list(dict.fromkeys(g.evidence_ids + f.evidence_ids))
                g.detectors = list(dict.fromkeys(g.detectors + f.detectors))
                g.extra.setdefault("consequences", []).append({"weakness": f.weakness, "title": f.title, "description": f.description})
            report["consequences_merged"].append({"finding": f.title, "into": [g.finding_id for g in parents]})
        else:
            keep.append(f)
    fs = keep

    # 3. dynamic confirmations
    keep = []
    for f in fs:
        is_dynamic = bool(f.extra.get("dynamic")) and not (f.location and f.location.line)
        if is_dynamic:
            statics = [g for g in fs if g is not f and g.weakness == f.weakness and g.target_id == f.target_id and g.location and g.location.line]
            sampler = f.extra["dynamic"].get("sampler")
            if sampler:
                # a sampled value is attributed to code only where that code names the value (new_csrf_token, api_key = ...);
                # otherwise the dynamic finding stays on its own, with the likely code locations as hints
                statics = [g for g in statics if matches_sampler(g, sampler)]
                if not statics:
                    hints = [g for g in fs if g is not f and g.target_id == f.target_id and g.location and g.location.line and matches_sampler(g, sampler)]
                    if hints:
                        f.extra["likely_code"] = [{"finding_id": g.finding_id, "location": g.location.short(), "weakness": g.weakness} for g in hints]
                        for g in hints:
                            g.extra.setdefault("related_dynamic", []).append({"finding_id": f.finding_id, "test_id": f.extra["dynamic"]["test_id"], "weakness": f.weakness})
            if statics:
                for g in statics:
                    g.evidence_ids = list(dict.fromkeys(g.evidence_ids + f.evidence_ids))
                    g.detectors = list(dict.fromkeys(g.detectors + f.detectors))
                    g.extra.setdefault("confirmed_by", []).append(f.extra["dynamic"])
                    g.confidence = "high"
                report["dynamic_confirmations"].append({"test": f.detectors, "weakness": f.weakness, "static_findings": [g.finding_id for g in statics]})
                continue
        keep.append(f)
    fs = keep

    # 4. contradictions
    status = {r["test_id"]: r for r in (dynamic_results or [])}
    for f in fs:
        if f.extra.get("dynamic"):
            continue
        for t in DECISIVE_TESTS.get(f.weakness, []):
            r = status.get(t)
            if r and r["status"] == "PASS" and f.context not in ("attack_demo", "teaching_demo", "test_code"):
                f.extra.setdefault("contradictions", []).append(f"{t} passed ({r['summary']})")
                f.confidence = _lower(f.confidence)
                report["contradictions"].append({"finding": f.finding_id, "test": t, "test_evidence": r.get("evidence_id")})

    # 5. grounding
    known = ctx.evidence.ids()
    for f in fs:
        missing = [e for e in f.evidence_ids if e not in known]
        if not f.evidence_ids or missing:
            f.grounding = "unsupported"
            report["unsupported"].append({"finding": f.finding_id, "missing_evidence": missing})
            if f.confidence != "low":
                f.confidence = "low"
        else:
            f.grounding = "supported"

    fs.sort(key=lambda f: (-{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[f.severity.value], -CONFIDENCE_RANK[f.confidence], f.title))
    report["output"] = len(fs)
    return fs, report
