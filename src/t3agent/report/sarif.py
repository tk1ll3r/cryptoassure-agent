"""SARIF 2.1.0 export of a run, for code-scanning dashboards (GitHub / GitLab / Azure DevOps) and
for handing results to the product team.

* one rule per weakness label (stable id `t3/<weakness>`), tagged with its CWE and a
  `security-severity` score so GitHub ranks it;
* results with a source location point into the product repository (uriBaseId SRCROOT);
  dynamic-only results carry the endpoint as a logical location and, when the verifier found
  the code that probably produces the value, that code as a related location;
* partialFingerprints make a finding trackable across runs (used by `t3 retest` too).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from t3agent import __version__, knowledge
from t3agent.core.config import get_settings
from t3agent.core.runs import load_run

SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
PRECISION = {"high": "high", "medium": "medium", "low": "low"}


def fingerprint(f: dict[str, Any]) -> str:
    """Location-independent of line numbers: weakness + file (or endpoint) + detectors' first rule/test."""
    loc = f.get("location") or {}
    first = sorted(f.get("detectors") or [""])[0]
    return hashlib.sha256(f"{f['weakness']}|{loc.get('file', '')}|{first}".encode()).hexdigest()[:32]


def _source_roots(target_id: str) -> list[Path]:
    try:
        from t3agent.targets.profile import get_target

        return [d.resolve() for d in get_target(target_id).source_dirs()]
    except Exception:
        return []


def _rel(file: str, roots: list[Path]) -> tuple[str, str | None]:
    p = Path(file)
    for i, r in enumerate(roots):
        try:
            return p.resolve().relative_to(r).as_posix(), f"SRCROOT{i}" if i else "SRCROOT"
        except (ValueError, OSError):
            continue
    return p.as_uri() if p.is_absolute() else file, None


def _phys(file: str, line: int | None, roots: list[Path], snippet: str | None = None) -> dict[str, Any]:
    uri, base = _rel(file, roots)
    art: dict[str, Any] = {"uri": uri}
    if base:
        art["uriBaseId"] = base
    pl: dict[str, Any] = {"artifactLocation": art}
    if line:
        pl["region"] = {"startLine": int(line), **({"snippet": {"text": snippet}} if snippet else {})}
    return {"physicalLocation": pl}


def _split_loc(s: str) -> tuple[str, int | None]:
    file, _, line = s.rpartition(":")
    return (file, int(line)) if file and line.isdigit() else (s, None)


def build_sarif(run_id: str) -> dict[str, Any]:
    r = load_run(run_id)
    m = r["manifest"]
    roots = _source_roots(m["target_id"])
    ws = knowledge.weaknesses()
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in r["findings"]:
        if f.get("status") not in (None, "open"):
            continue
        if f.get("verification", "confirmed") != "confirmed":
            continue
        w = f["weakness"]
        rid = f"t3/{w}"
        if rid not in rules:
            meta = ws.get(w, {})
            cwe = (f.get("cwe") or {}).get("id")
            tags = ["security", "crypto"] + ([cwe, f"external/cwe/{cwe.lower()}"] if cwe else [])
            rules[rid] = {
                "id": rid,
                "name": "".join(x.capitalize() for x in w.split("_")),
                "shortDescription": {"text": meta.get("name", w)},
                "fullDescription": {"text": (f.get("cwe") or {}).get("name") or meta.get("name", w)},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html" if cwe else None,
                "help": {"text": (f.get("remediation") or {}).get("summary") or meta.get("name", w)},
                "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[f["severity"]], "precision": PRECISION.get(f["confidence"], "medium"),
                               "problem.severity": LEVEL[f["severity"]]},
            }
            rules[rid] = {k: v for k, v in rules[rid].items() if v is not None}
        loc = f.get("location") or {}
        res: dict[str, Any] = {
            "ruleId": rid,
            "level": LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}. {f.get('description') or ''}".strip()},
            "partialFingerprints": {"t3FindingHash/v1": fingerprint(f)},
            "properties": {"t3_finding_id": f["finding_id"], "severity": f["severity"], "confidence": f["confidence"], "context": f.get("context") or "production",
                           "detectors": f.get("detectors", []), "evidence_ids": f.get("evidence_ids", []), "requirements": f.get("requirement_ids", []),
                           "security-severity": SECURITY_SEVERITY[f["severity"]], "cves": [c["cve_id"] for c in f.get("cves", [])]},
        }
        if loc.get("line"):
            res["locations"] = [_phys(loc["file"], loc["line"], roots, loc.get("snippet"))]
        else:
            res["locations"] = [{"logicalLocations": [{"name": loc.get("file") or m["target_id"], "kind": "resource"}]}] if loc else []
            hints = [_split_loc(h["location"]) + (h["weakness"],) for h in f.get("extra", {}).get("likely_code", [])]
            if hints:
                # GitHub shows only results anchored in the repository: anchor at the likely producing code
                res["locations"] = [{**_phys(hints[0][0], hints[0][1], roots), "logicalLocations": [{"name": loc.get("file"), "kind": "resource"}]}]
                res["relatedLocations"] = [{"id": i + 1, **_phys(file, line, roots), "message": {"text": f"likely producer of the value ({w_})"}}
                                           for i, (file, line, w_) in enumerate(hints)]
        results.append(res)
    rule_list = list(rules.values())
    index = {r_["id"]: i for i, r_ in enumerate(rule_list)}
    for res in results:
        res["ruleIndex"] = index[res["ruleId"]]
    base_ids = {("SRCROOT" if i == 0 else f"SRCROOT{i}"): {"uri": root.as_uri() + "/"} for i, root in enumerate(roots)}
    gate = m.get("gate") or {}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "t3agent", "version": __version__, "informationUri": "https://example.invalid/t3agent", "rules": rule_list}},
            "automationDetails": {"id": f"t3agent/{m['target_id']}/{run_id}"},
            **({"originalUriBaseIds": base_ids} if base_ids else {}),
            "invocations": [{"executionSuccessful": m.get("status") == "done", "startTimeUtc": m.get("created_at"), "endTimeUtc": m.get("finished_at"),
                             "properties": {"gate": gate.get("verdict"), "gate_reasons": gate.get("reasons", []), "environment": (m.get("target_info") or {}).get("environment")}}],
            "results": results,
        }],
    }


def write_sarif(run_id: str, out_dir: Path | None = None) -> Path:
    out_dir = out_dir or get_settings().reports_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / f"{run_id}.sarif"
    p.write_text(json.dumps(build_sarif(run_id), indent=1, ensure_ascii=False), encoding="utf-8")
    return p
