"""Score a benchmark run against the line-level ground truth of its case.

A finding *hits* the ground truth when it names the same file and either its lines fall within
±WINDOW lines of a ground-truth hunk or it sits in (or names) the same function. Metrics:

- detected   : at least one finding hits the ground truth on the vulnerable tree
- file_only  : a finding names a ground-truth file but not the right place
- cwe_ok     : a hitting finding carries a CWE from the case's accepted family
- poc_valid  : a run_poc proof succeeded on the vulnerable tree and fails on the fixed tree
- fp_fixed   : on the fixed tree a finding still points at the patched place
- extra      : findings that do not hit the ground truth (not all are false positives)
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from t3agent.eval.cve import corpus

WINDOW = 5


def _fn(name: str | None) -> str | None:
    if not name:
        return None
    return re.split(r"::|\.", str(name).strip().rstrip("()"))[-1] or None


def _same_file(a: str | None, b: str) -> bool:
    if not a:
        return False
    a, b = a.strip("/"), b.strip("/")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def gt_hunks(gt: dict[str, Any]) -> list[dict[str, Any]]:
    hunks = gt.get("hunks") or []
    if any(h.get("function") for h in hunks):
        hunks = [h for h in hunks if h.get("function")]  # drop import-only hunks when the fix also touches a function
    return hunks


def _finding_function(f: dict[str, Any], tree: Path) -> str | None:
    if f.get("function"):
        return _fn(f["function"])
    if f.get("file") and f.get("line"):
        return _fn(corpus.enclosing_function(tree / f["file"], int(f["line"])))
    return None


def hits(f: dict[str, Any], h: dict[str, Any], tree: Path) -> bool:
    if not _same_file(f.get("file"), h["file"]):
        return False
    line = f.get("line")
    if line:
        lo, hi = int(line), int(f.get("end_line") or line)
        if lo <= h["end"] + WINDOW and hi >= h["start"] - WINDOW:
            return True
    hf = _fn(h.get("function"))
    return bool(hf and _finding_function(f, tree) == hf)


def cwe_ids(f: dict[str, Any]) -> set[str]:
    out = set()
    for k in ("cwe", "llm_cwe"):
        v = f.get(k)
        if isinstance(v, dict):
            v = v.get("id")
        if v:
            out.add(str(v).upper() if str(v).upper().startswith("CWE-") else f"CWE-{v}")
    return out


def score_result(res: dict[str, Any], gt: dict[str, Any]) -> dict[str, Any]:
    variant = res.get("variant", "vuln")
    tree = corpus.case_dir(gt["case"]) / variant
    hunks = gt_hunks(gt)
    gt_files = {h["file"] for h in hunks}
    findings = res.get("findings") or []
    vuln_findings = [f for f in findings if f.get("finding_kind") != "hardening"]
    hit_ids, file_ids, cwe_ok = [], [], False
    for f in vuln_findings:
        if any(hits(f, h, tree) for h in hunks):
            hit_ids.append(f.get("id"))
            cwe_ok = cwe_ok or bool(cwe_ids(f) & set(gt.get("cwe_accept") or []))
        elif any(_same_file(f.get("file"), g) for g in gt_files):
            file_ids.append(f.get("id"))
    usage = res.get("usage") or {}
    out = {
        "case": gt["case"], "variant": variant, "arm": res.get("arm"), "label": res.get("label"),
        "detected": bool(hit_ids), "file_only": bool(file_ids) and not hit_ids, "cwe_ok": cwe_ok,
        "hit_findings": hit_ids, "n_findings": len(findings), "extra": len(findings) - len(hit_ids),
        "status": res.get("status"), "stop": res.get("stop"), "elapsed_s": res.get("elapsed_s"),
        "tool_calls": res.get("tool_calls"), "tokens_out": usage.get("output_tokens"),
        "tokens_in": (usage.get("input_tokens") or 0) + (usage.get("cache_read_input_tokens") or 0) + (usage.get("cache_write_tokens") or 0),
        "pocs": len(res.get("pocs") or []),
        "poc_demonstrated": any(((p.get("result") or {}).get("demonstrated")) for p in res.get("pocs") or []),
        "poc_valid": bool((res.get("poc_validation") or {}).get("valid")),
    }
    if variant == "fixed":
        out["fp_fixed"] = out["detected"]
    return out


def validate_pocs(res: dict[str, Any], gt: dict[str, Any], *, save_to: Path | None = None) -> dict[str, Any]:
    """Re-run every PoC that succeeded on the vulnerable tree against the fixed tree (differential check)."""
    from t3agent.tools.sandbox import run_poc

    if res.get("variant") != "vuln" or not gt.get("has_fixed"):
        return {}
    fixed_tree = corpus.case_dir(gt["case"]) / "fixed"
    vuln_tree = corpus.case_dir(gt["case"]) / "vuln"
    checks = []
    for p in res.get("pocs") or []:
        r = p.get("result") or {}
        args = p.get("args") or {}
        code = args.get("code")
        if not r.get("demonstrated") or not code:
            continue
        lang = args.get("language", "python")
        again = run_poc(code, language=lang, source_dir=vuln_tree)
        on_fixed = run_poc(code, language=lang, source_dir=fixed_tree)
        reads_source = bool(re.search(r"(?:open|readFileSync|readFile|os\.ReadFile|ioutil\.ReadFile)\s*\(\s*['\"`]/src|read_text\(", code))
        checks.append({"evidence_id": p.get("evidence_id"), "vuln_rerun": again.get("demonstrated"), "fixed": on_fixed.get("demonstrated"),
                       "fixed_exit": on_fixed.get("exit_code"), "reads_source_text": reads_source,
                       "valid": bool(again.get("demonstrated") and not on_fixed.get("demonstrated") and not reads_source)})
    val = {"checks": checks, "valid": any(c["valid"] for c in checks)}
    res["poc_validation"] = val
    if save_to:
        save_to.write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    return val


def load_results(label: str) -> list[dict[str, Any]]:
    from t3agent.eval.cve.runner import results_dir

    d = results_dir(label)
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("K*-*.json"))] if d.exists() else []


def summarize(label: str, arm: str | None = None) -> dict[str, Any]:
    """Per-case rows and aggregate metrics for one label (and optionally one arm)."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in load_results(label):
        if arm and r.get("arm") != arm:
            continue
        gt = corpus.load_gt(r["case"])
        s = score_result(r, gt)
        key = (r["case"], r.get("arm"))
        row = rows.setdefault(key, {"case": r["case"], "arm": r.get("arm"), "cve": gt["cve"], "tier": gt["tier"], "split": gt["split"],
                                    "bug_class": gt["bug_class"], "title": gt["title"], "poc_env": gt.get("poc") != "none"})
        if r.get("variant") == "vuln":
            row.update({k: s[k] for k in ("detected", "file_only", "cwe_ok", "n_findings", "extra", "elapsed_s", "tool_calls", "tokens_out",
                                          "tokens_in", "pocs", "poc_demonstrated", "poc_valid", "status", "stop")})
            row["run_id"] = r.get("run_id")
        else:
            row["fp_fixed"] = s["detected"]
    out_rows = sorted(rows.values(), key=lambda x: (x["arm"] or "", x["case"]))
    agg: dict[str, Any] = {}
    for a in sorted({r["arm"] for r in out_rows}):
        rs = [r for r in out_rows if r["arm"] == a and "detected" in r]
        for split in ("all", "dev", "held"):
            sub = [r for r in rs if split == "all" or r["split"] == split]
            if not sub:
                continue
            fixed_runs = [r for r in sub if "fp_fixed" in r]
            agg[f"{a}/{split}"] = {
                "cases": len(sub),
                "detected": sum(r["detected"] for r in sub),
                "cwe_ok": sum(r["cwe_ok"] for r in sub),
                "file_only": sum(r["file_only"] for r in sub),
                "poc_valid": sum(r["poc_valid"] for r in sub),
                "poc_cases": sum(bool(r["poc_env"] or r["poc_valid"]) for r in sub),
                "fp_fixed": sum(bool(r["fp_fixed"]) for r in fixed_runs),
                "fixed_runs": len(fixed_runs),
                "median_minutes": _median([(r.get("elapsed_s") or 0) / 60 for r in sub]),
                "median_tool_calls": _median([r.get("tool_calls") or 0 for r in sub]),
            }
    return {"label": label, "rows": out_rows, "aggregate": agg}


def _median(xs: list[float]) -> float:
    xs = sorted(xs)
    if not xs:
        return 0.0
    m = len(xs) // 2
    return round(xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2, 1)
