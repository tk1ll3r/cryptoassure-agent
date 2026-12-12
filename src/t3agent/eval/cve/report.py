"""Markdown and JSON summaries of one or more benchmark result sets."""
from __future__ import annotations

import json
from typing import Any

from t3agent.eval.cve.runner import results_dir
from t3agent.eval.cve.scoring import summarize


def _mark(v: Any) -> str:
    if v is None:
        return "–"
    return "yes" if v else "no"


def write_report(labels: list[str]) -> str:
    parts: list[str] = []
    for label in labels:
        summ = summarize(label)
        d = results_dir(label)
        d.mkdir(parents=True, exist_ok=True)
        (d / "summary.json").write_text(json.dumps(summ, indent=1, default=str), encoding="utf-8")
        lines = [f"## {label}", "", "| arm | split | cases | detected | CWE ok | file only | PoC valid | false alarm on fix | median min | median tool calls |",
                 "|---|---|---|---|---|---|---|---|---|---|"]
        for key, a in summ["aggregate"].items():
            arm, split = key.split("/")
            lines.append(f"| {arm} | {split} | {a['cases']} | {a['detected']} | {a['cwe_ok']} | {a['file_only']} | {a['poc_valid']}/{a['poc_cases']} | "
                         f"{a['fp_fixed']}/{a['fixed_runs']} | {a['median_minutes']} | {a['median_tool_calls']} |")
        lines += ["", "| case | CVE | arm | split | detected | CWE ok | file only | PoC valid | false alarm on fix | findings | min | stop |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in summ["rows"]:
            lines.append(f"| {r['case']} | {r['cve']} | {r['arm']} | {r['split']} | {_mark(r.get('detected'))} | {_mark(r.get('cwe_ok'))} | "
                         f"{_mark(r.get('file_only'))} | {_mark(r.get('poc_valid')) if r.get('poc_env') else 'n/a'} | {_mark(r.get('fp_fixed'))} | "
                         f"{r.get('n_findings', '–')} | {round((r.get('elapsed_s') or 0) / 60, 1)} | {r.get('stop') or r.get('status') or ''} |")
        md = "\n".join(lines)
        (d / "summary.md").write_text(md + "\n", encoding="utf-8")
        parts.append(md)
    return "\n\n".join(parts)
