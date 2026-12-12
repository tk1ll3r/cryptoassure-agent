"""Render a run into Markdown + HTML reports (reports/<run_id>.{md,html})."""
from __future__ import annotations

from collections import Counter

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from t3agent import knowledge
from t3agent.core.config import get_settings
from t3agent.core.evidence import EvidenceStore
from t3agent.core.runs import load_run

TEMPLATES = Path(__file__).parent / "templates"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _ctx(run_id: str) -> dict[str, Any]:
    s = get_settings()
    r = load_run(run_id, s)
    ev = {e["evidence_id"]: e for e in r["evidence"]}
    chain = EvidenceStore(r["dir"], run_id).verify()
    sev: dict[str, int] = {k: 0 for k in SEV_ORDER}
    confirmed_f = [f for f in r["findings"] if f.get("verification", "confirmed") == "confirmed"]
    candidate_f = [f for f in r["findings"] if f.get("verification", "confirmed") == "candidate"]
    for f in confirmed_f:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    rems = knowledge.remediations()
    for f in r["findings"]:
        rid = (f.get("remediation") or {}).get("remediation_id")
        f["_rem"] = rems.get(rid or "", {})
        f["_ev"] = [ev.get(e, {"evidence_id": e, "summary": "(missing)"}) for e in f["evidence_ids"]]
        loc = f.get("location") or {}
        file = loc.get("file") or ""
        try:
            file = str(Path(file).resolve().relative_to(s.root.parent))
        except (ValueError, OSError):
            pass
        f["_loc"] = f"{file}:{loc['line']}" if loc.get("line") else file
    dyn = (r.get("dynamic") or {}).get("results", [])
    ti = r["manifest"].get("target_info") or {}
    req = (r.get("dynamic") or {}).get("requests") or ti.get("requests") or {}
    return {
        "ti": ti,
        "eng": ti.get("engagement") or {},
        "dyn_level": (r.get("dynamic") or {}).get("level"),
        "requests": req,
        "dyn_run": [t for t in dyn if t["status"] != "SKIP"],
        "dyn_skip": [t for t in dyn if t["status"] == "SKIP"],
        "gaps": (r.get("coverage") or {}).get("gating_gaps", []),
        "run": r,
        "m": r["manifest"],
        "gate": r["manifest"].get("gate") or {},
        "findings": r["findings"],
        "confirmed_findings": confirmed_f,
        "candidate_findings": candidate_f,
        "n_confirmed": len(confirmed_f),
        "n_candidates": len(candidate_f),
        "sev": sev,
        "dynamic": dyn,
        "sbom": r.get("sbom"),
        "coverage": (r.get("coverage") or {}).get("requirements", {}),
        "chain": chain,
        "policy_mode": r["manifest"].get("policy_mode"),
        "n_evidence": len(r["evidence"]),
        "vulnintel": r.get("vulnintel"),
        "hunt": r.get("hunt"),
        "retest": r.get("retest"),
        "agent": r.get("agent"),
        "agent_tools": sorted(Counter((r.get("agent") or {}).get("tool_calls", [])).items(), key=lambda kv: -kv[1]),
    }


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["mdcell"] = lambda v: str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
    root = str(get_settings().root.parent) + "/"
    env.filters["rel"] = lambda v: str(v or "").replace(root, "")
    return env


def render_run(run_id: str) -> dict[str, Path]:
    s = get_settings()
    out_dir = s.reports_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    c = _ctx(run_id)
    env = _env()
    md = env.get_template("report.md.j2").render(**c)
    html = env.get_template("report.html.j2").render(**c)
    pm, ph = out_dir / f"{run_id}.md", out_dir / f"{run_id}.html"
    pm.write_text(md, encoding="utf-8")
    ph.write_text(html, encoding="utf-8")
    from t3agent.report.sarif import write_sarif

    return {"md": pm, "html": ph, "sarif": write_sarif(run_id, out_dir)}
