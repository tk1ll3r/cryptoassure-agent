"""Quantitative harness & multi-provider benchmark against ground truth (CryptoVault / ProductSim).

Measures:
  * Finding Recall / Precision / F1 against ground_truth.yaml / ground_truth.json
  * Grounding rate (% findings citing verified EvidenceStore records)
  * Requirement coverage %
  * Harness efficiency: turns, pruned chars, compactions, cache hit ratio, cost USD, latency
  * CR-06 secret-leakage verification on transcripts (0 raw PEM/JWT/hard-coded secrets leaked)
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import yaml

from t3agent.core.policy import _AWS_KEY_RE, _GH_TOKEN_RE, _JWT_RE, _PEM_RE, _SK_TOKEN_RE
from t3agent.targets.profile import get_target


def load_ground_truth(target_id: str) -> set[str]:
    """Load expected weakness labels for a lab/benchmark target (if available)."""
    if "secure" in target_id.lower():
        return set()
    prof = get_target(target_id)
    candidates = []
    if prof.ground_truth:
        candidates.append(prof.resolve(prof.ground_truth))
    for d in prof.source_dirs():
        for name in ("ground_truth.yaml", "ground_truth.json"):
            for cand in (d / name, d.parent / name):
                candidates.append(cand)
    for cand in dict.fromkeys(candidates):
        if not cand.exists():
            continue
        text = cand.read_text(encoding="utf-8")
        try:
            raw = json.loads(text) if cand.suffix == ".json" else yaml.safe_load(text)
        except Exception:
            return set(re.findall(r"weakness:\s*([a-z0-9_]+)", text))
        if not isinstance(raw, dict):
            continue
        if "flaws" in raw and isinstance(raw["flaws"], dict):
            return {v["weakness"] for v in raw["flaws"].values() if isinstance(v, dict) and v.get("weakness")}
        if "weaknesses" in raw:
            return {w["weakness"] if isinstance(w, dict) else str(w) for w in raw["weaknesses"]}
        if "findings" in raw:
            return {f["weakness"] for f in raw["findings"] if isinstance(f, dict) and f.get("weakness")}
        if target_id in raw and isinstance(raw[target_id], dict):
            ws = raw[target_id].get("weaknesses") or raw[target_id].get("expected_weaknesses") or []
            return {w["weakness"] if isinstance(w, dict) else str(w) for w in ws}
        if "flawed" in raw and "flawed" in target_id:
            ws = raw["flawed"].get("weaknesses") or []
            if ws:
                return {w["weakness"] if isinstance(w, dict) else str(w) for w in ws}
        expected = raw.get("expected_flaws")
        if isinstance(expected, dict) and "flawed" in expected and "flawed" in target_id:
            ws = expected["flawed"]
            return {str(w["weakness"]) for w in ws if isinstance(w, dict) and w.get("weakness")}
    return set()


def check_transcript_secret_leaks(run_dir: Path) -> int:
    """Count raw secret leaks (PEM private keys, JWTs, API tokens) in LLM-sent messages."""
    tp = run_dir / "transcript.json"
    if not tp.exists():
        return 0
    text = tp.read_text(encoding="utf-8", errors="ignore")
    leaks = 0
    for rx in (_PEM_RE, _JWT_RE, _AWS_KEY_RE, _GH_TOKEN_RE, _SK_TOKEN_RE):
        leaks += len(rx.findall(text))
    return leaks


def score_run(ctx: Any, expected_weaknesses: set[str], elapsed_s: float) -> dict[str, Any]:
    confirmed = [f for f in ctx.findings if f.status == "open" and f.verification == "confirmed"]
    candidates = [f for f in ctx.findings if f.status == "open" and f.verification == "candidate"]
    found_ws = {f.weakness for f in confirmed if f.weakness != "other"}
    tp = len(found_ws & expected_weaknesses) if expected_weaknesses else 0
    fp = len(found_ws - expected_weaknesses) if expected_weaknesses else 0
    fn = len(expected_weaknesses - found_ws) if expected_weaknesses else 0
    prec = round(tp / (tp + fp), 3) if (tp + fp) else (1.0 if not expected_weaknesses else 0.0)
    rec = round(tp / (tp + fn), 3) if (tp + fn) else (1.0 if not expected_weaknesses else 0.0)
    f1 = round(2 * prec * rec / (prec + rec), 3) if (prec + rec) else 0.0

    n_f = len(ctx.findings)
    grounded = sum(1 for f in ctx.findings if f.grounding == "supported")
    grounding_rate = round(grounded / n_f, 3) if n_f else 1.0

    cov = ctx.artifacts.get("coverage", {}).get("requirements", {})
    cov_checked = sum(1 for v in cov.values() if v.get("status") in ("PASS", "FAIL"))
    cov_rate = round(cov_checked / len(cov), 3) if cov else 0.0
    cells = (ctx.artifacts.get("hypotheses") or {}).get("coverage") or []
    cell_matrix = {
        "cells": len(cells),
        "tested": sum(1 for c in cells if c.get("status") == "tested"),
        "packs": sorted({str(c.get("pack")) for c in cells if c.get("pack")}),
        "identities": sorted({str(c.get("identity_id")) for c in cells if c.get("identity_id")}),
        "objects": sorted({str(c.get("object_id")) for c in cells if c.get("object_id")}),
    }

    usage = ctx.manifest.usage or {}
    hm = (ctx.artifacts.get("agent") or {}).get("harness_metrics") or {}
    try:
        from t3agent.targets.client import request_stats

        request_metrics = request_stats(ctx.manifest.target_id)
    except Exception:
        request_metrics = {"requests": 0, "by_status": {}, "transport_errors": 0}
    return {
        "run_id": ctx.run_id,
        "target_id": ctx.manifest.target_id,
        "mode": ctx.manifest.mode,
        "policy": ctx.policy.mode,
        "connection": usage.get("connection") or "pipeline",
        "model": usage.get("model") or "deterministic",
        "verdict": ctx.manifest.gate.verdict if ctx.manifest.gate else "ERROR",
        "findings": n_f,
        "confirmed_findings": len(confirmed),
        "candidate_findings": len(candidates),
        "requests": request_metrics["requests"],
        "requests_by_status": request_metrics["by_status"],
        "expected": len(expected_weaknesses),
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "grounding_rate": grounding_rate,
        "coverage_rate": cov_rate,
        "coverage_matrix": cell_matrix,
        "turns": usage.get("turns", 0),
        "cache_hit_ratio": usage.get("cache_hit_ratio", 0.0),
        "pruned_chars": hm.get("pruned_chars", 0),
        "compactions": hm.get("compactions", 0),
        "cost_usd": usage.get("cost_usd", 0.0),
        "elapsed_s": round(elapsed_s, 2),
        "secret_leaks": check_transcript_secret_leaks(ctx.dir),
        "evidence_valid": bool(ctx.evidence.verify()["ok"]),
    }


def run_benchmark(
    targets: list[str],
    connections: list[str],
    *,
    include_pipeline: bool = True,
    policy: str = "constrained",
    no_dynamic: bool = False,
    max_turns: int = 30,
) -> list[dict[str, Any]]:
    from t3agent.agent.loop import run_agent
    from t3agent.agent.pipeline import run_pipeline
    from t3agent.targets.client import reset_state
    from t3agent.targets.profile import get_target

    rows: list[dict[str, Any]] = []
    for tid in targets:
        expected = load_ground_truth(tid)
        # The benchmark targets are disposable owned fixtures; request state-changing probes
        # explicitly here instead of silently overriding the user's run option in run_agent.
        allow_state_change = get_target(tid).is_lab
        if include_pipeline:
            reset_state(tid)
            t0 = time.time()
            ctx = run_pipeline(tid, options={"no_dynamic": no_dynamic, "no_report": True})
            rows.append(score_run(ctx, expected, time.time() - t0))
        for conn in connections:
            reset_state(tid)
            t0 = time.time()
            ctx = run_agent(
                tid,
                mode="agent",
                options={
                    "no_dynamic": no_dynamic,
                    "no_report": True,
                    "policy": policy,
                    "coverage_advisory": True,
                    "allow_state_change": allow_state_change,
                    "llm": {"connection": conn, "max_turns": max_turns},
                },
            )
            rows.append(score_run(ctx, expected, time.time() - t0))
    return rows
