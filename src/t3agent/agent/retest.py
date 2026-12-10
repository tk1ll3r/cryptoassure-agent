"""Re-test the open findings of an earlier run after the product team changed the code / config.

The re-test runs static analysis again (cheap, whole tree) and only the dynamic tests that
produced or confirmed an open finding, with the original run's level and state-change setting.
Each earlier finding is then marked:
  fixed       - no matching finding any more (and its decisive test, if any, now passes)
  still_open  - the same weakness is still found at the same place
  new         - a finding the earlier run did not have
Matching: dynamic-only findings by (weakness, test id); source findings by (weakness, file
relative to the source root), nearest line first, so a fix that moves code does not look like
"fixed + new".
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from t3agent.core.runs import RunContext, load_run


def _rel(file: str, target_id: str) -> str:
    try:
        from t3agent.targets.profile import get_target

        for root in get_target(target_id).source_dirs():
            try:
                return Path(file).resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
    except Exception:
        pass
    return Path(file).name


def _key(f: dict[str, Any], target_id: str) -> tuple[str, str]:
    loc = f.get("location") or {}
    if loc.get("line"):
        return f["weakness"], _rel(loc["file"], target_id)
    tests = sorted(d for d in f.get("detectors", []) if d.startswith("DT-"))
    return f["weakness"], "dyn:" + (tests[0] if tests else loc.get("file", ""))


def compare(old: list[dict[str, Any]], old_target: str, new: list[dict[str, Any]], new_target: str, dynamic: dict[str, dict[str, Any]]) -> dict[str, Any]:
    pool: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in new:
        pool.setdefault(_key(f, new_target), []).append(f)
    rows, matched_new = [], set()
    for f in old:
        if f.get("status") not in (None, "open"):
            continue
        cands = [g for g in pool.get(_key(f, old_target), []) if g["finding_id"] not in matched_new]
        line = (f.get("location") or {}).get("line") or 0
        cands.sort(key=lambda g: abs(((g.get("location") or {}).get("line") or 0) - line))
        tests = [d for d in f.get("detectors", []) if d.startswith("DT-")]
        test_status = {t: (dynamic.get(t) or {}).get("status", "NOT_RUN") for t in tests}
        if cands:
            g = cands[0]
            matched_new.add(g["finding_id"])
            rows.append({"status": "still_open", "old": _brief(f), "new": _brief(g), "tests": test_status})
        else:
            unsure = [t for t, st in test_status.items() if st not in ("PASS", "INFO")]
            rows.append({"status": "fixed" if not unsure else "not_reproduced", "old": _brief(f), "tests": test_status,
                         **({"note": f"tests not passing now: {', '.join(unsure)}"} if unsure else {})})
    for g in new:
        if g["finding_id"] not in matched_new:
            rows.append({"status": "new", "new": _brief(g)})
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"counts": counts, "rows": rows}


def _brief(f: dict[str, Any]) -> dict[str, Any]:
    loc = f.get("location") or {}
    return {"finding_id": f["finding_id"], "weakness": f["weakness"], "severity": f["severity"], "title": f["title"],
            "location": f"{loc.get('file', '')}:{loc['line']}" if loc.get("line") else loc.get("file", "")}


def retest(run_id: str, *, target_id: str | None = None, progress: Callable[[dict[str, Any]], None] | None = None) -> tuple[RunContext, dict[str, Any]]:
    from t3agent.agent.pipeline import run_pipeline
    from t3agent.report.render import render_run

    old = load_run(run_id)
    m = old["manifest"]
    target = target_id or m["target_id"]
    oo = m.get("options") or {}
    open_f = [f for f in old["findings"] if f.get("status") in (None, "open")]
    tests = sorted({d for f in open_f for d in f.get("detectors", []) if d.startswith("DT-")})
    opts = {"tests": tests or None, "no_dynamic": not tests, "no_static": bool(oo.get("no_static")), "level": oo.get("level"),
            "allow_state_change": bool(oo.get("allow_state_change")), "nonce_samples": oo.get("nonce_samples", 1500), "retest_of": run_id, "no_report": True}
    ctx = run_pipeline(target, options=opts, progress=progress, mode="retest")
    dyn = {r["test_id"]: r for r in (ctx.artifacts.get("dynamic") or {}).get("results", [])}
    cmp = compare(open_f, m["target_id"], [f.model_dump(mode="json") for f in ctx.findings], target, dyn)
    cmp.update({"retest_of": run_id, "original_target": m["target_id"], "target": target, "tests_rerun": tests})
    ctx.save_artifact("retest", cmp)
    ctx.evidence.add(kind="decision", summary=f"retest of {run_id}: " + ", ".join(f"{k}={v}" for k, v in sorted(cmp["counts"].items())), result=cmp["counts"], target_id=target)
    render_run(ctx.run_id)
    return ctx, cmp
