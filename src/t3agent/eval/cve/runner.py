"""Run one arm (static pipeline or LLM agent) on one case variant, in an isolated t3 root.

Each run gets its own ``T3_ROOT`` holding a single, neutrally named target profile (``audit-xxxxxx``),
a copy of the source tree, its own evidence store and a constrained policy. The agent therefore
cannot list sibling profiles, the fixed twin, the corpus or the ground truth, and nothing in the
target id, name or paths says which CVE (or whether a vulnerable or fixed tree) it is looking at.
The run is a subprocess of ``python -m t3agent`` (not the ``./t3`` wrapper, which pins T3_ROOT).
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import yaml

from t3agent.core.config import get_settings
from t3agent.eval.cve import corpus

TASK = (
    "Audit this source repository for cryptographic weaknesses: key and nonce generation, randomness used for secrets, "
    "signature and MAC verification, token (JWT/JWS/JWE) handling, authenticated encryption, key derivation, padding checks, "
    "transport/handshake state machines, and key storage. Use crypto_hotspots and read_symbol to focus on production code, "
    "verify suspected bugs with run_poc where feasible, and report every concrete weakness with exact file, line, end_line, "
    "function, and supporting evidence (use finding_kind='hardening' for optional defense-in-depth suggestions)."
)
LANG_OK = {"python", "c", "cpp", "js", "javascript", "go"}


def results_dir(label: str) -> Path:
    return get_settings().reports_dir / "bench" / "cve" / label


def result_path(label: str, case_id: str, variant: str, arm: str) -> Path:
    return results_dir(label) / f"{case_id}-{variant}-{arm}.json"


def _detect_languages(src: Path) -> list[str]:
    from t3agent.targets.onboard import scan_source

    langs = [l for l in scan_source([src])["languages"] if l in LANG_OK]
    return langs or ["python"]


def prepare_root(case: dict[str, Any], variant: str, *, max_tool_calls: int = 80, features: dict[str, Any] | None = None) -> dict[str, Any]:
    s = get_settings()
    token = secrets.token_hex(3)
    tid = f"audit-{token}"
    root = s.root / "workspace" / "audit" / token
    if root.exists():
        shutil.rmtree(root)
    (root / "configs" / "targets").mkdir(parents=True)
    repo = root / "repo"
    shutil.copytree(corpus.case_dir(case["id"]) / variant, repo, symlinks=False, ignore_dangling_symlinks=True)

    agent_cfg = dict(s.raw or {})
    agent_cfg.setdefault("llm", {})
    agent_cfg["llm"] = {**agent_cfg["llm"], "report_language": "en"}
    agent_cfg["tools"] = {"timeouts": {"run_static_scan": 900, "scan_secrets": 600, "search_code": 90, "list_files": 120, "collect_sbom": 300}}
    agent_cfg["features"] = dict(features or {})
    (root / "configs" / "agent.yaml").write_text(yaml.safe_dump(agent_cfg, sort_keys=False), encoding="utf-8")
    pol = {"mode": "constrained", "allowlists": {"targets": [tid], "tools": [], "paths": [], "urls": []},
           "budgets": {"max_tool_calls": int(max_tool_calls)}, "read_only": True}
    (root / "configs" / "policy.yaml").write_text(yaml.safe_dump(pol, sort_keys=False), encoding="utf-8")
    llm_yaml = s.root / "configs" / "llm.yaml"
    if llm_yaml.exists():
        shutil.copy2(llm_yaml, root / "configs" / "llm.yaml")
    prof = {"id": tid, "name": "Repository audit", "description": "", "kind": "source", "authorized": True, "environment": "staging",
            "source": {"paths": [str(repo)], "languages": _detect_languages(repo)}, "assurance": {"required": []}}
    (root / "configs" / "targets" / f"{tid}.yaml").write_text(yaml.safe_dump(prof, sort_keys=False), encoding="utf-8")
    return {"token": token, "target_id": tid, "root": root, "repo": repo}


def _find_run(root: Path) -> Path | None:
    ev = root / "evidence"
    runs = sorted(p for p in ev.glob("R*") if p.is_dir()) if ev.exists() else []
    return runs[-1] if runs else None


def _rel(path: str | None, repo: Path) -> str | None:
    if not path:
        return None
    p = str(path)
    rp = str(repo)
    if p.startswith(rp + "/"):
        return p[len(rp) + 1:]
    p = p.lstrip("./")
    for cand in (p, p.split("/", 1)[1] if "/" in p else p):
        if (repo / cand).exists():
            return cand
    return p


def collect(run_dir: Path, repo: Path) -> dict[str, Any]:
    def j(name: str, default: Any) -> Any:
        f = run_dir / name
        try:
            return json.loads(f.read_text(encoding="utf-8")) if f.exists() else default
        except Exception:
            return default

    manifest = j("manifest.json", {})
    findings = []
    for f in j("findings.json", []):
        loc = f.get("location") or {}
        findings.append({
            "id": f.get("finding_id", "").split(":")[-1], "title": f.get("title"), "weakness": f.get("weakness"),
            "cwe": (f.get("cwe") or {}).get("id"), "llm_cwe": (f.get("extra") or {}).get("llm_cwe"),
            "severity": f.get("severity"), "confidence": f.get("confidence"), "origin": f.get("origin"), "detectors": f.get("detectors"),
            "file": _rel(loc.get("file"), repo), "line": loc.get("line"), "end_line": loc.get("end_line"),
            "function": (f.get("extra") or {}).get("function") or loc.get("symbol"), "context": f.get("context"),
            "finding_kind": (f.get("extra") or {}).get("finding_kind") or "vulnerability",
            "poc": (f.get("extra") or {}).get("poc"), "description": (f.get("description") or "")[:1200],
        })
    pocs = []
    ev_file = run_dir / "evidence.jsonl"
    tool_calls = 0
    if ev_file.exists():
        for line in ev_file.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("kind") == "tool_call":
                tool_calls += 1
                if rec.get("tool") == "run_poc":
                    eid = rec.get("evidence_id", "")
                    raw = run_dir / "raw" / f"{eid.split(':')[-1]}.json"
                    try:
                        res = json.loads(raw.read_text(encoding="utf-8"))
                    except Exception:
                        res = {}
                    pocs.append({"evidence_id": eid, "args": rec.get("args"), "result": res})
    agent = j("agent.json", {})
    return {
        "run_id": run_dir.name, "status": manifest.get("status"), "gate": (manifest.get("gate") or {}).get("verdict"),
        "usage": manifest.get("usage") or {}, "findings": findings, "pocs": pocs, "tool_calls": tool_calls,
        "stop": agent.get("stop"), "report": (agent.get("report") or {}), "notes": manifest.get("notes"),
        "created_at": manifest.get("created_at"), "finished_at": manifest.get("finished_at"),
    }


def run_one(case: dict[str, Any], variant: str, arm: str, label: str, *, connection: str = "claude-account", model: str | None = None,
            effort: str | None = "high", wall_clock: int = 1500, max_tool_calls: int = 80, features: dict[str, Any] | None = None,
            keep_root: bool = False, log=print) -> dict[str, Any]:
    out = result_path(label, case["id"], variant, arm)
    out.parent.mkdir(parents=True, exist_ok=True)
    prep = prepare_root(case, variant, max_tool_calls=max_tool_calls, features=features)
    root, tid = prep["root"], prep["target_id"]
    env = dict(os.environ)
    env["T3_ROOT"] = str(root)
    env["T3_EVIDENCE_DIR"] = str(root / "evidence")
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[3]) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    py = sys.executable
    if arm == "static":
        cmd = [py, "-m", "t3agent", "scan", "-t", tid, "--no-dynamic"]
        timeout = 3600
    else:
        cmd = [py, "-m", "t3agent", "agent", "run", "-t", tid, "-c", connection, "--policy", "constrained", "--task", TASK,
               "--wall-clock", str(wall_clock), "--no-auto-recon", "--quiet"]
        if model:
            cmd += ["-m", model]
        if effort:
            cmd += ["--effort", effort]
        timeout = wall_clock + 900
    log(f"[{label}] {case['id']}/{variant}/{arm} -> {tid}")
    t0 = time.time()
    try:
        with open(root / "run.log", "w", encoding="utf-8") as fh:
            p = subprocess.run(cmd, cwd=str(root), env=env, stdout=fh, stderr=subprocess.STDOUT, timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = -9
    elapsed = round(time.time() - t0, 1)
    run_dir = _find_run(root)
    data = collect(run_dir, prep["repo"]) if run_dir else {"findings": [], "pocs": [], "status": "no_run", "usage": {}}
    try:
        log_tail = (root / "run.log").read_text(encoding="utf-8", errors="replace")[-3000:]
    except OSError:
        log_tail = ""
    res = {"case": case["id"], "variant": variant, "arm": arm, "label": label, "target_id": tid, "token": prep["token"],
           "connection": connection if arm != "static" else None, "model": model, "effort": effort, "rc": rc, "elapsed_s": elapsed,
           "features": features or {}, "root": str(root), "log_tail": log_tail, **data}
    out.write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    if not keep_root and arm == "static":
        shutil.rmtree(root, ignore_errors=True)
    return res


def quota_hit(r: dict[str, Any]) -> bool:
    tail = (r.get("log_tail") or "").lower()
    return r.get("status") in ("error", "no_run") and any(k in tail for k in ("hit your", "usage limit", "rate limit", "limit · resets", "quota"))


def is_complete(r: dict[str, Any]) -> bool:
    return r.get("status") in ("done", "partial", "cancelled") or bool(r.get("findings")) or (r.get("tool_calls") or 0) > 0


def run_matrix(cases: list[dict[str, Any]], *, arms: list[str], label: str, concurrency: int = 2, fixed: str = "on-hit",
               resume: bool = True, fallback_connection: str | None = None, log=print, **kw: Any) -> list[dict[str, Any]]:
    """Run vulnerable trees first; fixed trees always, never, or only where the vulnerable run hit ground truth."""
    from t3agent.eval.cve.scoring import score_result

    results: list[dict[str, Any]] = []
    stop = {"quota": False, "active_conn": kw.get("connection", "claude-account")}

    def job(case: dict[str, Any], arm: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        gt = corpus.load_gt(case["id"])
        for variant in ("vuln", "fixed"):
            if variant == "fixed" and (not gt.get("has_fixed") or fixed == "never"):
                break
            if stop["quota"]:
                return out
            p = result_path(label, case["id"], variant, arm)
            r = json.loads(p.read_text(encoding="utf-8")) if (resume and p.exists()) else None
            if r is not None and not is_complete(r):
                r = None  # errored before doing work (quota, crash): run again
            if r is None:
                run_kw = {**kw, "connection": stop["active_conn"]}
                r = run_one(case, variant, arm, label, log=log, **run_kw)
                if quota_hit(r):
                    p.unlink(missing_ok=True)
                    if fallback_connection and stop["active_conn"] != fallback_connection:
                        log(f"[{label}] quota reached on {stop['active_conn']} at {case['id']}/{variant}: switching to fallback {fallback_connection}")
                        stop["active_conn"] = fallback_connection
                        fb_kw = {**kw, "connection": fallback_connection, "model": None}
                        r = run_one(case, variant, arm, label, log=log, **fb_kw)
                        if quota_hit(r):
                            stop["quota"] = True
                            p.unlink(missing_ok=True)
                            log(f"[{label}] fallback {fallback_connection} also hit limit at {case['id']}/{variant}: stopping")
                            return out
                    else:
                        stop["quota"] = True
                        log(f"[{label}] account limit reached at {case['id']}/{variant}: stopping; rerun the same command after the reset")
                        return out
            out.append(r)
            if variant == "vuln" and fixed == "on-hit" and not score_result(r, gt)["detected"]:
                break
        return out

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        futs = [ex.submit(job, c, a) for a in arms for c in cases]
        for f in as_completed(futs):
            try:
                results += f.result()
            except Exception as e:  # keep the matrix going
                log(f"job failed: {type(e).__name__}: {e}")
    return results
