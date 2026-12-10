"""Tool implementations exposed through the registry (pipeline + LLM agent + dashboard).

Unconstrained build: read_file / list_files / http_request accept any path or URL. Scope checks
belong in core/policy.py (PolicyGuard) and are deliberately not enforced yet.
"""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Any

import httpx

from t3agent import knowledge
from t3agent.agent.registry import obj, tool
from t3agent.core.runs import RunContext
from t3agent.targets.profile import get_target, list_targets

S = {"type": "string"}
I = {"type": "integer"}
B = {"type": "boolean"}
SL = {"type": "array", "items": {"type": "string"}}


def _short(items: list[dict[str, Any]], keys: list[str], n: int = 200) -> list[dict[str, Any]]:
    return [{k: it.get(k) for k in keys} for it in items[:n]]


# ------------------------------------------------------------------ context
@tool("get_requirements", "Return the Topic 03 security requirements (SR-01..08), cryptographic requirements (CR-01..07) and the 10-step pre-production workflow.", obj({}), category="context")
def get_requirements(ctx: RunContext) -> dict[str, Any]:
    return knowledge.requirements()


@tool("list_targets", "List the target profiles (authorized products) with kind, environment and available interfaces.", obj({}), category="context",
      summarize=lambda r: f"{len(r['targets'])} targets")
def t_list_targets(ctx: RunContext) -> dict[str, Any]:
    out = []
    for p in list_targets():
        out.append({"id": p.id, "name": p.name, "kind": p.kind, "environment": p.environment, "authorized": p.authorized, "has_source": bool(p.source), "has_service": bool(p.service), "has_crypto_api": bool(p.service and p.service.crypto_api), "telemetry": [t.type for t in p.telemetry], "description": p.description})
    return {"targets": out}


@tool("describe_target", "Full profile of one target: source paths, SBOM sources, service URL, crypto API mapping, TLS endpoint, log files, telemetry.", obj({"target_id": S}), category="context")
def describe_target(ctx: RunContext, target_id: str) -> dict[str, Any]:
    p = get_target(target_id)
    d = p.model_dump(mode="json")
    d["source_dirs_resolved"] = [str(x) for x in p.source_dirs()]
    return d


@tool("list_files", "List source files of a target (optionally filtered by a glob such as '*.py' or '*crypto*').", obj({"target_id": S, "pattern": S}, ["target_id"]), category="source",
      summarize=lambda r: f"{r['count']} files")
def list_files(ctx: RunContext, target_id: str, pattern: str = "") -> dict[str, Any]:
    p = get_target(target_id)
    files = [str(f) for f in p.iter_source_files()]
    if pattern:
        files = [f for f in files if fnmatch.fnmatch(f, pattern) or fnmatch.fnmatch(os.path.basename(f), pattern)]
    return {"count": len(files), "files": files[:2000]}


@tool("read_file", "Read a text file (line range, 1-based, inclusive). Returns numbered lines.", obj({"path": S, "start_line": I, "end_line": I}, ["path"]), category="source",
      summarize=lambda r: f"{r['path']} lines {r['start_line']}-{r['end_line']}")
def read_file(ctx: RunContext, path: str, start_line: int = 1, end_line: int = 400) -> dict[str, Any]:
    p = Path(path)
    if not p.is_absolute():
        p = ctx.settings.root / p
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    start_line = max(1, start_line)
    end_line = min(len(lines), max(start_line, end_line))
    return {"path": str(p), "start_line": start_line, "end_line": end_line, "total_lines": len(lines), "text": "\n".join(f"{i:5d}  {lines[i - 1]}" for i in range(start_line, end_line + 1))}


# ------------------------------------------------------------------ inventory / static
def _sbom_view(r):
    return {"n_components": r["n_components"], "n_crypto": r["n_crypto"], "notes": r["notes"], "components": _short(r["components"], ["name", "version", "version_constraint", "ecosystem", "purl", "crypto", "note"])}


@tool("collect_sbom", "Collect the target's software bill of materials (components, exact versions, PURLs, crypto flags).", obj({"target_id": S}), category="inventory",
      summarize=lambda r: f"{r['n_components']} components ({r['n_crypto']} crypto)", llm_view=_sbom_view)
def collect_sbom(ctx: RunContext, target_id: str) -> dict[str, Any]:
    from t3agent.tools.sbom import collect_sbom as _c

    r = _c(get_target(target_id))
    ctx.save_artifact("sbom", r)
    return r


@tool("scan_secrets", "Scan the target source tree for private keys, hard-coded key literals and credentials. Returns locations, key type/size and public fingerprints.", obj({"target_id": S}), category="static",
      summarize=lambda r: f"{r['n_findings']} secret findings in {r['files_scanned']} files")
def scan_secrets(ctx: RunContext, target_id: str) -> dict[str, Any]:
    from t3agent.tools.secrets import secrets_scan

    return secrets_scan(get_target(target_id))


def _static_view(r):
    return {k: v for k, v in r.items() if k != "findings"} | {"findings": _short(r["findings"], ["rule_id", "weakness", "cwe", "confidence", "file", "line", "snippet", "context", "message"], 150)}


@tool("run_static_scan", "Run the crypto-misuse Semgrep rules (Python, C/C++) over the target's source. Each result has rule id, weakness, provisional CWE, location and code line.", obj({"target_id": S, "languages": SL}, ["target_id"]), category="static",
      summarize=lambda r: f"{r['n_findings']} rule hits in {r['files_scanned']} files", llm_view=_static_view)
def run_static_scan(ctx: RunContext, target_id: str, languages: list[str] | None = None) -> dict[str, Any]:
    from t3agent.tools.static.semgrep import static_scan

    return static_scan(get_target(target_id), languages or None)


# ------------------------------------------------------------------ dynamic
@tool("list_dynamic_tests", "List the dynamic tests (DT-*) with requirements, level and whether they change state; with target_id also the target's sampler tests.", obj({"target_id": S}), category="dynamic")
def list_dynamic_tests(ctx: RunContext, target_id: str = "") -> dict[str, Any]:
    from t3agent.tools.dynamic.suite import list_tests

    return {"tests": list_tests(get_target(target_id) if target_id else None)}


@tool("plan_dynamic_suite", "Dry run: which dynamic tests would run or be skipped against a target (and why), and how many requests each would send. Sends nothing.",
      obj({"target_id": S, "tests": SL, "level": S, "allow_state_change": B, "nonce_samples": I}, ["target_id"]), category="dynamic",
      summarize=lambda r: f"{sum(1 for t in r['plan'] if t['action'] == 'RUN')} tests would run, ~{r['est_requests']} requests")
def plan_dynamic_suite(ctx: RunContext, target_id: str, tests: list[str] | None = None, level: str = "", allow_state_change: bool = False, nonce_samples: int = 1500) -> dict[str, Any]:
    from t3agent.tools.dynamic.suite import TestEnv, plan, select_tests

    prof = get_target(target_id)
    env = TestEnv(prof, params={"nonce_samples": nonce_samples, "level": level or None, "allow_state_change": allow_state_change})
    pl = plan(env, select_tests(tests, prof)) if prof.service else []
    return {"target_id": target_id, "level": env.level if prof.service else None, "plan": pl, "est_requests": sum(t["est_requests"] for t in pl)}


def _dyn_view(r):
    return {"target_id": r["target_id"], "summary": r["summary"], "results": [{k: t.get(k) for k in ("test_id", "status", "summary", "issues", "evidence_id")} for t in r["results"]]}


@tool("run_dynamic_suite", "Run dynamic tests against the live service of a target: AEAD KAT/negative tests, nonce uniqueness (sequential, concurrent, across restart), nonce predictability, GCM reuse impact, ECDSA nonce reuse, JWT forgery/expiry, key expiry/rotation, ECB, session-id entropy/predictability, TLS, log secrets. tests=[] runs the default set.",
      obj({"target_id": S, "tests": SL, "nonce_samples": I, "level": S, "allow_state_change": B}, ["target_id"]), read_only=False, category="dynamic",
      summarize=lambda r: f"{r['summary']}", llm_view=_dyn_view)
def run_dynamic_suite(ctx: RunContext, target_id: str, tests: list[str] | None = None, nonce_samples: int = 1500, level: str = "", allow_state_change: bool = False) -> dict[str, Any]:
    from t3agent.tools.dynamic.suite import TestEnv, run_one, select_tests

    prof = get_target(target_id)
    if not prof.service:
        return {"target_id": target_id, "summary": "target has no service", "results": []}
    key = f"dyn_env:{target_id}"
    env = ctx.cache.get(key) or TestEnv(prof, params={"nonce_samples": nonce_samples})
    env.params.update({"level": level or env.params.get("level"), "allow_state_change": allow_state_change or env.params.get("allow_state_change", False)})
    ctx.cache[key] = env
    out = []
    for tid in select_tests(tests, prof):
        ctx.emit("dynamic", f"{tid} ...", test=tid)
        res = run_one(env, tid).to_dict()
        rec = ctx.evidence.add(kind="observation", tool=f"dynamic:{tid}", tool_version="1.0", args={"target_id": target_id}, result=res, summary=f"{tid} {res['status']}: {res['summary']}"[:500], target_id=target_id)
        res["evidence_id"] = rec.evidence_id
        out.append(res)
        ctx.emit("dynamic", f"{tid} {res['status']}", test=tid, status=res["status"])
    counts: dict[str, int] = {}
    for r in out:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    prev = ctx.artifacts.get("dynamic", {"results": []})
    ctx.save_artifact("dynamic", {"target_id": target_id, "level": env.level, "requests": env.requests_sent(), "results": prev["results"] + out})
    return {"target_id": target_id, "level": env.level, "summary": ", ".join(f"{k}={v}" for k, v in sorted(counts.items())), "requests": env.requests_sent(), "results": out}


@tool("tls_inspect", "Inspect a TLS endpoint: certificate (expiry, issuer, key, signature hash, SAN), chain trust, protocol versions and weak cipher suites accepted.", obj({"host": S, "port": I, "server_name": S, "ca_file": S}, ["host", "port"]), category="dynamic")
def tls_inspect(ctx: RunContext, host: str, port: int, server_name: str = "", ca_file: str = "") -> dict[str, Any]:
    from t3agent.tools.tls import inspect_tls

    return inspect_tls(host, port, server_name or None, ca_file or None)


@tool("http_request", "Send one HTTP request and return status, headers and (truncated) body.", obj({"method": S, "url": S, "body": S, "headers": {"type": "object", "additionalProperties": {"type": "string"}}}, ["method", "url"]), read_only=False, category="dynamic",
      summarize=lambda r: f"HTTP {r.get('status')}")
def http_request(ctx: RunContext, method: str, url: str, body: str = "", headers: dict[str, str] | None = None) -> dict[str, Any]:
    r = httpx.request(method.upper(), url, content=body.encode() if body else None, headers=headers or {}, timeout=15, verify=False)
    return {"status": r.status_code, "headers": dict(r.headers), "body": r.text[:20000]}


# ------------------------------------------------------------------ classification knowledge
@tool("cwe_lookup", "Look up a weakness label (e.g. counter_reset) or a CWE id: most specific mapping-friendly CWE, acceptable alternatives, requirements, remediation template.", obj({"query": S}), category="classify")
def cwe_lookup(ctx: RunContext, query: str) -> dict[str, Any]:
    ws = knowledge.weaknesses()
    q = query.strip()
    if q in ws:
        return {"weakness": q, **ws[q]}
    hits = [{"weakness": k, **v} for k, v in ws.items() if v["cwe"] == q.upper() or q.upper() in v.get("alt", [])]
    from t3agent.knowledge import cwe_catalog

    return {"query": q, "weakness_labels": hits, "cwe": cwe_catalog.get(q.upper())}


@tool("remediation_template", "Return the remediation template (fix + re-tests that must pass) for a remediation id such as R-NONCE-001.", obj({"remediation_id": S}), category="remediate")
def remediation_template(ctx: RunContext, remediation_id: str) -> dict[str, Any]:
    r = knowledge.remediations().get(remediation_id)
    if not r:
        raise KeyError(remediation_id)
    return {"remediation_id": remediation_id, **r}


# ------------------------------------------------------------------ lab
@tool("lab_control", "Control lab services (start/stop/restart/status) such as cv-secure, cv-flawed, kms.", obj({"action": S, "service": S}, ["action"]), read_only=False, category="lab")
def lab_control(ctx: RunContext, action: str, service: str = "") -> dict[str, Any]:
    from t3agent.lab.manager import LabManager

    m = LabManager()
    if action == "status":
        return {"services": m.status()}
    return {"start": m.start, "stop": m.stop, "restart": m.restart}[action](service)
