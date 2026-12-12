"""Tool implementations exposed through the registry (pipeline + LLM agent + dashboard)."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from t3agent import knowledge
from t3agent.agent.registry import obj, tool
from t3agent.core.runs import RunContext
from t3agent.targets.profile import get_target, list_targets
from t3agent.targets.client import ProductClient
from t3agent.targets.safety import (READ_ONLY, SAFE_ACTIVE, UNCONSTRAINED, check_write,
                                    kill_switch_active, resolve_operation_mode)
from t3agent.targets.surface import CoverageCell, SurfaceModel, normalise_path, safe_headers, url_in_scope
from t3agent.core.util import canonical_json

S = {"type": "string"}
I = {"type": "integer"}
B = {"type": "boolean"}
SL = {"type": "array", "items": {"type": "string"}}


def _short(items: list[dict[str, Any]], keys: list[str], n: int = 200) -> list[dict[str, Any]]:
    return [{k: it.get(k) for k in keys} for it in items[:n]]


_HTTP_SECRET_FIELD = re.compile(
    r"(?i)(?:authorization|cookie|token|secret|password|passwd|api[-_]?key|private[-_]?key|key[-_]?material|dpop|signature|nonce|jti|plaintext|ciphertext)"
)


def _safe_http_body(body: str) -> str:
    """Keep JSON shape for validators while replacing credential and crypto values with hashes."""
    try:
        value = json.loads(body)
    except (ValueError, TypeError):
        return "<omitted: non-JSON response>" if body else ""

    def scrub(item: Any, key: str = "") -> Any:
        if _HTTP_SECRET_FIELD.search(key):
            digest = hashlib.sha256(json.dumps(item, sort_keys=True, default=str).encode()).hexdigest()[:16]
            return f"<REDACTED:sha256:{digest}>"
        if isinstance(item, dict):
            return {str(k): scrub(v, str(k)) for k, v in item.items()}
        if isinstance(item, list):
            return [scrub(v, key) for v in item[:1000]]
        if isinstance(item, str):
            from t3agent.core.policy import redact_text

            return redact_text(item)[:4000]
        return item

    return json.dumps(scrub(value), ensure_ascii=False, separators=(",", ":"))[:20000]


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


@tool(
    "crypto_hotspots",
    "Rank functions in the target's source tree by cryptographic density (signature, token/JWT, randomness, nonce, AEAD, KDF, padding, transport, TLS, keystore). Call this early on any source repository to jump straight to the highest-risk production functions.",
    obj({"target_id": S, "top": I}, ["target_id"]),
    category="source",
    summarize=lambda r: f"{len(r.get('hotspots') or [])} crypto hotspot functions",
)
def crypto_hotspots(ctx: RunContext, target_id: str, top: int = 25) -> dict[str, Any]:
    from t3agent.targets.hotspots import rank

    p = get_target(target_id)
    roots = p.source_dirs()
    root = roots[0] if len(roots) == 1 else None
    files = list(p.iter_source_files())
    ranked = rank(files, root=root, top=max(5, min(int(top or 25), 60)))
    return {"target_id": target_id, "files_indexed": len(files), "hotspots": ranked}


@tool(
    "read_symbol",
    "Read the exact numbered source code of a function or method by name (Python, C/C++, Go, JS/TS, Rust). Faster and more precise than paging through large files.",
    obj({"target_id": S, "symbol": S, "file": S}, ["target_id", "symbol"]),
    category="source",
    summarize=lambda r: f"{r.get('symbol')}: {r.get('n_matches', 0)} match(es)",
)
def read_symbol(ctx: RunContext, target_id: str, symbol: str, file: str = "") -> dict[str, Any]:
    from t3agent.targets.hotspots import read_symbol as _read_symbol

    p = get_target(target_id)
    roots = p.source_dirs()
    root = roots[0] if len(roots) == 1 else None
    return _read_symbol(list(p.iter_source_files()), symbol, file_hint=file, root=root)


@tool(
    "run_poc",
    "Execute proof-of-concept exploit or falsification code inside a networkless, read-only Docker sandbox with the target source mounted read-only at /src (PYTHONPATH=/src:/src/src:/src/lib, NODE_PATH=/src:/src/lib:/src/node_modules). "
    "Contract: exit 0 ONLY when the cryptographic weakness is concretely demonstrated (e.g., forged signature/token accepted, invalid padding/tag accepted, biased nonce/weak key reproduced), and exit non-zero when the code rejects the exploit. Never inspect source text files in the PoC — import/compile and exercise the real target code.",
    obj(
        {
            "target_id": S,
            "code": S,
            "language": {"type": "string", "enum": ["python", "c", "cpp", "javascript", "js", "go", "sh"]},
            "timeout_s": I,
            "args": SL,
            "env": {"type": "object", "additionalProperties": {"type": "string"}},
        },
        ["target_id", "code"],
    ),
    read_only=True,
    category="source",
    timeout_s=180.0,
    summarize=lambda r: f"PoC ({r.get('language', 'python')}): {'DEMONSTRATED' if r.get('demonstrated') else 'exit ' + str(r.get('exit_code', '?'))} in {r.get('duration_s', '?')}s",
)
def run_poc_tool(
    ctx: RunContext,
    target_id: str,
    code: str,
    language: str = "python",
    timeout_s: int = 60,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    from t3agent.tools.sandbox import run_poc

    prof = get_target(target_id)
    dirs = prof.source_dirs()
    src_dir = dirs[0] if dirs else None
    return run_poc(code, language=language, source_dir=src_dir, timeout_s=timeout_s, args=args, env=env)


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


_NON_PROD_CONTEXTS = {"test_code", "teaching_demo", "attack_demo", "vendored"}


def _prioritize_findings(findings: list[dict[str, Any]], keys: list[str], prod_limit: int = 80, non_prod_limit: int = 20) -> tuple[list[dict[str, Any]], int, int]:
    prod = [f for f in findings if f.get("context") not in _NON_PROD_CONTEXTS]
    non_prod = [f for f in findings if f.get("context") in _NON_PROD_CONTEXTS]
    picked = _short(prod, keys, prod_limit) + _short(non_prod, keys, non_prod_limit)
    return picked, len(prod), len(non_prod)


def _secrets_view(r):
    picked, n_prod, n_non = _prioritize_findings(
        r.get("findings") or [],
        ["rule_id", "weakness", "cwe", "confidence", "file", "line", "context", "message", "detail"],
        prod_limit=60,
        non_prod_limit=15,
    )
    return {k: v for k, v in r.items() if k != "findings"} | {
        "n_production": n_prod,
        "n_non_production": n_non,
        "findings": picked,
    }


@tool("scan_secrets", "Scan the target source tree for private keys, hard-coded key literals and credentials. Returns locations, key type/size and public fingerprints.", obj({"target_id": S}), category="static",
      summarize=lambda r: f"{r['n_findings']} secret findings in {r['files_scanned']} files", llm_view=_secrets_view)
def scan_secrets(ctx: RunContext, target_id: str) -> dict[str, Any]:
    from t3agent.tools.secrets import secrets_scan

    return secrets_scan(get_target(target_id))


def _static_view(r):
    picked, n_prod, n_non = _prioritize_findings(
        r.get("findings") or [],
        ["rule_id", "weakness", "cwe", "confidence", "file", "line", "snippet", "context", "message"],
        prod_limit=80,
        non_prod_limit=20,
    )
    return {k: v for k, v in r.items() if k != "findings"} | {
        "n_production": n_prod,
        "n_non_production": n_non,
        "findings": picked,
    }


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


def _mark_dynamic_coverage(ctx: RunContext, profile, result: dict[str, Any], evidence_id: str) -> list[dict[str, Any]]:
    """Project deterministic pack results into endpoint × identity × pack coverage cells."""
    svc = profile.service
    if not svc:
        return []
    test_id = str(result.get("test_id") or "")
    default_identity = svc.identities[0].id if svc.identities else "default"
    targets: list[tuple[str, str, str]] = []
    if test_id.startswith("DT-DPOP-") and svc.dpop and svc.dpop.protected:
        targets.append((svc.dpop.protected.method.upper(), svc.dpop.protected.path, svc.dpop.identity_id or default_identity, "dpop"))
    elif test_id.startswith("DT-JWT-") and svc.jwt:
        op = svc.jwt.admin_check if test_id == "DT-JWT-WEAK-SECRET" and svc.jwt.admin_check else svc.jwt.protected
        if op:
            targets.append((op.method.upper(), op.path, svc.jwt.test_identity_id or default_identity, "jwt"))
    elif test_id == "DT-RACE-QUOTA":
        for probe in svc.business_logic:
            targets.append((probe.request.method.upper(), probe.request.path, probe.identity_id or default_identity, "business_logic"))
    elif test_id == "DT-CORS-CREDENTIALS" and svc.cors_probe:
        op = svc.cors_probe.request
        targets.append((op.method.upper(), op.path, svc.cors_probe.identity_id or default_identity, "cors"))
    elif test_id.startswith(("DT-NONCE-", "DT-GCM-", "DT-AEAD-")) and svc.crypto_api:
        op = svc.crypto_api.encrypt or svc.crypto_api.decrypt
        if op:
            targets.append((op.method.upper(), op.path, default_identity, "crypto"))
    elif test_id in {"DT-KEY-ROTATION", "DT-KEY-EXPIRED-USE"} and svc.crypto_api:
        op = svc.crypto_api.key_rotate if test_id == "DT-KEY-ROTATION" else svc.crypto_api.encrypt
        if op:
            targets.append((op.method.upper(), op.path, default_identity, "crypto"))

    status = str(result.get("status") or "ERROR")
    coverage_status = "skipped" if status == "SKIP" else "blocked" if status == "ERROR" else "tested"
    updates = []
    surface_path = ctx.dir / "surface.json"
    surface = None
    if surface_path.exists():
        surface = SurfaceModel.model_validate_json(surface_path.read_text(encoding="utf-8"))
        for method, raw_path, identity_id, pack in targets:
            parsed_path = urlsplit(raw_path)
            path = normalise_path(parsed_path.path if parsed_path.scheme else raw_path.split("?", 1)[0])
            endpoint = f"{method} {path}"
            cell = next((c for c in surface.coverage if c.endpoint == endpoint and c.identity_id == identity_id
                         and c.pack == pack and c.object_id is None), None)
            if cell is None:
                cell = CoverageCell(endpoint=endpoint, identity_id=identity_id, pack=pack)
                surface.coverage.append(cell)
            status_rank = {"untested": 0, "skipped": 1, "blocked": 2, "tested": 3}
            if status_rank.get(coverage_status, 0) >= status_rank.get(cell.status, 0):
                cell.status = coverage_status
            reason = f"{test_id}: {result.get('summary', '')}"
            cell.reason = (cell.reason + "; " + reason if cell.reason else reason)[:500]
            cell.evidence_ids = list(dict.fromkeys(cell.evidence_ids + [evidence_id]))
            updates.append(cell.model_dump(mode="json"))
        ctx.save_artifact("surface", surface.model_dump(mode="json"))

    hypothesis_path = ctx.dir / "hypotheses.json"
    if hypothesis_path.exists() and targets:
        from t3agent.agent.hypotheses import HypothesisQueue

        queue = HypothesisQueue.model_validate_json(hypothesis_path.read_text(encoding="utf-8"))
        for method, raw_path, identity_id, pack in targets:
            parsed_path = urlsplit(raw_path)
            path = parsed_path.path if parsed_path.scheme else raw_path.split("?", 1)[0]
            endpoint = f"{method} {normalise_path(path)}"
            cell = next((c for c in queue.coverage if c.endpoint == endpoint and c.identity_id == identity_id
                         and c.pack == pack and c.object_id is None), None)
            if cell:
                status_rank = {"untested": 0, "skipped": 1, "blocked": 2, "tested": 3}
                if status_rank.get(coverage_status, 0) >= status_rank.get(cell.status, 0):
                    cell.status = coverage_status
                reason = f"{test_id}: {result.get('summary', '')}"
                cell.reason = (cell.reason + "; " + reason if cell.reason else reason)[:500]
                cell.evidence_ids = list(dict.fromkeys(cell.evidence_ids + [evidence_id]))
        ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    return updates


@tool("run_dynamic_suite", "Run deterministic crypto/nonce, DPoP replay and claim-mutation, JWT forgery/expiry/admin-impact, cookie CORS, configured race, key lifecycle, TLS and log tests against the scoped service. Use the hypothesis validators for object and role authorization. tests=[] runs the profile-supported default set.",
      obj({"target_id": S, "tests": SL, "nonce_samples": I, "level": S}, ["target_id"]), read_only=False, category="dynamic",
      summarize=lambda r: f"{r['summary']}", llm_view=_dyn_view, timeout_s=300.0)
def run_dynamic_suite(ctx: RunContext, target_id: str, tests: list[str] | None = None, nonce_samples: int = 1500, level: str = "") -> dict[str, Any]:
    from t3agent.tools.dynamic.suite import TestEnv, run_one, select_tests

    prof = get_target(target_id)
    if not prof.service:
        return {"target_id": target_id, "summary": "target has no service", "results": []}
    mode = resolve_operation_mode(ctx, prof)
    state_ok = mode == UNCONSTRAINED or (mode == SAFE_ACTIVE and bool((ctx.manifest.options or {}).get("allow_state_change")))
    if state_ok and mode == SAFE_ACTIVE and not prof.is_lab:
        wp = prof.service.write_policy if prof.service else None
        state_ok = bool(wp and wp.enabled)
    if kill_switch_active(ctx):
        state_ok = False
        mode = READ_ONLY
    key = f"dyn_env:{target_id}"
    env = ctx.cache.get(key) or TestEnv(prof, params={"nonce_samples": nonce_samples})
    env.params.update({"level": level or env.params.get("level"), "allow_state_change": state_ok, "operation_mode": mode})
    ctx.cache[key] = env
    out = []
    for tid in select_tests(tests, prof):
        ctx.emit("dynamic", f"{tid} ...", test=tid)
        res = run_one(env, tid).to_dict()
        from t3agent.core.policy import SecretRedactor

        res = SecretRedactor().redact(f"dynamic:{tid}", res)
        rec = ctx.evidence.add(kind="observation", tool=f"dynamic:{tid}", tool_version="1.0", args={"target_id": target_id}, result=res, summary=f"{tid} {res['status']}: {res['summary']}"[:500], target_id=target_id)
        res["evidence_id"] = rec.evidence_id
        res["coverage_updates"] = _mark_dynamic_coverage(ctx, prof, res, rec.evidence_id)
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


@tool("http_request", "Send one scoped HTTP request using the target profile's TLS, rate limit and configured identity session. "
      "Credential headers are redacted in evidence; the result includes request/response fingerprints for deterministic replay validation.",
      obj({"method": S, "url": S, "body": S, "headers": {"type": "object", "additionalProperties": {"type": "string"}}, "identity_id": S},
          ["method", "url"]), read_only=False, category="dynamic",
      summarize=lambda r: f"HTTP {r.get('status')}")
def http_request(ctx: RunContext, method: str, url: str, body: str = "", headers: dict[str, str] | None = None,
                 identity_id: str = "") -> dict[str, Any]:
    prof = get_target(ctx.manifest.target_id)
    if not prof.service:
        raise ValueError(f"target '{prof.id}' has no configured service")
    method = method.upper()
    eng = prof.engagement
    if not url_in_scope(url, prof.service.base_url,
                        scope_hosts=eng.scope_hosts if eng else None,
                        scope_paths=eng.scope_paths if eng else None):
        hosts = sorted(set((eng.scope_hosts if eng else []) + [urlsplit(prof.service.base_url).hostname or ""]))
        raise ValueError(f"http_request URL is outside the configured service origin and engagement scope {hosts}")
    path = urlsplit(url).path or "/"
    write_ok, write_reason = check_write(ctx, prof, method, path)
    if not write_ok:
        raise ValueError(write_reason)
    request_shape = {"method": method, "url": url, "body": body, "headers": headers or {}, "identity_id": identity_id or "default"}
    request_fingerprint = hashlib.sha256(canonical_json(request_shape)).hexdigest()
    with ProductClient(prof, identity_id=identity_id) as pc:
        r = pc.send(method, url, data=body.encode() if body else None, headers=headers or {})
    return {
        "request": {"method": method, "path": r.request.url.path, "identity_id": identity_id or "default",
                    "fingerprint": request_fingerprint},
        "status": r.status_code,
        "headers": safe_headers(r.headers),
        "body_sha256": hashlib.sha256(r.content).hexdigest(),
        "body": _safe_http_body(r.text),
    }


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
@tool("lab_control", "Control lab services (start/stop/restart/status) such as cv-secure, cv-flawed, kms.", obj({"action": S, "service": S}, ["action"]), read_only=False, category="lab", timeout_s=60.0)
def lab_control(ctx: RunContext, action: str, service: str = "") -> dict[str, Any]:
    from t3agent.lab.manager import LabManager

    if action != "status":
        prof = get_target(ctx.manifest.target_id)
        mode = resolve_operation_mode(ctx, prof)
        if mode == READ_ONLY or kill_switch_active(ctx):
            raise ValueError("read-only operation mode or kill switch blocks lab control actions")
    m = LabManager()
    if action == "status":
        return {"services": m.status()}
    return {"start": m.start, "stop": m.stop, "restart": m.restart}[action](service)


# ------------------------------------------------------------------ harness real-product tools
@tool(
    "search_code",
    "Fast bounded substring or regex search across a target's source files (respecting target exclude patterns). "
    "Use this before read_file on medium/large repositories to jump directly to crypto, RNG, nonce, JWT, TLS, or secret handling.",
    obj({"target_id": S, "query": S, "is_regex": B, "glob": S, "max_matches": I}, ["target_id", "query"]),
    category="source",
    timeout_s=20.0,
    summarize=lambda r: f"{r['n_matches']} matches across {r['files_matched']} files",
)
def search_code(ctx: RunContext, target_id: str, query: str, is_regex: bool = False, glob: str = "", max_matches: int = 80) -> dict[str, Any]:
    import re

    p = get_target(target_id)
    max_matches = max(1, min(int(max_matches), 200))
    rx = re.compile(query, re.I) if is_regex else None
    needle = query.lower()
    matches: list[dict[str, Any]] = []
    files_scanned = 0
    files_matched: set[str] = set()
    truncated = False
    for f in p.iter_source_files():
        sf = str(f)
        if glob and not (fnmatch.fnmatch(sf, glob) or fnmatch.fnmatch(f.name, glob)):
            continue
        try:
            if f.stat().st_size > 2_000_000:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            hit = bool(rx.search(line)) if rx is not None else (needle in line.lower())
            if hit:
                matches.append({"file": sf, "line": lineno, "text": line.strip()[:240]})
                files_matched.add(sf)
                if len(matches) >= max_matches:
                    truncated = True
                    break
        if truncated:
            break
    return {
        "target_id": target_id,
        "query": query,
        "files_scanned": files_scanned,
        "files_matched": len(files_matched),
        "n_matches": len(matches),
        "truncated": truncated,
        "matches": matches,
    }


@tool(
    "read_evidence",
    "Read a slice of a full raw evidence record (by evidence_id like 'R20261211-000101-abcd:E0005') from the current run's EvidenceStore. "
    "Use this to inspect details that were pruned or truncated in earlier turns.",
    obj({"evidence_id": S, "offset": I, "limit": I}, ["evidence_id"]),
    category="context",
    timeout_s=10.0,
    summarize=lambda r: f"{r['evidence_id']} chars {r['offset']}-{r['offset'] + len(r['text'])}/{r['total_chars']}",
)
def read_evidence(ctx: RunContext, evidence_id: str, offset: int = 0, limit: int = 12000) -> dict[str, Any]:
    eid = evidence_id.strip()
    tail = eid.split(":")[-1]
    if not tail.startswith("E") or not tail[1:].isdigit():
        raise ValueError(f"invalid evidence_id '{evidence_id}'")
    raw_file = ctx.dir / "raw" / f"{tail}.json"
    if not raw_file.exists():
        raise FileNotFoundError(f"evidence '{evidence_id}' not found in run {ctx.run_id}")
    raw_text = raw_file.read_text(encoding="utf-8", errors="replace")
    offset = max(0, int(offset))
    limit = max(256, min(int(limit), 24000))
    chunk = raw_text[offset : offset + limit]
    return {
        "evidence_id": eid,
        "offset": offset,
        "limit": limit,
        "total_chars": len(raw_text),
        "has_more": (offset + len(chunk)) < len(raw_text),
        "text": chunk,
    }


# ------------------------------------------------------------------ threat hunting (SR-06 / CR-05)
_HIGH_RISK_DESTRUCTIVE = {"ScheduleKeyDeletion", "DisableKey", "DeleteSecret", "PutKeyPolicy", "PutPolicy"}
_SECRET_READ_ACTIONS = {"GetSecretValue", "GetKeyMaterial", "GenerateDataKey", "Decrypt", "ExportKey"}


@tool(
    "inspect_telemetry",
    "Normalize target telemetry (CloudTrail, KMS audit JSONL, Kubernetes audit, HashiCorp Vault audit, auditd, generic JSONL) "
    "and hunt for abnormal cryptographic key/secret access mapped to MITRE ATT&CK techniques with raw event references (SR-06 / CR-05).",
    obj({"target_id": S, "limit": I}, ["target_id"]),
    category="hunt",
    timeout_s=60.0,
    summarize=lambda r: f"{r['total_events']} events, {len(r['alerts'])} ATT&CK alerts",
)
def inspect_telemetry(ctx: RunContext, target_id: str, limit: int = 500) -> dict[str, Any]:
    from collections import Counter

    from t3agent.tools.telemetry import normalize as norm

    p = get_target(target_id)
    if not p.telemetry:
        return {"target_id": target_id, "sources": [], "total_events": 0, "alerts": [], "note": "target has no telemetry sources configured"}

    summary = norm.inspect(p)
    alerts: list[dict[str, Any]] = []
    denied_by_principal: Counter = Counter()
    denied_refs: dict[str, list[str]] = {}
    reads_by_principal: Counter = Counter()
    read_refs: dict[str, list[str]] = {}
    total_events = 0
    sample_events: list[dict[str, Any]] = []
    cap = max(50, min(int(limit), 5000))

    for src in p.telemetry:
        st: Counter = Counter()
        for ev in norm.iter_source(src, p, st):
            total_events += 1
            if len(sample_events) < 25:
                sample_events.append({k: ev.get(k) for k in ("ts", "principal", "action", "resource_id", "result", "source_ip", "raw_ref")})
            act = str(ev.get("action") or "")
            prin = str(ev.get("principal") or "unknown")
            res = str(ev.get("result") or "")
            ref = str(ev.get("raw_ref") or "")

            if act in _HIGH_RISK_DESTRUCTIVE:
                alerts.append({
                    "rule": "TH-KMS-DESTRUCTIVE",
                    "attack_technique": "T1485" if "Delete" in act or "Disable" in act else "T1098",
                    "severity": "high",
                    "weakness": "secret_in_source" if "Policy" in act else "expired_key_use",
                    "principal": prin,
                    "action": act,
                    "resource_id": ev.get("resource_id"),
                    "result": res,
                    "raw_refs": [ref],
                    "summary": f"High-impact KMS/secret management action {act} by {prin} on {ev.get('resource_id') or '*'} ({res})",
                })
            if res in ("denied", "failure"):
                denied_by_principal[prin] += 1
                denied_refs.setdefault(prin, []).append(ref)
            if act in _SECRET_READ_ACTIONS and res == "success":
                reads_by_principal[prin] += 1
                read_refs.setdefault(prin, []).append(ref)
            if total_events >= cap:
                break

    for prin, cnt in denied_by_principal.items():
        if cnt >= 3:
            alerts.append({
                "rule": "TH-ACCESS-DENIED-BURST",
                "attack_technique": "T1552",
                "severity": "medium",
                "principal": prin,
                "action": "AccessDenied",
                "count": cnt,
                "raw_refs": denied_refs[prin][:10],
                "summary": f"Repeated denied key/secret access ({cnt} events) by principal '{prin}'",
            })

    for prin, cnt in reads_by_principal.items():
        if cnt >= 20:
            alerts.append({
                "rule": "TH-MASS-SECRET-ACCESS",
                "attack_technique": "T1555",
                "severity": "high",
                "principal": prin,
                "action": "MassKeyOrSecretRead",
                "count": cnt,
                "raw_refs": read_refs[prin][:10],
                "summary": f"High-volume key/secret retrieval ({cnt} successful reads) by principal '{prin}'",
            })

    res_obj = {
        "target_id": target_id,
        "sources": summary,
        "total_events": total_events,
        "alerts": alerts,
        "sample_events": sample_events,
    }
    ctx.save_artifact("telemetry", res_obj)
    return res_obj


@tool(
    "run_retest",
    "Deterministically re-test open findings from an earlier run after code/config changes to verify fixes (SR-08).",
    obj({"baseline_run_id": S, "target_id": S}, ["baseline_run_id"]),
    read_only=False,
    category="remediate",
    timeout_s=240.0,
    summarize=lambda r: f"retest vs {r['baseline_run_id']}: {r['counts']}",
)
def run_retest(ctx: RunContext, baseline_run_id: str, target_id: str = "") -> dict[str, Any]:
    from t3agent.agent.retest import retest as _retest

    prof = get_target(ctx.manifest.target_id)
    if resolve_operation_mode(ctx, prof) == READ_ONLY or kill_switch_active(ctx):
        raise ValueError("read-only operation mode or kill switch blocks retest requests; use safe-active or unconstrained-authorized")
    new_ctx, diff = _retest(baseline_run_id, target_id=target_id or None)
    return {
        "baseline_run_id": baseline_run_id,
        "retest_run_id": new_ctx.run_id,
        "verdict": new_ctx.manifest.gate.verdict if new_ctx.manifest.gate else None,
        "counts": diff.get("counts", {}),
        "rows": diff.get("rows", [])[:50],
    }
