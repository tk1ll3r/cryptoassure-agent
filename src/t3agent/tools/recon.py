"""Recon tools: bounded black-box discovery and the surface model the test packs plan from.

The crawler is read-only.  It sends GET requests only and records what it saw; forms and
JS-discovered API paths are *listed*, not submitted.  A rate limit or challenge is recorded,
not evaded.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from urllib.parse import urljoin
import re

from t3agent.agent.registry import obj, tool
from t3agent.core.runs import RunContext
from t3agent.targets.crawl import crawl
from t3agent.targets.profile import ApiOp, get_target
from t3agent.targets.oracle import (
    cleanup_paths_for,
    cleanup_restored,
    diff_fields,
    effect_changed,
    field_value,
    snapshot_from_evidence,
    stable_fields,
)
from t3agent.targets.safety import SAFE_ACTIVE, UNCONSTRAINED, check_write, resolve_operation_mode
from t3agent.targets.surface import IdentityNode, Param, SurfaceModel, classify_tags, make_endpoint, match_endpoint_path, normalise_path, same_origin, url_in_scope
from t3agent.targets.workflow import import_playwright_har
from t3agent.agent.hypotheses import (
    Hypothesis,
    HypothesisQueue,
    _hypothesis_id,
    generate_hypotheses,
    update_coverage,
)

S = {"type": "string"}
I = {"type": "integer"}
B = {"type": "boolean"}
SL = {"type": "array", "items": {"type": "string"}}

MAX_ENDPOINTS_IN_VIEW = 200


def _js_intel_view(js: dict[str, Any], *, asset_limit: int = 20, signal_limit: int = 60) -> dict[str, Any]:
    js = js or {}
    assets = []
    for asset in (js.get("assets") or [])[:asset_limit]:
        assets.append({k: asset.get(k) for k in ("url", "kind", "sha256", "bytes", "vendor", "stack")})
    return {
        "asset_count": len(js.get("assets") or []),
        "assets": assets,
        "signals": (js.get("signals") or [])[:signal_limit],
        "secrets": (js.get("secrets") or [])[:20],
        "endpoints": (js.get("endpoints") or [])[:100],
        "api_calls": (js.get("api_calls") or [])[:120],
        "backend_operations": (js.get("backend_operations") or [])[:80],
        "source_maps": (js.get("source_maps") or [])[:20],
        "stack": js.get("stack") or [],
    }


def _add_profile_endpoints(surface: SurfaceModel, profile: Any) -> None:
    """Add explicitly mapped product operations to the graph without sending requests."""
    svc = profile.service
    if not svc:
        return
    operations = []
    if svc.auth and svc.auth.login:
        operations.append(("login", svc.auth.login))
    for identity in svc.identities:
        if identity.auth.login:
            operations.append((f"login:{identity.id}", identity.auth.login))
    if svc.jwt and svc.jwt.protected:
        operations.append(("jwt-oracle", svc.jwt.protected))
    if svc.jwt and svc.jwt.admin_check:
        operations.append(("jwt-admin-impact", svc.jwt.admin_check))
    if svc.dpop and svc.dpop.protected:
        operations.append(("dpop-oracle", svc.dpop.protected))
    if svc.dpop and svc.dpop.token_url:
        operations.append(("dpop-token", ApiOp(method="POST", path=svc.dpop.token_url, auth=False)))
    if svc.cors_probe:
        operations.append(("cors-probe", svc.cors_probe.request))
    if svc.crypto_api:
        for name in ("encrypt", "decrypt", "field_encrypt", "field_decrypt", "sign", "verify", "token_issue",
                     "token_verify", "session", "key_info", "key_rotate"):
            op = getattr(svc.crypto_api, name, None)
            if op:
                operations.append((f"crypto:{name}", op))
    for sampler in svc.samplers:
        operations.append((f"sampler:{sampler.id}", sampler.request))
    for factory in svc.object_factories:
        operations.append((f"objectfactory:{factory.id}:create", factory.create))
        if factory.read:
            operations.append((f"objectfactory:{factory.id}:read", factory.read))
        if factory.cleanup:
            operations.append((f"objectfactory:{factory.id}:cleanup", factory.cleanup))
    eng = profile.engagement
    for source, op in operations:
        url = urljoin(svc.base_url.rstrip("/") + "/", op.path)
        if not url_in_scope(url, svc.base_url,
                            scope_hosts=eng.scope_hosts if eng else None,
                            scope_paths=eng.scope_paths if eng else None):
            continue
        params = []
        for name in re.findall(r"\{([A-Za-z0-9_]+)\}", urlsplit(op.path).path):
            params.append(Param(name=name, location="path", source="profile"))
        for location, mapping in (("query", getattr(op, "query", {}) or {}),
                                  ("json", getattr(op, "body", {}) or {}),
                                  ("body", getattr(op, "form", {}) or {})):
            params.extend(Param(name=str(name), location=location, source="profile") for name in mapping)
        endpoint = make_endpoint(op.method, url, source="profile", params=params)
        endpoint.auth_hint = "required" if getattr(op, "auth", True) else "unknown"
        endpoint.tags = sorted(set(endpoint.tags) | set(classify_tags(op.method, endpoint.path, endpoint.params)))
        if source == "cors-probe":
            endpoint.tags = sorted(set(endpoint.tags) | {"cors"})
        surface.add(endpoint)


def _surface_view(r: dict[str, Any]) -> dict[str, Any]:
    js = r.get("js_intel") or {}
    return {
        "target_id": r["target_id"],
        "summary": r["summary"],
        "stats": r["stats"],
        "tech": r["tech"],
        "total_endpoints": r["total_endpoints"],
        "endpoints": r["endpoints"][:MAX_ENDPOINTS_IN_VIEW],
        "js_intel": _js_intel_view(js),
        "documents": r["documents"][:30],
    }


def _load_surface(ctx: RunContext, target_id: str) -> SurfaceModel:
    cached = ctx.artifacts.get("surface")
    if isinstance(cached, dict) and cached.get("target_id") == target_id:
        return SurfaceModel.model_validate(cached)
    path = ctx.dir / "surface.json"
    if path.exists():
        return SurfaceModel.model_validate_json(path.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"no surface model for target '{target_id}' in run {ctx.run_id}; call crawl_target first")


@tool(
    "crawl_target",
    "Black-box discovery of a live service: bounded same-host crawl, robots/sitemap/security.txt, "
    "OpenAPI/Swagger/JWKS/OpenID probes, HTML links/forms, JS endpoint extraction, module-graph "
    "recursion, soft-404 detection and source-map hints. Sends only GET requests, never submits a "
    "form and never bypasses a challenge. Produces surface.json for later test packs.",
    obj({"target_id": S, "max_pages": I, "max_depth": I, "include_js": B, "use_auth": B,
         "identity_id": S,
         "probe_common": B, "max_js_files": I, "max_source_maps": I, "max_candidates": I,
         "probe_candidates": B}, ["target_id"]),
    category="recon",
    timeout_s=300.0,
    summarize=lambda r: f"{r['summary']}",
    llm_view=_surface_view,
)
def crawl_target(ctx: RunContext, target_id: str, max_pages: int = 80, max_depth: int = 3,
                 include_js: bool = True, use_auth: bool = True, identity_id: str = "",
                 probe_common: bool = True, max_js_files: int = 80, max_source_maps: int = 5,
                 max_candidates: int = 40, probe_candidates: bool = True) -> dict[str, Any]:
    prof = get_target(target_id)
    if not prof.service:
        raise ValueError(f"target '{target_id}' has no service to crawl")
    max_pages = max(1, min(int(max_pages), 500))
    max_depth = max(0, min(int(max_depth), 6))
    max_js_files = max(0, min(int(max_js_files), 200))
    max_source_maps = max(0, min(int(max_source_maps), 20))
    max_candidates = max(0, min(int(max_candidates), 200))
    ctx.emit("recon", f"crawl {prof.service.base_url} (max_pages={max_pages}, max_depth={max_depth})")
    try:
        surface, stats = crawl(prof, max_pages=max_pages, max_depth=max_depth, include_js=include_js,
                               use_auth=use_auth, identity_id=identity_id, probe_common=probe_common,
                               max_js_files=max_js_files,
                               max_source_maps=max_source_maps, max_candidates=max_candidates,
                               probe_candidates=probe_candidates)
    except Exception as e:
        raise RuntimeError(
            f"crawl of {prof.service.base_url} failed: {type(e).__name__}: {e}. "
            "Next: verify the base URL and engagement window, then retry with a smaller max_pages; "
            "if a surface.json already exists, use get_surface instead of crawling again."
        ) from e
    _add_profile_endpoints(surface, prof)
    surface.stats["endpoints"] = len(surface.endpoints)
    surface.identities = [IdentityNode(id=i.id, role=i.role, source="profile") for i in (prof.service.identities if prof.service else [])]
    if surface.js_intel.get("assets") or surface.js_intel.get("signals"):
        js_rec = ctx.evidence.add(
            kind="observation",
            tool="js_intel",
            tool_version="1.0",
            args={"target_id": target_id, "base_url": prof.service.base_url},
            result=_js_intel_view(surface.js_intel, asset_limit=200, signal_limit=200),
            summary=(f"client intelligence: {len(surface.js_intel.get('assets') or [])} assets, "
                     f"{len(surface.js_intel.get('signals') or [])} signals, "
                     f"{len(surface.js_intel.get('secrets') or [])} secrets"),
            target_id=target_id,
        )
        surface.js_intel["evidence_id"] = js_rec.evidence_id
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.manifest.target_info["surface"] = {k: v for k, v in stats.items() if k not in ("blocked", "errors")}
    ctx.manifest.target_info["surface_blocked"] = stats.get("blocked", [])[:20]
    ctx.manifest.target_info["surface_errors"] = stats.get("errors", [])[:20]
    summary = f"{len(surface.endpoints)} endpoints, {stats.get('pages', 0)} pages, {stats.get('js_files', 0)} JS files"
    if stats.get("js_signals"):
        summary += f", {stats['js_signals']} client signals"
    if stats.get("js_api_calls"):
        summary += f", {stats['js_api_calls']} client API calls"
    if stats.get("candidate_confirmed"):
        summary += f", {stats['candidate_confirmed']}/{stats.get('probed_candidates', 0)} JS candidates confirmed"
    if stats.get("soft_404"):
        summary += f", {stats['soft_404']} soft-404"
    if stats.get("blocked"):
        summary += f", {len(stats['blocked'])} blocked"
    if stats.get("stop_reason"):
        summary += f", stopped: {stats['stop_reason']}"
    ctx.emit("recon", summary)
    return {
        "target_id": target_id,
        "summary": summary,
        "stats": stats,
        "tech": surface.tech,
        "total_endpoints": len(surface.endpoints),
        "endpoints": surface.compact(limit=MAX_ENDPOINTS_IN_VIEW),
        "js_intel": surface.js_intel,
        "documents": surface.documents[:50],
    }


@tool(
    "import_workflow_har",
    "Import a Playwright HAR captured during a real authorized workflow. Keeps same-origin method/path order, "
    "status, parameter names, object IDs and one-way request/response fingerprints; never stores HAR credentials "
    "or bodies. The HAR file must be inside the project workspace.",
    obj({"target_id": S, "har_path": S, "identity_id": S, "role": S, "label": S},
        ["target_id", "har_path"]),
    category="recon",
    timeout_s=30.0,
    summarize=lambda r: f"{r['workflow']['steps']} ordered workflow steps imported",
)
def import_workflow_har_tool(ctx: RunContext, target_id: str, har_path: str, identity_id: str = "",
                             role: str = "unknown", label: str = "Playwright workflow") -> dict[str, Any]:
    prof = get_target(target_id)
    path = Path(har_path).expanduser()
    if not path.is_absolute():
        path = ctx.settings.root / path
    try:
        resolved = path.resolve()
        resolved.relative_to(ctx.settings.root.resolve())
    except (OSError, ValueError):
        raise ValueError("HAR path must resolve inside the project workspace")

    surface_path = ctx.dir / "surface.json"
    if surface_path.exists():
        surface = SurfaceModel.model_validate_json(surface_path.read_text(encoding="utf-8"))
    else:
        surface = SurfaceModel(target_id=target_id, base_url=prof.service.base_url.rstrip("/") if prof.service else "")
    imported, workflow, summary = import_playwright_har(prof, resolved, identity_id=identity_id, role=role, label=label)
    _add_profile_endpoints(surface, prof)
    for endpoint in imported.endpoints:
        surface.add(endpoint)
    known_ids = {identity.id for identity in surface.identities}
    surface.identities.extend(i for i in imported.identities if i.id not in known_ids)
    known_objects = {obj.id: obj for obj in surface.objects}
    for imported_object in imported.objects:
        current = known_objects.get(imported_object.id)
        if current is None:
            surface.objects.append(imported_object)
            known_objects[imported_object.id] = imported_object
            continue
        current.endpoint_paths = list(dict.fromkeys(current.endpoint_paths + imported_object.endpoint_paths))
        current.evidence_ids = list(dict.fromkeys(current.evidence_ids + imported_object.evidence_ids))
        if imported_object.owner_observed:
            current.owner_identity_id = imported_object.owner_identity_id
            current.owner_observed = True
    surface.add_workflow(workflow)
    surface.stats.update(summary)
    surface.stats["endpoints"] = len(surface.endpoints)

    safe_result = {"workflow": workflow.model_dump(mode="json"), "summary": summary,
                   "endpoints_added": len(imported.endpoints), "objects_observed": len(imported.objects)}
    rec = ctx.evidence.add(kind="observation", tool="import_workflow_har", tool_version="1.0",
                           args={"target_id": target_id, "har_sha256": summary["source_sha256"],
                                 "identity_id": identity_id or None, "role": role},
                           result=safe_result, summary=f"imported {summary['steps']} workflow steps", target_id=target_id)
    workflow.evidence_ids.append(rec.evidence_id)
    for identity in surface.identities:
        if identity.id == identity_id:
            identity.evidence_ids = list(dict.fromkeys(identity.evidence_ids + [rec.evidence_id]))
    for obj in surface.objects:
        if obj.owner_identity_id == identity_id and obj.source == "playwright-har":
            obj.evidence_ids = list(dict.fromkeys(obj.evidence_ids + [rec.evidence_id]))
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.save_artifact("workflow", {"workflow": workflow.model_dump(mode="json"), "summary": summary})
    return safe_result


@tool(
    "get_surface",
    "Read the current run's surface model. Filter by tag (crypto, auth, admin, object-id, state-changing, graphql, upload) "
    "and limit the number of endpoints returned.",
    obj({"target_id": S, "tag": S, "limit": I}, ["target_id"]),
    category="recon",
    summarize=lambda r: f"{r['returned']}/{r['total']} endpoints",
)
def get_surface(ctx: RunContext, target_id: str, tag: str = "", limit: int = 200) -> dict[str, Any]:
    try:
        prof = get_target(target_id)
    except KeyError:
        prof = None
    surface = _load_surface(ctx, target_id)
    selected = surface.by_tag(tag, limit=max(1, min(int(limit), 500))) if tag else surface.endpoints[: max(1, min(int(limit), 500))]
    svc = prof.service if prof else None
    factories = []
    for f in (svc.object_factories if svc else []):
        factories.append({
            "id": f.id, "object_type": f.object_type,
            "create": {"method": f.create.method, "path": f.create.path},
            "create_identity_id": f.create_identity_id,
            "read": {"method": f.read.method, "path": f.read.path} if f.read else None,
            "cleanup": {"method": f.cleanup.method, "path": f.cleanup.path} if f.cleanup else None,
        })
    policy = svc.write_policy if svc else None
    return {
        "target_id": target_id,
        "stats": surface.stats,
        "tech": surface.tech,
        "total": len(surface.endpoints),
        "returned": len(selected),
        "js_intel": _js_intel_view(surface.js_intel),
        "identities": [i.model_dump(mode="json") for i in surface.identities],
        "objects": [o.model_dump(mode="json") for o in surface.objects[:200]],
        "object_factories": factories,
        "write_policy": ({"enabled": policy.enabled, "allowed_operations": policy.allowed_operations,
                          "max_writes_per_run": policy.max_writes_per_run,
                          "approval_token_env": policy.approval_token_env} if policy else None),
        "operation_mode": resolve_operation_mode(ctx, prof),
        "workflows": [{"id": w.id, "label": w.label, "identity_id": w.identity_id, "role": w.role,
                       "steps": [s.model_dump(mode="json") for s in w.steps[:500]], "evidence_ids": w.evidence_ids}
                      for w in surface.workflows[:50]],
        "coverage_count": len(surface.coverage),
        "endpoints": [
            {
                "method": e.method,
                "path": e.path,
                "params": [{"name": p.name, "location": p.location, "type": p.type} for p in e.params],
                "auth_hint": e.auth_hint,
                "status": e.status,
                "content_type": e.content_type,
                "tags": e.tags,
                "source": e.source,
            }
            for e in selected
        ],
    }


@tool(
    "read_endpoint",
    "Read one endpoint from the surface model (method + path, path may include {id} or a concrete id). "
    "Returns parameters, auth hint, response metadata and provenance.",
    obj({"target_id": S, "method": S, "path": S}, ["target_id", "method", "path"]),
    category="recon",
    summarize=lambda r: f"{r['endpoint']['method']} {r['endpoint']['path']}",
)
def read_endpoint(ctx: RunContext, target_id: str, method: str, path: str) -> dict[str, Any]:
    surface = _load_surface(ctx, target_id)
    wanted = normalise_path(path)
    for e in surface.endpoints:
        if e.method.upper() == method.upper() and e.path in {path, wanted}:
            return {"target_id": target_id, "endpoint": e.model_dump(mode="json")}
    raise KeyError(f"endpoint {method.upper()} {path} not found in surface model")


def _load_hypotheses(ctx: RunContext, target_id: str) -> HypothesisQueue:
    cached = ctx.artifacts.get("hypotheses")
    if isinstance(cached, dict) and cached.get("target_id") == target_id:
        return HypothesisQueue.model_validate(cached)
    path = ctx.dir / "hypotheses.json"
    if path.exists():
        return HypothesisQueue.model_validate_json(path.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"no hypothesis queue for target '{target_id}'; call generate_hypotheses first")


@tool(
    "generate_hypotheses",
    "Build a ranked, evidence-grounded hypothesis queue and endpoint × identity × pack × object × state coverage from the current surface graph. "
    "Candidates are plans only and never findings.",
    obj({"target_id": S}, ["target_id"]),
    category="hypothesis",
    summarize=lambda r: f"{r['count']} hypotheses ({r['ready']} ready, {r['blocked']} blocked)",
)
def build_hypothesis_queue(ctx: RunContext, target_id: str) -> dict[str, Any]:
    prof = get_target(target_id)
    surface = _load_surface(ctx, target_id)
    mode = resolve_operation_mode(ctx, prof)
    allow_state_change = mode == UNCONSTRAINED or (
        mode == SAFE_ACTIVE and bool((ctx.manifest.options or {}).get("allow_state_change")))
    queue = generate_hypotheses(surface, allow_state_change=allow_state_change, is_lab=prof.is_lab)
    cleanup_configured = bool(prof.service and cleanup_paths_for(prof))
    if not cleanup_configured:
        for hypothesis in queue.hypotheses:
            if hypothesis.kind in {"authz.role_boundary", "authz.object_mutation"}:
                hypothesis.blockers.append("configure a cleanup_paths entry or object_factory.cleanup before state-changing validation")
                hypothesis.status = "blocked"
    preserved_coverage = list(surface.coverage)
    previous_path = ctx.dir / "hypotheses.json"
    if previous_path.exists():
        previous = HypothesisQueue.model_validate_json(previous_path.read_text(encoding="utf-8"))
        preserved_coverage.extend(previous.coverage)
        current_by_id = {h.hypothesis_id: h for h in queue.hypotheses}
        for old in previous.hypotheses:
            if old.hypothesis_id in current_by_id:
                fresh = current_by_id[old.hypothesis_id]
                fresh.evidence_ids = list(dict.fromkeys(old.evidence_ids + fresh.evidence_ids))
                # Keep validator outcomes across queue rebuilds. Human planning notes
                # also persist when the candidate is still actionable; stale config
                # blockers are recalculated from the current target profile.
                if old.status in {"tested", "confirmed", "rejected"}:
                    fresh.status = old.status
                    fresh.validation = old.validation
                elif fresh.status != "blocked" and old.status in {"planned", "skipped"}:
                    fresh.status = old.status
                    fresh.validation = old.validation
                elif fresh.status == "blocked" and old.status == "blocked":
                    fresh.blockers = list(dict.fromkeys(fresh.blockers + old.blockers))
                    if old.validation.get("last_note"):
                        fresh.validation = {**fresh.validation, "last_note": old.validation["last_note"]}
                elif old.status == "blocked" and old.validation.get("last_note"):
                    # Preserve an explicit agent/operator block when no new profile
                    # blocker explains it; auto-generated blockers can then clear.
                    fresh.status = "blocked"
                    fresh.blockers = list(dict.fromkeys(fresh.blockers + old.blockers))
                    fresh.validation = {**fresh.validation, "last_note": old.validation["last_note"]}
            elif old.source == "llm":
                queue.hypotheses.append(old)
    for cell in queue.coverage:
        old_cells = [c for c in preserved_coverage
                     if (c.endpoint, c.identity_id, c.pack, c.object_id) ==
                        (cell.endpoint, cell.identity_id, cell.pack, cell.object_id)
                     and (c.state == cell.state or c.state is None or cell.state is None)]
        if old_cells:
            rank = {"untested": 0, "skipped": 1, "blocked": 2, "tested": 3}
            best = max(old_cells, key=lambda c: rank.get(c.status, 0))
            cell.status = best.status
            reasons = list(dict.fromkeys(c.reason for c in old_cells if c.reason))
            cell.reason = "; ".join(reasons)[:500]
            cell.evidence_ids = list(dict.fromkeys(
                cell.evidence_ids + [eid for old_cell in old_cells for eid in old_cell.evidence_ids]
            ))
    queue.hypotheses.sort(key=lambda h: (-h.priority, h.hypothesis_id))
    surface.coverage = queue.coverage
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    rec = ctx.evidence.add(kind="observation", tool="generate_hypotheses", tool_version="1.0",
                           args={"target_id": target_id, "allow_state_change": allow_state_change},
                           result=queue.model_dump(mode="json"),
                           summary=f"generated {len(queue.hypotheses)} hypotheses over {len(queue.coverage)} coverage cells",
                           target_id=target_id)
    for hypothesis in queue.hypotheses:
        hypothesis.evidence_ids.append(rec.evidence_id)
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    return {"target_id": target_id, "count": len(queue.hypotheses),
            "ready": sum(h.status == "pending" for h in queue.hypotheses),
            "blocked": sum(h.status == "blocked" for h in queue.hypotheses),
            "hypotheses": [h.model_dump(mode="json") for h in queue.hypotheses],
            "coverage_count": len(queue.coverage), "evidence_id": rec.evidence_id}


@tool(
    "get_hypotheses",
    "Read the ranked hypothesis queue and endpoint × identity × pack × object × state coverage. Candidates are not findings.",
    obj({"target_id": S, "status": S, "limit": I}, ["target_id"]),
    category="hypothesis",
    summarize=lambda r: f"{r['returned']}/{r['total']} hypotheses",
)
def get_hypotheses(ctx: RunContext, target_id: str, status: str = "", limit: int = 100) -> dict[str, Any]:
    queue = _load_hypotheses(ctx, target_id)
    items = [h for h in queue.hypotheses if not status or h.status == status]
    cap = max(1, min(int(limit), 500))
    return {"target_id": target_id, "total": len(queue.hypotheses), "returned": min(cap, len(items)),
            "hypotheses": [h.model_dump(mode="json") for h in items[:cap]],
            "coverage": [c.model_dump(mode="json") for c in queue.coverage[:2000]]}


@tool(
    "queue_hypothesis",
    "Add a testable hypothesis derived from observed evidence. It remains pending until a deterministic validator confirms it.",
    obj({"target_id": S, "kind": S, "title": S, "statement": S, "endpoint_keys": SL,
         "identity_ids": SL, "object_ids": SL, "states": SL, "impact": I, "likelihood": I, "cost": I,
         "prerequisites": SL, "plan": SL, "evidence_ids": SL},
        ["target_id", "kind", "title", "statement", "endpoint_keys", "impact", "likelihood", "cost"]),
    category="hypothesis",
    summarize=lambda r: f"queued {r['hypothesis']['hypothesis_id']} (priority {r['hypothesis']['priority']})",
)
def queue_hypothesis(ctx: RunContext, target_id: str, kind: str, title: str, statement: str,
                     endpoint_keys: list[str], impact: int, likelihood: int, cost: int,
                     identity_ids: list[str] | None = None, object_ids: list[str] | None = None,
                     states: list[str] | None = None, prerequisites: list[str] | None = None,
                     plan: list[str] | None = None, evidence_ids: list[str] | None = None) -> dict[str, Any]:
    surface = _load_surface(ctx, target_id)
    known_endpoints = {f"{e.method.upper()} {e.path}" for e in surface.endpoints}
    missing = sorted(set(endpoint_keys) - known_endpoints)
    if not endpoint_keys or missing:
        raise ValueError(f"hypothesis endpoints must be observed in the surface; missing={missing}")
    known_identity_ids = {i.id for i in surface.identities}
    unknown_identities = sorted(set(identity_ids or []) - known_identity_ids)
    if unknown_identities:
        raise ValueError(f"unknown test identities: {unknown_identities}")
    known_evidence = ctx.evidence.ids()
    missing_evidence = sorted(set(evidence_ids or []) - known_evidence)
    if missing_evidence:
        raise ValueError(f"unknown evidence ids: {missing_evidence}")
    for evidence_id in evidence_ids or []:
        rec = ctx.evidence.get(evidence_id)
        if rec and rec.target_id not in (None, target_id):
            raise ValueError(f"evidence '{evidence_id}' belongs to another target")
    if not all(1 <= int(n) <= 5 for n in (impact, likelihood, cost)):
        raise ValueError("impact, likelihood and cost must be between 1 and 5")
    queue = _load_hypotheses(ctx, target_id) if (ctx.dir / "hypotheses.json").exists() else HypothesisQueue(target_id=target_id)
    hypothesis = Hypothesis(
        hypothesis_id=_hypothesis_id(kind, endpoint_keys, identity_ids),
        kind=kind[:100],
        title=title[:200],
        statement=statement[:2000],
        endpoint_keys=list(dict.fromkeys(endpoint_keys)),
        identity_ids=list(dict.fromkeys(identity_ids or [])),
        object_ids=list(dict.fromkeys(object_ids or [])),
        states=list(dict.fromkeys(states or [])),
        impact=impact,
        likelihood=likelihood,
        cost=cost,
        priority=round(impact * likelihood / cost, 2),
        prerequisites=(prerequisites or [])[:20],
        plan=(plan or [])[:20],
        evidence_ids=list(dict.fromkeys(evidence_ids or [])),
        source="llm",
    )
    for object_id in hypothesis.object_ids:
        if object_id not in {o.id for o in surface.objects}:
            raise ValueError(f"object id '{object_id}' was not observed in the workflow graph")
    for identity_id in hypothesis.identity_ids:
        if identity_id not in known_identity_ids:
            raise ValueError(f"identity '{identity_id}' was not observed in the target profile")
    for i, current in enumerate(queue.hypotheses):
        if current.hypothesis_id == hypothesis.hypothesis_id:
            queue.hypotheses[i] = hypothesis
            break
    else:
        queue.hypotheses.append(hypothesis)
    queue.hypotheses.sort(key=lambda h: (-h.priority, h.hypothesis_id))
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    return {"hypothesis": hypothesis.model_dump(mode="json")}


@tool(
    "update_hypothesis",
    "Mark a candidate planned, blocked or skipped with a reason. Only validators can set tested, confirmed or rejected.",
    obj({"target_id": S, "hypothesis_id": S, "status": S, "reason": S}, ["target_id", "hypothesis_id", "status", "reason"]),
    category="hypothesis",
)
def update_hypothesis(ctx: RunContext, target_id: str, hypothesis_id: str, status: str, reason: str) -> dict[str, Any]:
    if status not in {"planned", "blocked", "skipped"}:
        raise ValueError("status must be planned, blocked or skipped; validation status is deterministic")
    queue = _load_hypotheses(ctx, target_id)
    hypothesis = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not hypothesis:
        raise KeyError(hypothesis_id)
    if hypothesis.status in {"confirmed", "rejected"}:
        raise ValueError(f"terminal hypothesis status '{hypothesis.status}' cannot be changed")
    hypothesis.status = status
    if status in {"blocked", "skipped"}:
        hypothesis.blockers = list(dict.fromkeys(hypothesis.blockers + [reason[:500]]))
    else:
        hypothesis.blockers = []
    hypothesis.validation["last_note"] = reason[:1000]
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    return {"hypothesis": hypothesis.model_dump(mode="json")}


def _response_value(result: dict[str, Any], path: str) -> Any:
    try:
        value: Any = json.loads(result.get("body") or "")
    except (ValueError, TypeError):
        return None
    for part in path.split(".") if path else []:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _http_evidence(ctx: RunContext, evidence_id: str, target_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    record = ctx.evidence.get(evidence_id)
    if (not record or record.kind != "tool_call"
            or record.tool not in {"http_request", "create_test_object", "cleanup_test_object"}
            or record.target_id != target_id):
        raise ValueError(f"evidence '{evidence_id}' is not an HTTP request for target '{target_id}'")
    args = record.args or {}
    result = ctx.evidence.load_result(evidence_id)
    if not isinstance(result, dict) or not isinstance(result.get("request"), dict):
        raise ValueError(f"evidence '{evidence_id}' lacks a request observation")
    return args, result


@tool(
    "observe_object",
    "Register an object created by a configured test identity. Requires an earlier successful POST http_request whose "
    "redacted response contains the same object id; this supplies ownership evidence for later authz hypotheses.",
    obj({"target_id": S, "evidence_id": S, "object_id": S, "object_type": S, "match_path": S},
        ["target_id", "evidence_id", "object_id"]),
    category="hypothesis",
    summarize=lambda r: f"registered object {r['object']['id']} for {r['object']['owner_identity_id']}",
)
def observe_object(ctx: RunContext, target_id: str, evidence_id: str, object_id: str,
                   object_type: str = "object", match_path: str = "id") -> dict[str, Any]:
    from t3agent.targets.surface import ObjectNode

    prof = get_target(target_id)
    args, result = _http_evidence(ctx, evidence_id, target_id)
    identity_id = str(args.get("identity_id") or "")
    configured_ids = {i.id for i in (prof.service.identities if prof.service else [])}
    if identity_id not in configured_ids:
        raise ValueError("object creation evidence must use a configured test identity")
    if str(args.get("method") or "").upper() != "POST" or not 200 <= int(result.get("status") or 0) < 300:
        raise ValueError("object creation evidence must be a successful POST")
    response_id = _response_value(result, match_path)
    if str(response_id) != object_id:
        raise ValueError(f"response field '{match_path}' does not match object_id")
    path = urlsplit(str(args.get("url") or "")).path or "/"
    if not any(e.method.upper() == "POST" and e.path == normalise_path(path) for e in _load_surface(ctx, target_id).endpoints):
        raise ValueError("creation endpoint must be present in the observed surface")
    surface = _load_surface(ctx, target_id)
    related_paths = [normalise_path(path)]
    plural = object_type.lower() + "s"
    singular = object_type.lower().rstrip("s")
    for endpoint in surface.endpoints:
        if "object-id" not in endpoint.tags:
            continue
        segments = [part.lower() for part in endpoint.path.split("/") if part]
        if any(part.rstrip("s") == singular for part in segments):
            related_paths.append(endpoint.path)
    node = next((o for o in surface.objects if o.id == object_id), None)
    if node:
        node.owner_identity_id = identity_id
        node.owner_observed = True
        node.object_type = object_type or node.object_type
        node.endpoint_paths = list(dict.fromkeys(node.endpoint_paths + related_paths))
        node.evidence_ids = list(dict.fromkeys(node.evidence_ids + [evidence_id]))
    else:
        node = ObjectNode(id=object_id, object_type=object_type, owner_identity_id=identity_id,
                          owner_observed=True, endpoint_paths=list(dict.fromkeys(related_paths)),
                          source="validated-http-response", evidence_ids=[evidence_id])
        surface.objects.append(node)
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    return {"object": node.model_dump(mode="json"), "creation_evidence_id": evidence_id}


def _json_path(value: Any, path: str) -> Any:
    for part in path.split(".") if path else []:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _http_result(r: Any, identity_id: str, fingerprint: str) -> dict[str, Any]:
    from t3agent.agent.toolset import _safe_http_body

    return {
        "request": {"method": r.request.method, "path": r.request.url.path, "url": str(r.request.url),
                    "identity_id": identity_id or "default", "fingerprint": fingerprint},
        "status": r.status_code,
        "headers": safe_headers(r.headers),
        "body_sha256": hashlib.sha256(r.content).hexdigest(),
        "body": _safe_http_body(r.text),
    }


@tool(
    "create_test_object",
    "Create a disposable object with a configured object_factory and register its owner. The create operation "
    "must use a configured test identity and stay inside scope; the run's operation mode decides whether writes "
    "are allowed.",
    obj({"target_id": S, "factory_id": S}, ["target_id", "factory_id"]),
    read_only=False,
    category="hypothesis",
    summarize=lambda r: f"created {r.get('object_id') or 'no object'} (HTTP {r.get('status')})",
)
def create_test_object(ctx: RunContext, target_id: str, factory_id: str) -> dict[str, Any]:
    from t3agent.targets.client import ProductClient

    prof = get_target(target_id)
    if not prof.service:
        raise ValueError(f"target '{target_id}' has no configured service")
    factory = next((f for f in prof.service.object_factories if f.id == factory_id), None)
    if not factory:
        raise ValueError(f"unknown object_factory '{factory_id}'")
    identities = {i.id: i for i in prof.service.identities}
    owner = identities.get(factory.create_identity_id)
    if not owner:
        raise ValueError("object_factory.create_identity_id must name a configured test identity")
    url = urljoin(prof.service.base_url.rstrip("/") + "/", factory.create.path)
    eng = prof.engagement
    if not url_in_scope(url, prof.service.base_url,
                        scope_hosts=eng.scope_hosts if eng else None,
                        scope_paths=eng.scope_paths if eng else None):
        raise ValueError("object factory create operation is outside the authorized scope")
    ok, reason = check_write(ctx, prof, factory.create.method, urlsplit(url).path or "/")
    if not ok:
        raise ValueError(reason)
    fingerprint = hashlib.sha256(json.dumps(
        {"factory": factory.id, "method": factory.create.method, "url": url, "identity": owner.id},
        sort_keys=True,
    ).encode()).hexdigest()
    with ProductClient(prof, identity_id=owner.id) as pc:
        r, data = pc.call_op(factory.create)
    result = _http_result(r, owner.id, fingerprint)
    rec = ctx.evidence.add(kind="tool_call", tool="create_test_object", tool_version="1.0",
                           args={"target_id": target_id, "factory_id": factory.id, "identity_id": owner.id},
                           result=result, summary=f"object factory '{factory.id}' create HTTP {r.status_code}",
                           target_id=target_id)
    if not 200 <= r.status_code < 300:
        return {"created": False, "status": r.status_code, "evidence_id": rec.evidence_id,
                "summary": f"object factory create was not accepted (HTTP {r.status_code})"}
    object_id = _json_path(data, factory.id_path)
    if object_id in (None, ""):
        return {"created": False, "status": r.status_code, "evidence_id": rec.evidence_id,
                "summary": f"create response has no object id at '{factory.id_path}'"}
    object_id = str(object_id)
    surface = _load_surface(ctx, target_id)
    node = next((o for o in surface.objects if o.id == object_id), None)
    if node is None:
        node = ObjectNode(id=object_id, object_type=factory.object_type, source="object-factory")
        surface.objects.append(node)
    node.owner_identity_id = owner.id
    node.owner_observed = True
    node.ownership_confidence = "observed"
    node.lifecycle = "active"
    node.tenant_id = owner.tenant
    node.created_by_evidence = list(dict.fromkeys(node.created_by_evidence + [rec.evidence_id]))
    node.cleanup_endpoint = factory.cleanup.path if factory.cleanup else None
    related = [normalise_path(urlsplit(url).path or "/")]
    for op in (factory.read, factory.cleanup):
        if op:
            related.append(normalise_path(urlsplit(urljoin(prof.service.base_url.rstrip("/") + "/", op.path)).path))
    node.endpoint_paths = list(dict.fromkeys(node.endpoint_paths + related))
    node.evidence_ids = list(dict.fromkeys(node.evidence_ids + [rec.evidence_id]))
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.cache.setdefault("created_objects", []).append(
        {"target_id": target_id, "factory_id": factory.id, "object_id": object_id}
    )
    return {"created": True, "status": r.status_code, "evidence_id": rec.evidence_id,
            "object_id": object_id, "object": node.model_dump(mode="json"),
            "summary": f"created disposable {factory.object_type} '{object_id}' as '{owner.id}'"}


@tool(
    "cleanup_test_object",
    "Run the object_factory cleanup operation (or the configured cleanup_path) for a disposable object. "
    "A non-2xx cleanup is reported, never hidden; the run's operation mode decides whether writes are allowed.",
    obj({"target_id": S, "factory_id": S, "object_id": S},
        ["target_id", "factory_id", "object_id"]),
    read_only=False,
    category="hypothesis",
    summarize=lambda r: f"cleanup HTTP {r.get('status')} for {r.get('object_id')}",
)
def cleanup_test_object(ctx: RunContext, target_id: str, factory_id: str, object_id: str) -> dict[str, Any]:
    from t3agent.targets.client import ProductClient

    prof = get_target(target_id)
    if not prof.service:
        raise ValueError(f"target '{target_id}' has no configured service")
    factory = next((f for f in prof.service.object_factories if f.id == factory_id), None)
    if not factory:
        raise ValueError(f"unknown object_factory '{factory_id}'")
    identities = {i.id: i for i in prof.service.identities}
    cleanup_identity = factory.cleanup_identity_id or factory.create_identity_id
    if cleanup_identity not in identities:
        raise ValueError("object_factory.cleanup_identity_id must name a configured test identity")
    if factory.cleanup:
        op = factory.cleanup
    elif prof.service.cleanup_paths:
        op = ApiOp(method="POST", path=prof.service.cleanup_paths[0], body={"object_id": "{object_id}"})
    else:
        raise ValueError("object_factory has no cleanup operation and the service has no cleanup_paths")
    url = urljoin(prof.service.base_url.rstrip("/") + "/", op.path)
    eng = prof.engagement
    if not url_in_scope(url, prof.service.base_url,
                        scope_hosts=eng.scope_hosts if eng else None,
                        scope_paths=eng.scope_paths if eng else None):
        raise ValueError("object factory cleanup operation is outside the authorized scope")
    ok, reason = check_write(ctx, prof, op.method, urlsplit(url).path or "/")
    if not ok:
        raise ValueError(reason)
    fingerprint = hashlib.sha256(json.dumps(
        {"factory": factory.id, "method": op.method, "url": url, "identity": cleanup_identity, "object_id": object_id},
        sort_keys=True,
    ).encode()).hexdigest()
    with ProductClient(prof, identity_id=cleanup_identity) as pc:
        r, _ = pc.call_op(op, params={"object_id": object_id, "id": object_id})
    result = _http_result(r, cleanup_identity, fingerprint)
    rec = ctx.evidence.add(kind="tool_call", tool="cleanup_test_object", tool_version="1.0",
                           args={"target_id": target_id, "factory_id": factory.id, "identity_id": cleanup_identity,
                                 "object_id": object_id},
                           result=result, summary=f"object factory '{factory.id}' cleanup HTTP {r.status_code}",
                           target_id=target_id)
    cleaned = 200 <= r.status_code < 300
    if cleaned:
        surface = _load_surface(ctx, target_id)
        node = next((o for o in surface.objects if o.id == object_id), None)
        if node:
            node.lifecycle = "deleted"
            node.cleanup_endpoint = op.path
            node.evidence_ids = list(dict.fromkeys(node.evidence_ids + [rec.evidence_id]))
            ctx.save_artifact("surface", surface.model_dump(mode="json"))
        ctx.cache["created_objects"] = [
            item for item in (ctx.cache.get("created_objects") or [])
            if not (item.get("target_id") == target_id and item.get("object_id") == object_id)
        ]
    return {"cleaned": cleaned, "status": r.status_code, "evidence_id": rec.evidence_id,
            "object_id": object_id, "cleanup_path": normalise_path(urlsplit(url).path),
            "summary": ("cleanup completed" if cleaned else f"cleanup failed with HTTP {r.status_code}")}


def cleanup_created_objects(ctx: RunContext) -> list[dict[str, Any]]:
    """Finalizer: clean up every test object this run created and still owns."""
    from t3agent.agent.registry import ToolRegistry

    pending = list(ctx.cache.get("created_objects") or [])
    if not pending:
        return []
    reg = ToolRegistry()
    results: list[dict[str, Any]] = []
    for item in pending:
        try:
            out = reg.invoke(ctx, "cleanup_test_object", {
                "target_id": item["target_id"], "factory_id": item["factory_id"],
                "object_id": item["object_id"],
            }, caller="finalizer", target_id=item["target_id"])
            results.append({"object_id": item["object_id"], "ok": out.ok,
                            "error": out.error, "result": out.result})
        except Exception as e:  # pragma: no cover - defensive finalizer
            results.append({"object_id": item["object_id"], "ok": False, "error": f"{type(e).__name__}: {e}"})
    return results


@tool(
    "snapshot_state",
    "Create a redacted stable-field snapshot from an earlier HTTP evidence id. Values are stored as SHA-256 "
    "digests, never raw; use it before and after a mutation to prove an effect.",
    obj({"target_id": S, "evidence_id": S, "object_id": S}, ["target_id", "evidence_id"]),
    category="hypothesis",
    summarize=lambda r: f"snapshot HTTP {r['status']} ({len(r['fields'])} fields)",
)
def snapshot_state(ctx: RunContext, target_id: str, evidence_id: str, object_id: str = "") -> dict[str, Any]:
    _http_evidence(ctx, evidence_id, target_id)
    snap = snapshot_from_evidence(ctx, evidence_id, object_id=object_id or None)
    return snap.model_dump(mode="json")


@tool(
    "verify_effect",
    "Compare a control and a mutation response at one JSON effect path. Returns whether the selected field "
    "changed and the stable-field diff; it does not create a finding.",
    obj({"target_id": S, "before_evidence_id": S, "after_evidence_id": S, "effect_path": S},
        ["target_id", "before_evidence_id", "after_evidence_id", "effect_path"]),
    category="hypothesis",
    summarize=lambda r: f"effect {'changed' if r['changed'] else 'unchanged'} at {r['effect_path']}",
)
def verify_effect(ctx: RunContext, target_id: str, before_evidence_id: str, after_evidence_id: str,
                  effect_path: str) -> dict[str, Any]:
    _, before = _http_evidence(ctx, before_evidence_id, target_id)
    _, after = _http_evidence(ctx, after_evidence_id, target_id)
    before_snap = snapshot_from_evidence(ctx, before_evidence_id)
    after_snap = snapshot_from_evidence(ctx, after_evidence_id)
    changed = effect_changed(before.get("body"), after.get("body"), effect_path)
    diff = diff_fields(before_snap, after_snap)
    return {"changed": changed, "effect_path": effect_path,
            "before_value_sha256": stable_fields(before.get("body")).get(effect_path),
            "after_value_sha256": stable_fields(after.get("body")).get(effect_path),
            "stable_diff": diff.model_dump(mode="json")}


@tool(
    "verify_cleanup",
    "Check that a cleanup request was accepted and the post-cleanup state matches the pre-test snapshot. "
    "A failed cleanup makes the test tested, not a confirmed finding.",
    obj({"target_id": S, "before_evidence_id": S, "cleanup_evidence_id": S, "after_evidence_id": S},
        ["target_id", "before_evidence_id", "cleanup_evidence_id", "after_evidence_id"]),
    category="hypothesis",
    summarize=lambda r: f"cleanup {'verified' if r['verified'] else 'not verified'}",
)
def verify_cleanup(ctx: RunContext, target_id: str, before_evidence_id: str,
                   cleanup_evidence_id: str, after_evidence_id: str) -> dict[str, Any]:
    _, cleanup = _http_evidence(ctx, cleanup_evidence_id, target_id)
    _, after = _http_evidence(ctx, after_evidence_id, target_id)
    before_snap = snapshot_from_evidence(ctx, before_evidence_id)
    after_snap = snapshot_from_evidence(ctx, after_evidence_id)
    restored = cleanup_restored(before_snap, after_snap)
    status_ok = 200 <= int(cleanup.get("status") or 0) < 300 and 200 <= int(after.get("status") or 0) < 300
    return {"verified": bool(status_ok and restored), "cleanup_status": int(cleanup.get("status") or 0),
            "post_cleanup_status": int(after.get("status") or 0), "restored": restored,
            "stable_diff": diff_fields(before_snap, after_snap).model_dump(mode="json")}


@tool(
    "validate_role_boundary",
    "Deterministically validate a missing admin authorization check. Requires an admin control, two repeated successful "
    "requests by a configured non-admin identity for the same observed admin-owned object, a response effect field that "
    "changes on both probes, and a later successful request to a configured cleanup_paths endpoint. A 2xx alone is not proof.",
    obj({"target_id": S, "hypothesis_id": S, "admin_evidence_id": S, "probe_evidence_ids": SL,
         "cleanup_evidence_id": S, "object_path": S, "effect_path": S},
        ["target_id", "hypothesis_id", "admin_evidence_id", "probe_evidence_ids",
         "cleanup_evidence_id", "object_path", "effect_path"]),
    category="hypothesis",
    summarize=lambda r: r["summary"],
)
def validate_role_boundary(ctx: RunContext, target_id: str, hypothesis_id: str, admin_evidence_id: str,
                           probe_evidence_ids: list[str], cleanup_evidence_id: str,
                           object_path: str = "id", effect_path: str = "") -> dict[str, Any]:
    from t3agent.agent.findings import make_finding

    prof = get_target(target_id)
    if not prof.service or len(probe_evidence_ids) < 2:
        raise ValueError("role validation requires a service profile and two repeated non-admin probes")
    roles = {i.id: i.role.lower() for i in prof.service.identities}
    admin_args, admin_result = _http_evidence(ctx, admin_evidence_id, target_id)
    admin_id = str(admin_args.get("identity_id") or "")
    admin_method = str(admin_args.get("method") or "").upper()
    admin_url = str(admin_args.get("url") or "")
    if roles.get(admin_id) != "admin":
        raise ValueError("control request must use a configured admin identity")
    if admin_method not in {"POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError("role boundary validation expects a state-changing operation with a direct effect oracle")
    admin_status = int(admin_result.get("status") or 0)
    if not 200 <= admin_status < 300:
        raise ValueError(f"admin control was not accepted (HTTP {admin_status})")
    admin_path = urlsplit(admin_url).path or "/"
    surface = _load_surface(ctx, target_id)
    endpoint_path = match_endpoint_path(admin_path, [e.path for e in surface.endpoints if e.method.upper() == admin_method])
    endpoint_key = f"{admin_method} {endpoint_path or normalise_path(admin_path)}"
    queue = _load_hypotheses(ctx, target_id)
    candidate = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not candidate or candidate.kind != "authz.role_boundary" or endpoint_key not in candidate.endpoint_keys:
        raise ValueError("hypothesis_id must describe this observed admin endpoint")
    parts = urlsplit(admin_url)
    object_ids = set((parts.path or "").split("/")) | {v for k, v in parse_qsl(parts.query) if "id" in k.lower()}
    object_node = next((o for o in surface.objects if o.id in object_ids), None)
    if not object_node or not object_node.owner_observed or roles.get(object_node.owner_identity_id or "") != "admin":
        raise ValueError("admin control must reference a disposable object observed as created by an admin")

    probes = []
    for evidence_id in probe_evidence_ids:
        args, result = _http_evidence(ctx, evidence_id, target_id)
        identity_id = str(args.get("identity_id") or "")
        if roles.get(identity_id) in (None, "admin"):
            raise ValueError("probe requests must use a configured non-admin identity")
        if str(args.get("method") or "").upper() != admin_method or str(args.get("url") or "") != admin_url:
            raise ValueError("admin control and non-admin probes must use the exact same method and object URL")
        probes.append((evidence_id, identity_id, result))
    probe_ids = {identity_id for _, identity_id, _ in probes}
    if len(probe_ids) != 1:
        raise ValueError("repeat the same non-admin identity for a reproducible control")
    statuses = [int(result.get("status") or 0) for _, _, result in probes]
    admin_object = _response_value(admin_result, object_path)
    probe_objects = [_response_value(result, object_path) for _, _, result in probes]
    admin_effect = _response_value(admin_result, effect_path) if effect_path else None
    probe_effects = [_response_value(result, effect_path) if effect_path else None for _, _, result in probes]
    if not effect_path:
        raise ValueError("effect_path is required; select a response field that changes when the operation takes effect")
    if str(admin_object) != object_node.id or any(str(value) != object_node.id for value in probe_objects):
        raise ValueError(f"object_path '{object_path}' must identify the same observed object in every response")
    effect_observed = (admin_effect not in (None, "")
                       and all(value not in (None, "") for value in probe_effects)
                       and all(value != admin_effect for value in probe_effects)
                       and len(set(map(str, probe_effects))) == len(probe_effects))

    cleanup_args, cleanup_result = _http_evidence(ctx, cleanup_evidence_id, target_id)
    cleanup_identity = str(cleanup_args.get("identity_id") or "")
    cleanup_method = str(cleanup_args.get("method") or "").upper()
    cleanup_path = normalise_path(urlsplit(str(cleanup_args.get("url") or "")).path)
    allowed_cleanup = {normalise_path(p) for p in prof.service.cleanup_paths}
    probe_records = [ctx.evidence.get(eid) for eid in probe_evidence_ids]
    if roles.get(cleanup_identity) != "admin" or cleanup_method not in {"POST", "DELETE"} or cleanup_path not in allowed_cleanup:
        raise ValueError("cleanup evidence must use the admin identity and a configured cleanup_paths endpoint")
    if not 200 <= int(cleanup_result.get("status") or 0) < 300:
        raise ValueError("cleanup operation did not complete successfully")
    if any(rec is None or rec.seq >= (ctx.evidence.get(cleanup_evidence_id).seq) for rec in probe_records):
        raise ValueError("cleanup must occur after all non-admin probes")

    accepted = all(200 <= status < 300 for status in statuses)
    confirmed = accepted and effect_observed
    evidence_ids = [admin_evidence_id, *probe_evidence_ids, cleanup_evidence_id]
    candidate.status = "confirmed" if confirmed else "rejected"
    candidate.evidence_ids = list(dict.fromkeys(candidate.evidence_ids + evidence_ids))
    if accepted and not effect_observed:
        candidate.status = "tested"
    candidate.validation = {"admin_control_status": admin_status, "non_admin_statuses": statuses,
                            "object_path": object_path, "object_values_match": admin_object == object_node.id and all(v == object_node.id for v in probe_objects),
                            "effect_path": effect_path,
                            "admin_effect_sha256": hashlib.sha256(str(admin_effect).encode()).hexdigest() if admin_effect is not None else None,
                            "probe_effect_sha256": [hashlib.sha256(str(v).encode()).hexdigest() if v is not None else None for v in probe_effects],
                            "effect_observed": effect_observed,
                            "cleanup_status": int(cleanup_result.get("status") or 0), "cleanup_path": cleanup_path}
    update_coverage(queue, endpoint=endpoint_key, identity_id=admin_id, object_id=object_node.id,
                    status="tested", reason="admin control and cleanup completed", evidence_ids=[admin_evidence_id, cleanup_evidence_id], pack="authz")
    for identity_id in probe_ids:
        update_coverage(queue, endpoint=endpoint_key, identity_id=identity_id, object_id=object_node.id,
                        status="tested", reason="repeated non-admin authorization oracle", evidence_ids=probe_evidence_ids, pack="authz")
    surface.coverage = queue.coverage
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))

    finding_id = None
    if confirmed:
        probe_identity = next(iter(probe_ids))
        poc = {"replayable": True, "object_id": object_node.id, "admin_identity_id": admin_id,
               "probe_identity_id": probe_identity, "endpoint": endpoint_key,
               "object_path": object_path, "object_values": [admin_object, *probe_objects],
               "effect_path": effect_path,
               "effect_sha256": [hashlib.sha256(str(v).encode()).hexdigest() for v in [admin_effect, *probe_effects]],
               "admin_status": admin_status, "probe_statuses": statuses,
               "cleanup": {"path": cleanup_path, "status": int(cleanup_result.get("status") or 0),
                           "evidence_id": cleanup_evidence_id},
               "evidence_ids": evidence_ids}
        finding = make_finding(ctx, weakness="missing_admin_authorization",
                               title=f"Non-admin accepted by admin operation {endpoint_key}",
                               description=f"Admin control returned HTTP {admin_status}; non-admin identity '{probe_identity}' "
                                           f"received successful responses {statuses} for admin-owned object '{object_node.id}'. "
                                           f"The configured cleanup operation completed afterward.",
                               target_id=target_id, evidence_ids=evidence_ids, detectors=["HYP-AUTHZ-ROLE"],
                               confidence="high", severity="high",
                               extra={"hypothesis_id": hypothesis_id, "object_id": object_node.id, "poc": poc})
        ctx.add_finding(finding)
        finding_id = finding.finding_id
    return {"confirmed": confirmed, "finding_id": finding_id,
            "summary": ("confirmed missing admin authorization with observed effect and cleanup" if confirmed else
                        "non-admin operation was denied" if not accepted else
                        "non-admin response was accepted but the selected effect oracle did not confirm a state change"),
            "admin_status": admin_status, "probe_statuses": statuses, "cleanup_status": int(cleanup_result.get("status") or 0),
            "evidence_ids": evidence_ids}


@tool(
    "validate_cross_identity",
    "Deterministically validate an IDOR/BOLA sequence using prior http_request evidence. Requires an owner control plus two "
    "repeated GET/HEAD requests by another configured identity for the same observed object; creates a finding only when "
    "both cross-identity responses expose the control response or the selected stable JSON field.",
    obj({"target_id": S, "hypothesis_id": S, "owner_evidence_id": S, "probe_evidence_ids": SL, "match_path": S, "cross_tenant": B},
        ["target_id", "hypothesis_id", "owner_evidence_id", "probe_evidence_ids"]),
    category="hypothesis",
    summarize=lambda r: r["summary"],
)
def validate_cross_identity(ctx: RunContext, target_id: str, owner_evidence_id: str,
                            probe_evidence_ids: list[str], hypothesis_id: str = "",
                            match_path: str = "", cross_tenant: bool = False) -> dict[str, Any]:
    from t3agent.agent.findings import make_finding

    prof = get_target(target_id)
    configured_ids = {i.id for i in (prof.service.identities if prof.service else [])}
    if not hypothesis_id:
        raise ValueError("provide a hypothesis_id from generate_hypotheses")
    if len(probe_evidence_ids) < 2:
        raise ValueError("at least two repeated cross-identity requests are required")
    owner_args, owner_result = _http_evidence(ctx, owner_evidence_id, target_id)
    owner_identity = str(owner_args.get("identity_id") or "")
    owner_url = str(owner_args.get("url") or "")
    owner_method = str(owner_args.get("method") or "").upper()
    if owner_identity not in configured_ids:
        raise ValueError("owner control must use an explicitly configured test identity")
    if owner_method not in {"GET", "HEAD"}:
        raise ValueError("cross-identity validator accepts read-only GET/HEAD controls")
    owner_status = int(owner_result.get("status") or 0)
    if not 200 <= owner_status < 300:
        raise ValueError(f"owner control was not accepted (HTTP {owner_status})")
    parts = urlsplit(owner_url)
    path = parts.path or "/"
    surface = _load_surface(ctx, target_id)
    endpoint_path = match_endpoint_path(path, [e.path for e in surface.endpoints if e.method.upper() == owner_method])
    normalized_path = endpoint_path or normalise_path(path)
    queue = _load_hypotheses(ctx, target_id)
    candidate = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not candidate:
        raise ValueError("hypothesis_id is not in the run's queue")
    endpoint_key = f"{owner_method} {normalized_path}"
    if candidate.kind != "authz.object_ownership" or endpoint_key not in candidate.endpoint_keys:
        raise ValueError("hypothesis does not describe object-level authorization on this endpoint")

    path_ids = set(path.split("/"))
    query_ids = {v for k, v in parse_qsl(parts.query) if "id" in k.lower()}
    object_node = next((o for o in surface.objects if o.id in path_ids or o.id in query_ids), None)
    if not object_node or not object_node.owner_observed or object_node.owner_identity_id != owner_identity:
        raise ValueError("control URL must reference an observed object owned by the control identity")

    probes: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for evidence_id in probe_evidence_ids:
        args, result = _http_evidence(ctx, evidence_id, target_id)
        method = str(args.get("method") or "").upper()
        identity_id = str(args.get("identity_id") or "")
        if method not in {"GET", "HEAD"} or method != owner_method:
            raise ValueError("all requests must use the same read-only HTTP method")
        if str(args.get("url") or "") != owner_url:
            raise ValueError("owner and cross-identity requests must target the exact same object URL")
        if identity_id not in configured_ids or identity_id == owner_identity:
            raise ValueError("probe requests must use a configured identity different from the owner")
        probes.append((evidence_id, args, result))
    probe_identities = {str(args.get("identity_id")) for _, args, _ in probes}
    if len(probe_identities) != 1:
        raise ValueError("repeat the same non-owner identity for a reproducible control comparison")
    tenants = {i.id: (i.tenant or "") for i in (prof.service.identities if prof.service else [])}
    owner_tenant = tenants.get(owner_identity, "")
    probe_tenant = tenants.get(next(iter(probe_identities)), "")
    tenant_break = bool(cross_tenant and owner_tenant and probe_tenant and owner_tenant != probe_tenant)
    if cross_tenant and not tenant_break:
        raise ValueError("tenant-boundary validation needs owner and probe identities in different configured tenants")

    owner_value = _response_value(owner_result, match_path) if match_path else owner_result.get("body_sha256")
    if owner_value in (None, ""):
        raise ValueError("control response has no comparable body value")
    probe_statuses = [int(result.get("status") or 0) for _, _, result in probes]
    probe_values = [(_response_value(result, match_path) if match_path else result.get("body_sha256")) for _, _, result in probes]
    accepted = all(200 <= status < 300 for status in probe_statuses)
    same_object = all(value == owner_value for value in probe_values)
    confirmed = accepted and same_object
    evidence_ids = [owner_evidence_id, *probe_evidence_ids]

    if candidate:
        candidate.status = "confirmed" if confirmed else "rejected" if not accepted else "tested"
        candidate.evidence_ids = list(dict.fromkeys(candidate.evidence_ids + evidence_ids))
        candidate.validation = {"oracle": "owner response equality", "match_path": match_path or None,
                                "control_status": owner_status, "probe_statuses": probe_statuses,
                                "same_object": same_object, "repeated": len(probes),
                                "cross_tenant": tenant_break, "owner_tenant": owner_tenant or None,
                                "probe_tenant": probe_tenant or None}
    update_coverage(queue, endpoint=endpoint_key, identity_id=owner_identity, object_id=object_node.id,
                    status="tested", reason="owner control response captured", evidence_ids=[owner_evidence_id], pack="authz")
    for identity_id in probe_identities:
        update_coverage(queue, endpoint=endpoint_key, identity_id=identity_id, object_id=object_node.id,
                        status="tested", reason="repeated cross-identity authorization oracle",
                        evidence_ids=probe_evidence_ids, pack="authz")
    surface.coverage = queue.coverage
    ctx.save_artifact("surface", surface.model_dump(mode="json"))

    finding_id = None
    if confirmed:
        probe_identity = next(iter(probe_identities))
        poc = {
            "replayable": True,
            "steps": [
                {"identity_id": owner_identity, "method": owner_method, "path": path, "status": owner_status,
                 "body_sha256": owner_result.get("body_sha256"), "evidence_id": owner_evidence_id},
                *[{"identity_id": probe_identity, "method": owner_method, "path": path,
                   "status": int(result.get("status") or 0), "body_sha256": result.get("body_sha256"),
                   "evidence_id": evidence_id} for evidence_id, _, result in probes],
            ],
            "oracle": "two repeated non-owner responses were accepted and matched the owner's object response",
            "matched_field": match_path or None,
            "cross_tenant": tenant_break,
            "owner_tenant": owner_tenant or None,
            "probe_tenant": probe_tenant or None,
        }
        finding = make_finding(
            ctx,
            weakness="idor",
            title=(f"Cross-tenant object disclosure on {endpoint_key}" if tenant_break else
                   f"Object-level authorization bypass on {endpoint_key}"),
            description=(f"Identity '{probe_identity}' (tenant '{probe_tenant}') fetched object '{object_node.id}' "
                         f"owned by '{owner_identity}' (tenant '{owner_tenant}'). "
                         if tenant_break else
                         f"Identity '{probe_identity}' fetched object '{object_node.id}' owned by '{owner_identity}'. ")
                        + f"The owner control returned HTTP {owner_status}; repeated cross-identity requests returned "
                        f"{probe_statuses} and matched the same protected object.",
            target_id=target_id,
            evidence_ids=evidence_ids,
            detectors=["HYP-AUTHZ-TENANT" if tenant_break else "HYP-AUTHZ-IDOR"],
            confidence="high",
            severity="high",
            extra={"hypothesis_id": hypothesis_id or None, "poc": poc, "object_id": object_node.id,
                   "owner_identity_id": owner_identity, "probe_identity_id": probe_identity,
                   "tenant_boundary": tenant_break, "owner_tenant": owner_tenant or None,
                   "probe_tenant": probe_tenant or None},
        )
        ctx.add_finding(finding)
        finding_id = finding.finding_id
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    return {
        "confirmed": confirmed,
        "finding_id": finding_id,
        "summary": ("confirmed IDOR/BOLA with repeated cross-identity object disclosure" if confirmed else
                    "hypothesis rejected: cross-identity requests were denied" if not accepted else
                    "tested but not confirmed: responses did not match the owner object oracle"),
        "control_status": owner_status,
        "probe_statuses": probe_statuses,
        "same_object": same_object,
        "evidence_ids": evidence_ids,
        "hypothesis_id": hypothesis_id or None,
    }


@tool(
    "validate_object_mutation",
    "Deterministically validate an unauthorized mutation of another identity's object. Requires a successful "
    "owner read control, two repeated state-changing probes by one non-owner identity, a configured cleanup "
    "operation, and a post-cleanup read that restores the control state. Status 2xx without an effect field "
    "or without verified cleanup is only tested, never confirmed.",
    obj({"target_id": S, "hypothesis_id": S, "baseline_evidence_id": S, "probe_evidence_ids": SL,
         "cleanup_evidence_id": S, "post_cleanup_evidence_id": S, "effect_path": S, "object_path": S},
        ["target_id", "hypothesis_id", "baseline_evidence_id", "probe_evidence_ids",
         "cleanup_evidence_id", "post_cleanup_evidence_id", "effect_path"]),
    category="hypothesis",
    summarize=lambda r: r["summary"],
)
def validate_object_mutation(ctx: RunContext, target_id: str, hypothesis_id: str, baseline_evidence_id: str,
                             probe_evidence_ids: list[str], cleanup_evidence_id: str,
                             post_cleanup_evidence_id: str, effect_path: str,
                             object_path: str = "id") -> dict[str, Any]:
    from t3agent.agent.findings import make_finding

    prof = get_target(target_id)
    if not prof.service or len(probe_evidence_ids) < 2:
        raise ValueError("object mutation validation requires a service profile and two repeated probes")
    base_args, base_result = _http_evidence(ctx, baseline_evidence_id, target_id)
    base_method = str(base_args.get("method") or "").upper()
    base_url = str(base_args.get("url") or "")
    base_status = int(base_result.get("status") or 0)
    if base_method not in {"GET", "HEAD"} or not 200 <= base_status < 300:
        raise ValueError("baseline control must be a successful GET/HEAD by the owner identity")
    base_identity = str(base_args.get("identity_id") or "")
    surface = _load_surface(ctx, target_id)
    queue = _load_hypotheses(ctx, target_id)
    candidate = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not candidate or candidate.kind != "authz.object_mutation":
        raise ValueError("hypothesis_id must describe an object mutation authorization test")
    path = urlsplit(base_url).path or "/"
    parts = urlsplit(base_url)
    object_id = str(_response_value(base_result, object_path) or "")
    if not object_id:
        ids = set(path.split("/")) | {v for k, v in parse_qsl(parts.query) if "id" in k.lower()}
        object_id = next((o.id for o in surface.objects if o.id in ids), "")
    node = next((o for o in surface.objects if o.id == object_id), None)
    if not node or not node.owner_observed or node.owner_identity_id != base_identity:
        raise ValueError("baseline URL must reference an observed object owned by the control identity")
    roles = {i.id: i.role.lower() for i in prof.service.identities}
    write_method = ""
    probes: list[tuple[str, str, dict[str, Any]]] = []
    for evidence_id in probe_evidence_ids:
        args, result = _http_evidence(ctx, evidence_id, target_id)
        method = str(args.get("method") or "").upper()
        identity_id = str(args.get("identity_id") or "")
        if method in {"GET", "HEAD", "OPTIONS"}:
            raise ValueError("probe requests must use a state-changing method")
        if identity_id not in roles or identity_id == base_identity:
            raise ValueError("probe requests must use a configured identity different from the owner")
        if str(args.get("url") or "") != base_url:
            raise ValueError("baseline and probe requests must target the exact same object URL")
        if write_method and method != write_method:
            raise ValueError("repeat the same state-changing method for a reproducible control")
        write_method = method
        probes.append((evidence_id, identity_id, result))
    probe_ids = {identity_id for _, identity_id, _ in probes}
    if len(probe_ids) != 1:
        raise ValueError("repeat the same non-owner identity for a reproducible control")
    endpoint_path = match_endpoint_path(path, [e.path for e in surface.endpoints if e.method.upper() == write_method])
    endpoint_key = f"{write_method} {endpoint_path or normalise_path(path)}"
    if endpoint_key not in candidate.endpoint_keys:
        raise ValueError("hypothesis does not describe object mutation on this observed endpoint")
    probe_statuses = [int(result.get("status") or 0) for _, _, result in probes]
    accepted = all(200 <= status < 300 for status in probe_statuses)
    base_effect = _response_value(base_result, effect_path)
    probe_effects = [_response_value(result, effect_path) for _, _, result in probes]
    effect_observed = (all(value not in (None, "") for value in probe_effects)
                       and (base_effect in (None, "") or all(str(value) != str(base_effect) for value in probe_effects)))

    cleanup_args, cleanup_result = _http_evidence(ctx, cleanup_evidence_id, target_id)
    cleanup_method = str(cleanup_args.get("method") or "").upper()
    cleanup_path = normalise_path(urlsplit(str(cleanup_args.get("url") or "")).path)
    cleanup_identity = str(cleanup_args.get("identity_id") or "")
    if cleanup_method not in {"POST", "DELETE", "PUT", "PATCH"} or cleanup_path not in {
        normalise_path(p) for p in cleanup_paths_for(prof)
    }:
        raise ValueError("cleanup evidence must use a configured cleanup operation")
    if cleanup_identity not in roles:
        raise ValueError("cleanup evidence must use a configured test identity")
    if not 200 <= int(cleanup_result.get("status") or 0) < 300:
        raise ValueError("cleanup operation did not complete successfully")
    post_args, post_result = _http_evidence(ctx, post_cleanup_evidence_id, target_id)
    if str(post_args.get("method") or "").upper() not in {"GET", "HEAD"} or str(post_args.get("url") or "") != base_url:
        raise ValueError("post-cleanup evidence must read the same object URL as the baseline")
    post_status = int(post_result.get("status") or 0)
    post_effect = _response_value(post_result, effect_path)
    restored = (base_effect in (None, "") and post_effect in (None, "")) or (
        base_effect not in (None, "") and str(base_effect) == str(post_effect)
    )
    before_snap = snapshot_from_evidence(ctx, baseline_evidence_id, object_id=node.id)
    after_snap = snapshot_from_evidence(ctx, post_cleanup_evidence_id, object_id=node.id)
    stable_restored = cleanup_restored(before_snap, after_snap)
    cleanup_ok = 200 <= post_status < 300 and restored and stable_restored
    probe_records = [ctx.evidence.get(eid) for eid in probe_evidence_ids]
    cleanup_record = ctx.evidence.get(cleanup_evidence_id)
    if cleanup_record is None or any(rec is None or rec.seq >= cleanup_record.seq for rec in probe_records):
        raise ValueError("cleanup must occur after every probe")
    confirmed = accepted and effect_observed and cleanup_ok
    candidate.status = "confirmed" if confirmed else "tested"
    candidate.evidence_ids = list(dict.fromkeys(candidate.evidence_ids + [
        baseline_evidence_id, *probe_evidence_ids, cleanup_evidence_id, post_cleanup_evidence_id,
    ]))
    candidate.validation = {
        "baseline_status": base_status, "probe_statuses": probe_statuses,
        "effect_path": effect_path, "effect_observed": effect_observed,
        "cleanup_path": cleanup_path, "cleanup_status": int(cleanup_result.get("status") or 0),
        "post_cleanup_status": post_status, "cleanup_restored": cleanup_ok,
        "stable_restored": stable_restored,
    }
    update_coverage(queue, endpoint=endpoint_key, identity_id=base_identity, object_id=node.id,
                    status="tested", reason="owner baseline captured",
                    evidence_ids=[baseline_evidence_id, post_cleanup_evidence_id], pack="authz")
    for identity_id in probe_ids:
        update_coverage(queue, endpoint=endpoint_key, identity_id=identity_id, object_id=node.id,
                        status="tested", reason="repeated unauthorized mutation oracle",
                        evidence_ids=probe_evidence_ids, pack="authz")
    surface.coverage = queue.coverage
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    finding_id = None
    if confirmed:
        probe_identity = next(iter(probe_ids))
        poc = {
            "replayable": True, "object_id": node.id, "owner_identity_id": base_identity,
            "probe_identity_id": probe_identity, "endpoint": endpoint_key,
            "baseline_status": base_status, "probe_statuses": probe_statuses,
            "effect_path": effect_path,
            "effect_sha256": [hashlib.sha256(str(v).encode()).hexdigest() for v in [base_effect, *probe_effects, post_effect]],
            "cleanup": {"path": cleanup_path, "status": int(cleanup_result.get("status") or 0),
                        "post_status": post_status, "evidence_id": cleanup_evidence_id},
            "evidence_ids": [baseline_evidence_id, *probe_evidence_ids, cleanup_evidence_id, post_cleanup_evidence_id],
        }
        finding = make_finding(
            ctx, weakness="idor",
            title=f"Unauthorized object mutation on {endpoint_key}",
            description=f"Identity '{probe_identity}' changed object '{node.id}' owned by '{base_identity}' "
                        f"on repeated probes {probe_statuses}; selected effect field '{effect_path}' changed, "
                        f"and the configured cleanup restored the baseline state.",
            target_id=target_id,
            evidence_ids=[baseline_evidence_id, *probe_evidence_ids, cleanup_evidence_id, post_cleanup_evidence_id],
            detectors=["HYP-AUTHZ-OBJECT-MUTATION"], confidence="high", severity="high",
            extra={"hypothesis_id": hypothesis_id, "object_id": node.id, "owner_identity_id": base_identity,
                   "probe_identity_id": probe_identity, "poc": poc},
        )
        ctx.add_finding(finding)
        finding_id = finding.finding_id
    return {"confirmed": confirmed, "finding_id": finding_id,
            "summary": ("confirmed unauthorized object mutation with effect and verified cleanup" if confirmed else
                        "object mutation was denied" if not accepted else
                        "mutation was accepted but effect or cleanup restoration was not proven"),
            "baseline_status": base_status, "probe_statuses": probe_statuses,
            "effect_observed": effect_observed, "cleanup_verified": cleanup_ok,
            "evidence_ids": [baseline_evidence_id, *probe_evidence_ids, cleanup_evidence_id, post_cleanup_evidence_id]}


def _request_json(args: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(str(args.get("body") or ""))
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


@tool(
    "validate_crypto_chain",
    "Validate impact after a confirmed IDOR: compare an owner's decrypt control with two repeated decrypt requests "
    "by the same other identity, for the exact observed key object and ciphertext. Adds an impact proof to the IDOR "
    "finding only when all responses expose the same protected plaintext oracle.",
    obj({"target_id": S, "hypothesis_id": S, "owner_evidence_id": S, "probe_evidence_ids": SL, "object_id": S,
         "match_path": S}, ["target_id", "hypothesis_id", "owner_evidence_id", "probe_evidence_ids", "object_id"]),
    category="hypothesis",
    summarize=lambda r: r["summary"],
)
def validate_crypto_chain(ctx: RunContext, target_id: str, hypothesis_id: str, owner_evidence_id: str,
                          probe_evidence_ids: list[str], object_id: str, match_path: str = "plaintext_b64") -> dict[str, Any]:
    prof = get_target(target_id)
    if not prof.service or not prof.service.crypto_api or not prof.service.crypto_api.decrypt:
        raise ValueError("target profile has no configured decrypt operation")
    if len(probe_evidence_ids) < 2:
        raise ValueError("at least two repeated cross-identity decrypt requests are required")
    surface = _load_surface(ctx, target_id)
    node = next((o for o in surface.objects if o.id == object_id), None)
    if not node or not node.owner_observed or not node.owner_identity_id:
        raise ValueError("object id must be observed in a workflow with a known owner identity")
    queue = _load_hypotheses(ctx, target_id)
    candidate = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not candidate or candidate.kind != "chain.idor_to_crypto":
        raise ValueError("hypothesis_id must refer to a queued IDOR-to-crypto chain")

    idor_finding = next((f for f in ctx.findings if f.weakness == "idor"
                         and f.extra.get("object_id") == object_id
                         and f.extra.get("owner_identity_id") == node.owner_identity_id), None)
    if not idor_finding:
        raise ValueError("validate and confirm the cross-identity IDOR before testing its crypto impact")
    owner_args, owner_result = _http_evidence(ctx, owner_evidence_id, target_id)
    owner_id = str(owner_args.get("identity_id") or "")
    owner_method = str(owner_args.get("method") or "").upper()
    owner_url = str(owner_args.get("url") or "")
    expected_path = normalise_path(urlsplit(prof.service.crypto_api.decrypt.path).path
                                   if "://" in prof.service.crypto_api.decrypt.path
                                   else prof.service.crypto_api.decrypt.path)
    owner_path = normalise_path(urlsplit(owner_url).path)
    if owner_id != node.owner_identity_id or owner_method != "POST" or owner_path != expected_path:
        raise ValueError("owner control must be the configured POST decrypt operation for the observed owner")
    owner_body = _request_json(owner_args)
    if str(owner_body.get("key_id") or "") != object_id:
        raise ValueError("decrypt control must reference the exact observed key object")
    owner_status = int(owner_result.get("status") or 0)
    if not 200 <= owner_status < 300:
        raise ValueError(f"owner decrypt control failed with HTTP {owner_status}")
    owner_value = _response_value(owner_result, match_path)
    if owner_value in (None, ""):
        raise ValueError(f"owner response lacks the selected plaintext oracle '{match_path}'")

    configured_ids = {i.id for i in prof.service.identities}
    probes = []
    for evidence_id in probe_evidence_ids:
        args, result = _http_evidence(ctx, evidence_id, target_id)
        identity_id = str(args.get("identity_id") or "")
        if identity_id not in configured_ids or identity_id == owner_id:
            raise ValueError("crypto chain probes must use a configured identity other than the owner")
        if str(args.get("method") or "").upper() != "POST" or normalise_path(urlsplit(str(args.get("url") or "")).path) != expected_path:
            raise ValueError("all probes must use the configured decrypt operation")
        if str(args.get("url") or "") != owner_url:
            raise ValueError("owner and probe decrypt requests must target the same operation URL")
        body = _request_json(args)
        if str(body.get("key_id") or "") != object_id:
            raise ValueError("all decrypt requests must reference the same observed key object")
        if body.get("ciphertext_b64") != owner_body.get("ciphertext_b64") or body.get("nonce_b64") != owner_body.get("nonce_b64"):
            raise ValueError("use the exact owner control ciphertext and nonce for the chain proof")
        probes.append((evidence_id, args, result))
    probe_ids = {str(args.get("identity_id")) for _, args, _ in probes}
    if len(probe_ids) != 1 or next(iter(probe_ids)) != idor_finding.extra.get("probe_identity_id"):
        raise ValueError("crypto impact probes must repeat the same identity that passed the IDOR validator")

    statuses = [int(result.get("status") or 0) for _, _, result in probes]
    values = [_response_value(result, match_path) for _, _, result in probes]
    confirmed = all(200 <= status < 300 for status in statuses) and all(value == owner_value for value in values)
    evidence_ids = [owner_evidence_id, *probe_evidence_ids]
    candidate.status = "confirmed" if confirmed else "tested"
    candidate.evidence_ids = list(dict.fromkeys(candidate.evidence_ids + evidence_ids))
    candidate.validation = {"oracle": f"response field equality: {match_path}", "control_status": owner_status,
                            "probe_statuses": statuses, "repeated": len(probes), "impact_proven": confirmed}
    update_coverage(queue, endpoint=f"POST {normalise_path(owner_path)}", identity_id=owner_id, object_id=object_id,
                    status="tested", reason="owner decrypt control", evidence_ids=[owner_evidence_id], pack="crypto")
    for identity_id in probe_ids:
        update_coverage(queue, endpoint=f"POST {normalise_path(owner_path)}", identity_id=identity_id, object_id=object_id,
                        status="tested", reason="repeated cross-identity decrypt oracle", evidence_ids=probe_evidence_ids, pack="crypto")
    surface.coverage = queue.coverage
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))

    if confirmed:
        probe_identity = next(iter(probe_ids))
        chain_poc = {
            "replayable": True,
            "impact": "a non-owner identity decrypted data protected by the owner's key object",
            "object_id": object_id,
            "owner_identity_id": owner_id,
            "probe_identity_id": probe_identity,
            "steps": [
                {"identity_id": owner_id, "method": "POST", "path": expected_path, "status": owner_status,
                 "response_sha256": owner_result.get("body_sha256"), "evidence_id": owner_evidence_id},
                *[{"identity_id": probe_identity, "method": "POST", "path": expected_path,
                   "status": int(result.get("status") or 0), "response_sha256": result.get("body_sha256"),
                   "evidence_id": evidence_id} for evidence_id, _, result in probes],
            ],
            "plaintext_oracle": f"response field '{match_path}' matched the owner control; raw plaintext is redacted",
        }
        idor_finding.evidence_ids = list(dict.fromkeys(idor_finding.evidence_ids + evidence_ids))
        idor_finding.extra["poc"]["impact_chain"] = chain_poc
        idor_finding.description += " The same non-owner identity also decrypted the owner's test ciphertext through the configured decrypt operation."
    return {"confirmed": confirmed, "impact_proven": confirmed,
            "summary": "confirmed IDOR-to-decrypt impact chain" if confirmed else "decrypt chain tested but impact was not confirmed",
            "object_id": object_id, "control_status": owner_status, "probe_statuses": statuses,
            "evidence_ids": evidence_ids, "finding_id": idor_finding.finding_id}
