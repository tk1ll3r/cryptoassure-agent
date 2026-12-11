"""Recon tools: bounded black-box discovery and the surface model the test packs plan from.

The crawler is read-only.  It sends GET requests only and records what it saw; forms and
JS-discovered API paths are *listed*, not submitted.  A rate limit or challenge is recorded,
not evaded.
"""
from __future__ import annotations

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
from t3agent.targets.surface import IdentityNode, Param, SurfaceModel, classify_tags, make_endpoint, normalise_path, same_origin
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
    if svc.dpop and svc.dpop.protected:
        operations.append(("dpop-oracle", svc.dpop.protected))
    if svc.dpop and svc.dpop.token_url:
        operations.append(("dpop-token", ApiOp(method="POST", path=svc.dpop.token_url, auth=False)))
    if svc.crypto_api:
        for name in ("encrypt", "decrypt", "field_encrypt", "field_decrypt", "sign", "verify", "token_issue",
                     "token_verify", "session", "key_info", "key_rotate"):
            op = getattr(svc.crypto_api, name, None)
            if op:
                operations.append((f"crypto:{name}", op))
    for sampler in svc.samplers:
        operations.append((f"sampler:{sampler.id}", sampler.request))
    for source, op in operations:
        url = urljoin(svc.base_url.rstrip("/") + "/", op.path)
        if not same_origin(url, svc.base_url):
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
        surface.add(endpoint)


def _surface_view(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "target_id": r["target_id"],
        "summary": r["summary"],
        "stats": r["stats"],
        "tech": r["tech"],
        "total_endpoints": r["total_endpoints"],
        "endpoints": r["endpoints"][:MAX_ENDPOINTS_IN_VIEW],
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
    "OpenAPI/Swagger/JWKS/OpenID probes, HTML links/forms, JS endpoint extraction and source-map hints. "
    "Sends only GET requests, never submits a form and never bypasses a challenge. Produces surface.json "
    "for later test packs.",
    obj({"target_id": S, "max_pages": I, "max_depth": I, "include_js": B, "use_auth": B, "probe_common": B}, ["target_id"]),
    category="recon",
    timeout_s=300.0,
    summarize=lambda r: f"{r['summary']}",
    llm_view=_surface_view,
)
def crawl_target(ctx: RunContext, target_id: str, max_pages: int = 80, max_depth: int = 3,
                 include_js: bool = True, use_auth: bool = True, probe_common: bool = True) -> dict[str, Any]:
    prof = get_target(target_id)
    if not prof.service:
        raise ValueError(f"target '{target_id}' has no service to crawl")
    max_pages = max(1, min(int(max_pages), 500))
    max_depth = max(0, min(int(max_depth), 6))
    ctx.emit("recon", f"crawl {prof.service.base_url} (max_pages={max_pages}, max_depth={max_depth})")
    surface, stats = crawl(prof, max_pages=max_pages, max_depth=max_depth, include_js=include_js, use_auth=use_auth, probe_common=probe_common)
    _add_profile_endpoints(surface, prof)
    surface.stats["endpoints"] = len(surface.endpoints)
    surface.identities = [IdentityNode(id=i.id, role=i.role, source="profile") for i in (prof.service.identities if prof.service else [])]
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    ctx.manifest.target_info["surface"] = {k: v for k, v in stats.items() if k not in ("blocked", "errors")}
    ctx.manifest.target_info["surface_blocked"] = stats.get("blocked", [])[:20]
    ctx.manifest.target_info["surface_errors"] = stats.get("errors", [])[:20]
    summary = f"{len(surface.endpoints)} endpoints, {stats.get('pages', 0)} pages, {stats.get('js_files', 0)} JS files"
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
    known_objects = {obj.id for obj in surface.objects}
    surface.objects.extend(obj for obj in imported.objects if obj.id not in known_objects)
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
    surface = _load_surface(ctx, target_id)
    selected = surface.by_tag(tag, limit=max(1, min(int(limit), 500))) if tag else surface.endpoints[: max(1, min(int(limit), 500))]
    return {
        "target_id": target_id,
        "stats": surface.stats,
        "tech": surface.tech,
        "total": len(surface.endpoints),
        "returned": len(selected),
        "identities": [i.model_dump(mode="json") for i in surface.identities],
        "objects": [o.model_dump(mode="json") for o in surface.objects[:200]],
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
    "Build a ranked, evidence-grounded hypothesis queue from the current surface graph, identities, objects and recorded workflows. "
    "Candidates are plans only and never findings.",
    obj({"target_id": S, "allow_state_change": B}, ["target_id"]),
    category="hypothesis",
    summarize=lambda r: f"{r['count']} hypotheses ({r['ready']} ready, {r['blocked']} blocked)",
)
def build_hypothesis_queue(ctx: RunContext, target_id: str, allow_state_change: bool = False) -> dict[str, Any]:
    prof = get_target(target_id)
    surface = _load_surface(ctx, target_id)
    queue = generate_hypotheses(surface, allow_state_change=allow_state_change, is_lab=prof.is_lab)
    previous_path = ctx.dir / "hypotheses.json"
    if previous_path.exists():
        previous = HypothesisQueue.model_validate_json(previous_path.read_text(encoding="utf-8"))
        current_by_id = {h.hypothesis_id: h for h in queue.hypotheses}
        for old in previous.hypotheses:
            if old.hypothesis_id in current_by_id:
                fresh = current_by_id[old.hypothesis_id]
                fresh.status = old.status
                fresh.evidence_ids = list(dict.fromkeys(old.evidence_ids + fresh.evidence_ids))
                fresh.validation = old.validation
            elif old.source == "llm":
                queue.hypotheses.append(old)
        for cell in queue.coverage:
            old_cell = next((c for c in previous.coverage
                             if (c.endpoint, c.identity_id, c.object_id, c.state) ==
                                (cell.endpoint, cell.identity_id, cell.object_id, cell.state)), None)
            if old_cell:
                cell.status, cell.reason, cell.evidence_ids = old_cell.status, old_cell.reason, old_cell.evidence_ids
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
    "Read the ranked hypothesis queue and endpoint × identity × object × state coverage. Candidates are not findings.",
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
    if not record or record.kind != "tool_call" or record.tool != "http_request" or record.target_id != target_id:
        raise ValueError(f"evidence '{evidence_id}' is not an HTTP request for target '{target_id}'")
    args = record.args or {}
    result = ctx.evidence.load_result(evidence_id)
    if not isinstance(result, dict) or not isinstance(result.get("request"), dict):
        raise ValueError(f"evidence '{evidence_id}' lacks a request observation")
    return args, result


@tool(
    "validate_cross_identity",
    "Deterministically validate an IDOR/BOLA sequence using prior http_request evidence. Requires an owner control plus two "
    "repeated GET/HEAD requests by another configured identity for the same observed object; creates a finding only when "
    "both cross-identity responses expose the control response or the selected stable JSON field.",
    obj({"target_id": S, "hypothesis_id": S, "owner_evidence_id": S, "probe_evidence_ids": SL, "match_path": S},
        ["target_id", "hypothesis_id", "owner_evidence_id", "probe_evidence_ids"]),
    category="hypothesis",
    summarize=lambda r: r["summary"],
)
def validate_cross_identity(ctx: RunContext, target_id: str, owner_evidence_id: str,
                            probe_evidence_ids: list[str], hypothesis_id: str = "",
                            match_path: str = "") -> dict[str, Any]:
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
    normalized_path = normalise_path(path)
    queue = _load_hypotheses(ctx, target_id)
    candidate = next((h for h in queue.hypotheses if h.hypothesis_id == hypothesis_id), None)
    if not candidate:
        raise ValueError("hypothesis_id is not in the run's queue")
    endpoint_key = f"{owner_method} {normalized_path}"
    if candidate.kind != "authz.object_ownership" or endpoint_key not in candidate.endpoint_keys:
        raise ValueError("hypothesis does not describe object-level authorization on this endpoint")

    surface = _load_surface(ctx, target_id)
    path_ids = set(path.split("/"))
    query_ids = {v for k, v in parse_qsl(parts.query) if "id" in k.lower()}
    object_node = next((o for o in surface.objects if o.id in path_ids or o.id in query_ids), None)
    if not object_node or object_node.owner_identity_id != owner_identity:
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
                                "same_object": same_object, "repeated": len(probes)}
    update_coverage(queue, endpoint=endpoint_key, identity_id=owner_identity, object_id=object_node.id,
                    status="tested", reason="owner control response captured", evidence_ids=[owner_evidence_id])
    for identity_id in probe_identities:
        update_coverage(queue, endpoint=endpoint_key, identity_id=identity_id, object_id=object_node.id,
                        status="tested", reason="repeated cross-identity authorization oracle",
                        evidence_ids=probe_evidence_ids)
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
        }
        finding = make_finding(
            ctx,
            weakness="idor",
            title=f"Object-level authorization bypass on {endpoint_key}",
            description=f"Identity '{probe_identity}' fetched object '{object_node.id}' owned by '{owner_identity}'. "
                        f"The owner control returned HTTP {owner_status}; repeated cross-identity requests returned "
                        f"{probe_statuses} and matched the same protected object.",
            target_id=target_id,
            evidence_ids=evidence_ids,
            detectors=["HYP-AUTHZ-IDOR"],
            confidence="high",
            severity="high",
            extra={"hypothesis_id": hypothesis_id or None, "poc": poc, "object_id": object_node.id,
                   "owner_identity_id": owner_identity, "probe_identity_id": probe_identity},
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
