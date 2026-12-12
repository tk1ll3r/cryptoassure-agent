"""Pre-agent discovery: run the bounded surface crawl and hypothesis planner once, then give the
model a concrete plan instead of making its first turns guess what exists.

Discovery is read-only (GET/HEAD only through ``crawl_target``) and uses the same policy guard,
rate limiter and evidence ledger as every other tool.  A failure is not fatal: the plan records
what failed and the exact next call so the model can recover instead of repeating a broken probe.
"""
from __future__ import annotations

from typing import Any

from t3agent.agent.registry import ToolOutcome, ToolRegistry
from t3agent.core.runs import RunContext
from t3agent.targets.safety import READ_ONLY, resolve_operation_mode


def _endpoint_line(endpoint: dict[str, Any]) -> str:
    tags = ",".join(endpoint.get("tags") or [])
    status = endpoint.get("status")
    return f"{endpoint.get('method', 'GET')} {endpoint.get('path', '/')}" + (f" [{status}]" if status else "") + (f" ({tags})" if tags else "")


def _hypothesis_line(hypothesis: dict[str, Any]) -> str:
    blockers = hypothesis.get("blockers") or []
    suffix = f" blocked: {'; '.join(str(b) for b in blockers[:2])}" if blockers else ""
    endpoints = ", ".join((hypothesis.get("endpoint_keys") or [])[:2])
    return (f"{hypothesis.get('hypothesis_id')} p={hypothesis.get('priority')} "
            f"{hypothesis.get('title')}" + (f" @ {endpoints}" if endpoints else "") + suffix)


def bootstrap_discovery(ctx: RunContext, prof: Any, options: dict[str, Any]) -> dict[str, Any]:
    """Run discovery + hypothesis generation once before the LLM loop.

    Returns ``{"plan": str, "outcomes": [(tool, ToolOutcome)], "surface": dict|None}``.
    The caller must add the outcomes to the agent so report harvesting and the coverage
    advisor see exactly what ran.
    """
    if not prof.service:
        return {}
    if options.get("no_auto_recon") or options.get("auto_recon") is False:
        return {}
    if options.get("no_dynamic") or not prof.authorized:
        return {}

    reg = ToolRegistry()
    outcomes: list[tuple[str, ToolOutcome]] = []
    max_pages = max(1, min(int(options.get("auto_recon_max_pages") or 30), 200))
    max_depth = max(0, min(int(options.get("auto_recon_max_depth") or 2), 4))
    max_js_files = max(0, min(int(options.get("auto_recon_max_js_files") or 80), 120))
    max_candidates = max(0, min(int(options.get("auto_recon_max_candidates") or 30), 100))

    ctx.emit("recon", f"auto-discovery: {prof.service.base_url} (max_pages={max_pages}, max_depth={max_depth})")
    crawl_out = reg.invoke(
        ctx,
        "crawl_target",
        {
            "target_id": prof.id,
            "max_pages": max_pages,
            "max_depth": max_depth,
            "max_js_files": max_js_files,
            "max_candidates": max_candidates,
        },
        caller="bootstrap",
        target_id=prof.id,
    )
    outcomes.append(("crawl_target", crawl_out))

    surface = crawl_out.result if crawl_out.ok else None
    hypotheses_out: ToolOutcome | None = None
    if crawl_out.ok:
        hypotheses_out = reg.invoke(
            ctx,
            "generate_hypotheses",
            {"target_id": prof.id},
            caller="bootstrap",
            target_id=prof.id,
        )
        outcomes.append(("generate_hypotheses", hypotheses_out))

    object_out: ToolOutcome | None = None
    factories = list(prof.service.object_factories or [])
    if factories and resolve_operation_mode(ctx, prof) != READ_ONLY:
        object_out = reg.invoke(
            ctx,
            "create_test_object",
            {"target_id": prof.id, "factory_id": factories[0].id},
            caller="bootstrap",
            target_id=prof.id,
        )
        outcomes.append(("create_test_object", object_out))

    lines: list[str] = ["<AUTO_DISCOVERY_PLAN>",
                        "Discovery and hypothesis planning already ran before this message. Reuse the surface and queue below; do not repeat crawl_target unless the operator changes scope or the surface is unusable."]
    if not crawl_out.ok:
        lines.append(f"Surface discovery failed: {crawl_out.error}")
        lines.append("Next: call get_surface only if an earlier surface exists; otherwise verify the base URL/engagement window and retry crawl_target with a smaller max_pages.")
        lines.append("</AUTO_DISCOVERY_PLAN>")
        return {"plan": "\n".join(lines), "outcomes": outcomes, "surface": None}

    assert surface is not None
    stats = surface.get("stats") or {}
    tech = surface.get("tech") or {}
    endpoints = surface.get("endpoints") or []
    js = surface.get("js_intel") or {}
    lines.append(
        f"Surface: {surface.get('total_endpoints', len(endpoints))} endpoints, "
        f"{stats.get('pages', 0)} pages, {stats.get('js_files', 0)} JS files, "
        f"{stats.get('soft_404', 0)} soft-404, {stats.get('candidate_confirmed', 0)}/"
        f"{stats.get('probed_candidates', 0)} JS candidates confirmed."
    )
    if object_out is not None:
        if object_out.ok:
            lines.append(f"Disposable test object created: {object_out.result.get('object_id')} "
                         f"({object_out.result.get('summary')}). Clean it up with cleanup_test_object when done.")
        else:
            lines.append(f"Test-object creation was not possible: {object_out.error}")
    if tech:
        lines.append(f"Stack: {', '.join(f'{k}={v}' for k, v in sorted(tech.items()) if k not in ('baseline_sha256', 'js_intel'))[:500]}")
    if js:
        lines.append(
            f"Client intelligence: {len(js.get('assets') or [])} assets, "
            f"{len(js.get('signals') or [])} crypto/key signals, {len(js.get('secrets') or [])} secret-like values, "
            f"{len(js.get('backend_operations') or [])} backend operation names."
        )
        for signal in (js.get("signals") or [])[:5]:
            lines.append(f"  - {signal.get('kind')} at {signal.get('asset')}:{signal.get('line')}: {signal.get('message')}")
        api_calls = js.get("api_calls") or []
        if api_calls:
            changing = [c for c in api_calls if c.get("method") not in ("GET", "HEAD")]
            lines.append(
                f"Client API calls: {len(api_calls)} method/path pairs from bundles "
                f"({len(changing)} non-GET). Methods were read from client code, not sent."
            )
            for call in changing[:8]:
                suffix = " (templated path)" if call.get("template") else ""
                lines.append(f"  - {call.get('method')} {call.get('path')}{suffix}")
            lines.append("Do not probe a non-GET client path with GET; use it only with an authorized identity and the state-change rule.")
    if stats.get("stop_reason"):
        lines.append(f"Discovery stopped early: {stats['stop_reason']} (coverage gap, not a negative result).")
    if stats.get("blocked"):
        lines.append(f"Blocked responses: {len(stats['blocked'])}; honor Retry-After and do not evade a challenge.")

    if endpoints:
        lines.append("Confirmed endpoints (highest-value first):")
        priority = []
        for endpoint in endpoints:
            tags = set(endpoint.get("tags") or [])
            score = (5 if "crypto" in tags else 0) + (4 if "auth" in tags else 0) + (3 if "admin" in tags else 0) + (2 if "object-id" in tags else 0) + (1 if "state-changing" in tags else 0)
            priority.append((score, endpoint))
        priority.sort(key=lambda item: (-item[0], item[1].get("path") or ""))
        for _, endpoint in priority[:12]:
            lines.append(f"  - {_endpoint_line(endpoint)}")
    else:
        lines.append("No confirmed API endpoints were observed. Inspect client intelligence and OpenAPI/probe documents in the surface before assuming the API is empty.")

    if hypotheses_out and hypotheses_out.ok:
        hyps = hypotheses_out.result.get("hypotheses") or []
        ready = [h for h in hyps if h.get("status") == "pending"]
        lines.append(f"Hypothesis queue: {len(hyps)} candidates, {len(ready)} pending. Top candidates:")
        for hypothesis in ready[:8]:
            lines.append(f"  - {_hypothesis_line(hypothesis)}")
        if ready:
            top = ready[0]
            lines.append(f"First hypothesis to execute ({top.get('hypothesis_id')}): {top.get('title')}")
            for step in (top.get("plan") or [])[:5]:
                lines.append(f"  - {step}")
        if any(h.get("kind") == "authz.role_boundary" for h in ready):
            lines.append(f"Configured cleanup after a state-changing role test: {', '.join(prof.service.cleanup_paths) or 'none'}.")
    elif hypotheses_out:
        lines.append(f"Hypothesis planning failed: {hypotheses_out.error}. Next: call generate_hypotheses again after the surface exists.")
    lines.append("A pending hypothesis may still need setup (for example create a disposable object with a configured identity and register it with observe_object); perform that setup instead of treating the hypothesis as impossible.")

    lines.append("Exact next calls:")
    lines.append(f"1. get_surface(target_id=\"{prof.id}\", limit=200) to inspect endpoints, objects, identities and client signals.")
    lines.append(f"2. get_hypotheses(target_id=\"{prof.id}\", status=\"pending\", limit=20) to choose the first candidate.")
    if any("crypto" in set(e.get("tags") or []) for e in endpoints):
        lines.append(f"3. get_surface(target_id=\"{prof.id}\", tag=\"crypto\") and plan_dynamic_suite to map nonce/key tests to the observed operations.")
    else:
        lines.append("3. plan_dynamic_suite to see which deterministic tests the profile and observed surface can support.")
    if endpoints:
        lines.append("4. Use http_request only on an observed in-scope endpoint, with an explicit configured identity_id; use update_hypothesis to mark the chosen candidate planned and record its control, mutation, oracle and cleanup.")
    lines.append("A client-bundle signal is a lead, not a finding: confirm it with a runtime control and repeat before recording a finding.")
    lines.append("</AUTO_DISCOVERY_PLAN>")
    return {"plan": "\n".join(lines), "outcomes": outcomes, "surface": surface}
