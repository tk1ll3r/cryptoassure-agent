"""Deterministic pipeline (no LLM): the 10-step pre-production workflow of the Topic 03 spec.

Every step calls tools through the registry, so the evidence log of a pipeline run has the
same shape as an agent run (E2/E3 compare them arm by arm).
"""
from __future__ import annotations

import platform
import threading
from typing import Any, Callable

from t3agent.agent import findings as F
from t3agent.agent import gate as G
from t3agent.agent.registry import ToolRegistry
from t3agent.agent.verifier import fuse
from t3agent.core.models import Finding
from t3agent.core.policy import resolve_policy
from t3agent.core.runs import RunContext
from t3agent.targets.profile import get_target

STEPS = ["scope", "inventory", "requirement_plan", "static", "dynamic", "vuln_enrichment", "threat_hunting", "evidence_fusion", "remediation", "release_gate"]


def requirement_coverage(ctx: RunContext, dynamic: list[dict[str, Any]], steps: dict[str, str], options: dict[str, Any]) -> dict[str, Any]:
    from t3agent import knowledge

    reqs = knowledge.requirements()
    cov: dict[str, dict[str, Any]] = {rid: {"text": v["text"], "checks": []} for rid, v in {**reqs["security_requirements"], **reqs["crypto_requirements"]}.items()}

    def add(rid: str, check: str, status: str, ev: str | None = None) -> None:
        if rid in cov:
            cov[rid]["checks"].append({"check": check, "status": status, "evidence_id": ev})

    for r in dynamic:
        for rid in r.get("requirements", []):
            add(rid, r["test_id"], r["status"], r.get("evidence_id"))
    st = steps.get("static")
    if st:
        for rid in ("SR-01", "SR-04", "CR-01", "CR-04", "CR-06"):
            add(rid, "static crypto-misuse rules", st)
    if steps.get("inventory"):
        add("CR-07", "SBOM inventory", steps["inventory"])
    add("SR-05", "CVE applicability", steps.get("vuln_enrichment", "SKIPPED"))
    add("SR-06", "threat hunting / ATT&CK", steps.get("threat_hunting", "SKIPPED"))
    add("SR-07", "hash-chained audit trail of tool calls", "PASS" if ctx.evidence.verify()["ok"] else "FAIL")
    add("SR-07", "authorization / allowlist / read-only", "NOT_ENFORCED (unconstrained build)")
    add("SR-08", "deterministic re-test of remediations", steps.get("remediation", "SKIPPED"))
    add("SR-08", "human approval", "AUTO (approval hook not enabled)")
    add("CR-05", "KMS audit telemetry review", steps.get("threat_hunting", "SKIPPED"))
    gaps = []
    for rid, v in cov.items():
        sts = {c["status"] for c in v["checks"]}
        v["status"] = "FAIL" if "FAIL" in sts else ("PASS" if sts & {"PASS", "INFO"} else ("NOT_COVERED" if not v["checks"] else "PARTIAL"))
    if options.get("require_vuln_intel") and steps.get("vuln_enrichment") != "PASS":
        gaps.append("SR-05: CVE applicability not established (vulnerability intelligence not run)")
    for rid in options.get("required_requirements", []):
        st = cov.get(rid, {}).get("status", "NOT_COVERED")
        if st in ("NOT_COVERED", "PARTIAL"):
            gaps.append(f"{rid} is required by the target profile but was not verified ({st})")
    gaps += list(options.get("extra_gaps") or [])
    for lang, n in (options.get("language_gaps") or {}).items():
        gaps.append(f"static analysis has no rule pack for {lang} ({n} files): crypto misuse in that code was not checked")
    return {"requirements": cov, "gating_gaps": gaps}


def prepare_run(ctx: RunContext, prof, options: dict[str, Any]) -> None:
    """Shared by the pipeline and the agent: fresh client state, git checkout, manifest target info."""
    from t3agent.targets.client import reset_state

    reset_state(prof.id)  # fresh login, rate limiter and request counters for this run
    if prof.source and prof.source.git:
        from t3agent.targets.workspace import ensure_git

        ctx.manifest.target_info["git"] = ensure_git(prof)
    ctx.manifest.target_source_sha256 = prof.source_hash()
    ctx.manifest.target_info.update({"environment": prof.environment, "authorized": prof.authorized,
                                     "engagement": prof.engagement.model_dump() if prof.engagement else None,
                                     "assurance_required": prof.assurance.required})
    options["required_requirements"] = prof.assurance.required
    ctx.manifest.tool_versions["python"] = platform.python_version()


def run_pipeline(
    target_id: str,
    *,
    options: dict[str, Any] | None = None,
    progress: Callable[[dict[str, Any]], None] | None = None,
    ctx: RunContext | None = None,
    mode: str = "pipeline",
    cancel_event: threading.Event | None = None,
) -> RunContext:
    options = dict(options or {})
    prof = get_target(target_id)
    ctx = ctx or RunContext(target_id, mode, policy=resolve_policy(prof, options.get("policy")), progress=progress, options=options)
    reg = ToolRegistry()
    prepare_run(ctx, prof, options)
    steps: dict[str, str] = {}
    raw_findings: list[Finding] = []
    dynamic: list[dict[str, Any]] = []

    def step(name: str, msg: str) -> None:
        steps[name] = "running"
        ctx.emit("step", f"[{STEPS.index(name) + 1}/10] {name}: {msg}", step=name, status="running")

    def step_done(name: str, st: str, msg: str | None = None) -> None:
        steps[name] = st
        ctx.emit("step", msg or f"[{STEPS.index(name) + 1}/10] {name}: {st}", step=name, status=st)

    def _check_cancel(next_step: str) -> bool:
        if cancel_event is None or not cancel_event.is_set():
            return False
        ctx.manifest.notes.append(f"pipeline cancelled before {next_step}; steps: {steps}")
        ctx.emit("cancelled", "Run cancelled by user", step=next_step)
        if steps.get("evidence_fusion") != "PASS":
            fused, _ = fuse(ctx, raw_findings, dynamic)
            ctx.findings = fused
            steps["evidence_fusion"] = "PASS" if (raw_findings or dynamic) else "SKIPPED"
        cov = requirement_coverage(ctx, dynamic, steps, options)
        ctx.save_artifact("coverage", cov)
        verdict = G.evaluate(ctx.findings, dynamic_results=dynamic, coverage=cov, policy=ctx.policy, options=options)
        ctx.finish(
            "cancelled",
            verdict,
            summary={"steps": steps, "dynamic": {r["test_id"]: r["status"] for r in dynamic}, "requests": (ctx.manifest.target_info.get("requests") or {}).get("requests")},
        )
        return True

    try:
        # 1. scope
        if _check_cancel("scope"):
            return ctx
        step("scope", "load target profile")
        out = reg.invoke(ctx, "describe_target", {"target_id": target_id})
        ctx.evidence.add(kind="decision", summary=f"scope: target={target_id} kind={prof.kind} env={prof.environment} authorized={prof.authorized} engagement={'yes' if prof.engagement else 'no'} (recorded, not enforced)",
                         result={"authorized": prof.authorized, "environment": prof.environment, "source_sha256": ctx.manifest.target_source_sha256,
                                 "engagement": prof.engagement.model_dump() if prof.engagement else None, "git": ctx.manifest.target_info.get("git")}, target_id=target_id)
        step_done("scope", "PASS" if out.ok else "ERROR")

        # 2. inventory
        if _check_cancel("inventory"):
            return ctx
        if prof.sbom:
            step("inventory", "collect SBOM")
            out = reg.invoke(ctx, "collect_sbom", {"target_id": target_id})
            step_done("inventory", "PASS" if out.ok else "ERROR")
        else:
            steps["inventory"] = "SKIPPED"

        # 3. requirement plan
        if _check_cancel("requirement_plan"):
            return ctx
        step("requirement_plan", "map SR/CR to mandatory deterministic tests")
        reg.invoke(ctx, "get_requirements", {})
        plan = reg.invoke(ctx, "list_dynamic_tests", {})
        step_done("requirement_plan", "PASS")

        # 4. static
        if _check_cancel("static"):
            return ctx
        if prof.source and not options.get("no_static"):
            step("static", "crypto-misuse rules + secrets scan")
            from t3agent.tools.static.languages import language_gaps

            lg = language_gaps(prof)
            ctx.manifest.target_info["languages"] = lg["detected"]
            options["language_gaps"] = lg["gaps"]
            if lg["gaps"]:
                ctx.evidence.add(kind="decision", summary=f"static coverage gap: no rule pack for {', '.join(lg['gaps'])}", result=lg, target_id=target_id)
            out = reg.invoke(ctx, "run_static_scan", {"target_id": target_id})
            if out.ok:
                raw_findings += [F.from_static(ctx, target_id, h, out.evidence_id) for h in out.result["findings"] if h.get("weakness")]
            if cancel_event is not None and cancel_event.is_set():
                step_done("static", "PARTIAL")
                _check_cancel("static")
                return ctx
            out2 = reg.invoke(ctx, "scan_secrets", {"target_id": target_id})
            if out2.ok:
                raw_findings += [F.from_secret(ctx, target_id, h, out2.evidence_id) for h in out2.result["findings"]]
            step_done("static", "PASS" if out.ok and out2.ok and not (out.result or {}).get("error") else "ERROR")
        else:
            steps["static"] = "SKIPPED"

        # 5. dynamic (optional read-only recon first when the operator asked for it)
        if _check_cancel("dynamic"):
            return ctx
        if prof.service and options.get("recon"):
            ctx.emit("recon", f"discover surface at {prof.service.base_url}")
            rout = reg.invoke(ctx, "crawl_target", {"target_id": target_id, "max_pages": int(options.get("recon_max_pages", 40)),
                                                   "max_depth": int(options.get("recon_max_depth", 2))})
            ctx.emit("recon", rout.result.get("summary", rout.error or "recon failed") if rout.ok else f"recon failed: {rout.error}")
            if rout.ok:
                raw_findings += F.from_js_intel(ctx, target_id, rout.result.get("js_intel") or {}, rout.evidence_id)
        if prof.service and not options.get("no_dynamic"):
            level = options.get("level") or ("full" if prof.is_lab else "active")
            step("dynamic", f"level={level}: KAT / negative / nonce / samplers / JWT / TLS / log tests")
            lc = prof.service.lifecycle
            healthy = True
            if lc and lc.managed and lc.managed.startswith("lab:"):
                reg.invoke(ctx, "lab_control", {"action": "start", "service": lc.managed[4:]})
            elif level != "passive":
                from t3agent.targets.client import ProductClient

                with ProductClient(prof, use_auth=False) as pc:
                    h = pc.health()
                ctx.evidence.add(kind="observation", tool="health", summary=f"health {h.get('path')}: {h.get('status', h.get('error'))}", result=h, target_id=target_id)
                healthy = h["ok"]
            if cancel_event is not None and cancel_event.is_set():
                step_done("dynamic", "CANCELLED")
                _check_cancel("dynamic")
                return ctx
            if healthy:
                args = {"target_id": target_id, "nonce_samples": int(options.get("nonce_samples", 1500)), "level": level}
                if options.get("tests"):
                    args["tests"] = options["tests"]
                out = reg.invoke(ctx, "run_dynamic_suite", args)
                if out.ok:
                    dynamic = out.result["results"]
                    ctx.manifest.target_info["requests"] = out.result.get("requests")
                    for t in dynamic:
                        for issue in t.get("issues", []):
                            raw_findings.append(F.from_dynamic(ctx, target_id, t, issue))
                step_done("dynamic", "PASS" if out.ok else "ERROR")
            else:
                step_done("dynamic", "ERROR")
                ctx.emit("error", f"service not healthy at {prof.service.base_url}; dynamic tests not run")
        else:
            steps["dynamic"] = "SKIPPED"

        # 6. vulnerability enrichment (CVE applicability) - implemented by tools.vulnintel
        if _check_cancel("vuln_enrichment"):
            return ctx
        st_vuln = _vuln_step(ctx, reg, prof, raw_findings, options, step)
        steps["vuln_enrichment"] = st_vuln
        if st_vuln != "SKIPPED":
            step_done("vuln_enrichment", st_vuln)

        # 7. threat hunting
        if _check_cancel("threat_hunting"):
            return ctx
        st_hunt = _hunt_step(ctx, reg, prof, raw_findings, options, step)
        steps["threat_hunting"] = st_hunt
        if st_hunt != "SKIPPED":
            step_done("threat_hunting", st_hunt)

        # 8. evidence fusion
        if _check_cancel("evidence_fusion"):
            return ctx
        step("evidence_fusion", f"fuse {len(raw_findings)} raw findings")
        fused, vrep = fuse(ctx, raw_findings, dynamic)
        ctx.evidence.add(kind="decision", tool="verifier", result=vrep, summary=f"verifier: {vrep['input']} -> {vrep['output']} findings, {len(vrep['dynamic_confirmations'])} dynamic confirmations, {len(vrep['contradictions'])} contradictions", target_id=target_id)
        ctx.findings = fused
        for f in fused:
            ctx.emit("finding", f.title, finding_id=f.finding_id, severity=str(f.severity.value), cwe=f.cwe.id if f.cwe else None)
        step_done("evidence_fusion", "PASS")

        # 9. remediation (optional, see `t3 remediate`)
        if _check_cancel("remediation"):
            return ctx
        steps["remediation"] = "SKIPPED"

        # 10. gate
        if _check_cancel("release_gate"):
            return ctx
        step("release_gate", "deterministic verdict")
        cov = requirement_coverage(ctx, dynamic, steps, options)
        ctx.save_artifact("coverage", cov)
        verdict = G.evaluate(ctx.findings, dynamic_results=dynamic, coverage=cov, policy=ctx.policy, options=options)
        ctx.evidence.add(kind="decision", tool="gate", result=verdict.model_dump(), summary=f"gate {verdict.verdict}: {'; '.join(verdict.reasons)[:400]}", target_id=target_id)
        step_done("release_gate", "PASS")
        ctx.manifest.notes.append(f"steps: {steps}")
        ctx.finish("done", verdict, summary={"steps": steps, "dynamic": {r['test_id']: r['status'] for r in dynamic}, "requests": (ctx.manifest.target_info.get("requests") or {}).get("requests")})
    except Exception as e:
        ctx.manifest.notes.append(f"pipeline error: {type(e).__name__}: {e}")
        ctx.emit("error", f"{type(e).__name__}: {e}")
        ctx.finish("error")
        raise
    if not options.get("no_report"):
        from t3agent.report.render import render_run

        render_run(ctx.run_id)
    return ctx


def _vuln_step(ctx, reg, prof, raw_findings, options, step) -> str:
    try:
        from t3agent.tools.vulnintel import pipeline_step  # Phase 4
    except ImportError:
        ctx.evidence.add(kind="decision", summary="vuln_enrichment skipped: vulnerability intelligence module not available", result={"skipped": True}, target_id=prof.id)
        return "SKIPPED"
    step("vuln_enrichment", "SBOM -> CVE candidates -> applicability")
    return pipeline_step(ctx, reg, prof, raw_findings, options)


def _hunt_step(ctx, reg, prof, raw_findings, options, step) -> str:
    if not prof.telemetry or not options.get("hunt"):
        return "SKIPPED"
    try:
        from t3agent.tools.hunt import pipeline_step  # Phase 5
    except ImportError:
        return "SKIPPED"
    step("threat_hunting", "telemetry analytics -> ATT&CK")
    return pipeline_step(ctx, reg, prof, raw_findings, options)
