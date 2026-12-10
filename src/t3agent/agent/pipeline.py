"""Deterministic pipeline (no LLM): the 10-step pre-production workflow of the Topic 03 spec.

Every step calls tools through the registry, so the evidence log of a pipeline run has the
same shape as an agent run (E2/E3 compare them arm by arm).
"""
from __future__ import annotations

import platform
from typing import Any, Callable

from t3agent.agent import findings as F
from t3agent.agent import gate as G
from t3agent.agent.registry import ToolRegistry
from t3agent.agent.verifier import fuse
from t3agent.core.models import Finding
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
    for lang, n in (options.get("language_gaps") or {}).items():
        gaps.append(f"static analysis has no rule pack for {lang} ({n} files): crypto misuse in that code was not checked")
    return {"requirements": cov, "gating_gaps": gaps}


def run_pipeline(target_id: str, *, options: dict[str, Any] | None = None, progress: Callable[[dict[str, Any]], None] | None = None, ctx: RunContext | None = None, mode: str = "pipeline") -> RunContext:
    from t3agent.targets.client import reset_state

    options = dict(options or {})
    prof = get_target(target_id)
    ctx = ctx or RunContext(target_id, mode, progress=progress, options=options)
    reg = ToolRegistry()
    reset_state(target_id)  # fresh login, rate limiter and request counters for this run
    if prof.source and prof.source.git:
        from t3agent.targets.workspace import ensure_git

        ctx.manifest.target_info["git"] = ensure_git(prof)
    ctx.manifest.target_source_sha256 = prof.source_hash()
    ctx.manifest.target_info.update({"environment": prof.environment, "authorized": prof.authorized,
                                     "engagement": prof.engagement.model_dump() if prof.engagement else None,
                                     "assurance_required": prof.assurance.required})
    options["required_requirements"] = prof.assurance.required
    ctx.manifest.tool_versions["python"] = platform.python_version()
    steps: dict[str, str] = {}
    raw_findings: list[Finding] = []
    dynamic: list[dict[str, Any]] = []

    def step(name: str, msg: str) -> None:
        ctx.emit("step", f"[{STEPS.index(name) + 1}/10] {name}: {msg}", step=name)

    try:
        # 1. scope
        step("scope", "load target profile")
        out = reg.invoke(ctx, "describe_target", {"target_id": target_id})
        ctx.evidence.add(kind="decision", summary=f"scope: target={target_id} kind={prof.kind} env={prof.environment} authorized={prof.authorized} engagement={'yes' if prof.engagement else 'no'} (recorded, not enforced)",
                         result={"authorized": prof.authorized, "environment": prof.environment, "source_sha256": ctx.manifest.target_source_sha256,
                                 "engagement": prof.engagement.model_dump() if prof.engagement else None, "git": ctx.manifest.target_info.get("git")}, target_id=target_id)
        steps["scope"] = "PASS" if out.ok else "ERROR"

        # 2. inventory
        if prof.sbom:
            step("inventory", "collect SBOM")
            out = reg.invoke(ctx, "collect_sbom", {"target_id": target_id})
            steps["inventory"] = "PASS" if out.ok else "ERROR"
        else:
            steps["inventory"] = "SKIPPED"

        # 3. requirement plan
        step("requirement_plan", "map SR/CR to mandatory deterministic tests")
        reg.invoke(ctx, "get_requirements", {})
        plan = reg.invoke(ctx, "list_dynamic_tests", {})
        steps["requirement_plan"] = "PASS"

        # 4. static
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
            out2 = reg.invoke(ctx, "scan_secrets", {"target_id": target_id})
            if out2.ok:
                raw_findings += [F.from_secret(ctx, target_id, h, out2.evidence_id) for h in out2.result["findings"]]
            steps["static"] = "PASS" if out.ok and out2.ok and not (out.result or {}).get("error") else "ERROR"
        else:
            steps["static"] = "SKIPPED"

        # 5. dynamic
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
            if healthy:
                args = {"target_id": target_id, "nonce_samples": int(options.get("nonce_samples", 1500)), "level": level, "allow_state_change": bool(options.get("allow_state_change"))}
                if options.get("tests"):
                    args["tests"] = options["tests"]
                out = reg.invoke(ctx, "run_dynamic_suite", args)
                if out.ok:
                    dynamic = out.result["results"]
                    ctx.manifest.target_info["requests"] = out.result.get("requests")
                    for t in dynamic:
                        for issue in t.get("issues", []):
                            raw_findings.append(F.from_dynamic(ctx, target_id, t, issue))
                steps["dynamic"] = "PASS" if out.ok else "ERROR"
            else:
                steps["dynamic"] = "ERROR"
                ctx.emit("error", f"service not healthy at {prof.service.base_url}; dynamic tests not run")
        else:
            steps["dynamic"] = "SKIPPED"

        # 6. vulnerability enrichment (CVE applicability) - implemented by tools.vulnintel
        steps["vuln_enrichment"] = _vuln_step(ctx, reg, prof, raw_findings, options, step)

        # 7. threat hunting
        steps["threat_hunting"] = _hunt_step(ctx, reg, prof, raw_findings, options, step)

        # 8. evidence fusion
        step("evidence_fusion", f"fuse {len(raw_findings)} raw findings")
        fused, vrep = fuse(ctx, raw_findings, dynamic)
        ctx.evidence.add(kind="decision", tool="verifier", result=vrep, summary=f"verifier: {vrep['input']} -> {vrep['output']} findings, {len(vrep['dynamic_confirmations'])} dynamic confirmations, {len(vrep['contradictions'])} contradictions", target_id=target_id)
        ctx.findings = fused
        steps["evidence_fusion"] = "PASS"

        # 9. remediation (optional, see `t3 remediate`)
        steps["remediation"] = "SKIPPED"

        # 10. gate
        step("release_gate", "deterministic verdict")
        cov = requirement_coverage(ctx, dynamic, steps, options)
        ctx.save_artifact("coverage", cov)
        verdict = G.evaluate(ctx.findings, dynamic_results=dynamic, coverage=cov, policy=ctx.policy, options=options)
        ctx.evidence.add(kind="decision", tool="gate", result=verdict.model_dump(), summary=f"gate {verdict.verdict}: {'; '.join(verdict.reasons)[:400]}", target_id=target_id)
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
