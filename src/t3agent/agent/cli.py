"""`t3 scan`, `t3 report`, `t3 tools` commands."""
from __future__ import annotations

import sys
from typing import List, Optional

import typer
from rich.table import Table

from t3agent.cli import app, console

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "dim"}


def confirm_unrestricted(target: str, policy: Optional[str], opts: dict) -> None:
    """Bypass and unconstrained runs ask the operator once before live/state-changing tool use."""
    from t3agent.core.policy import resolve_policy
    from t3agent.targets.profile import get_target

    if opts.get("no_dynamic") or opts.get("operation_mode") == "read-only":
        return
    prof = get_target(target)
    if not prof.service:
        return
    mode = resolve_policy(prof, policy).mode
    if mode not in ("bypass", "unconstrained") or not sys.stdin.isatty():
        return
    typer.confirm(
        f"[{mode}] {target} ({prof.service.base_url}): guard and redaction off, "
        "state-changing tests enabled. Proceed?",
        abort=True,
    )


def _progress(ev: dict) -> None:
    st = ev.get("stage")
    if st == "step":
        console.print(f"[bold cyan]{ev['message']}[/]")
    elif st == "dynamic" and ev.get("status"):
        color = {"PASS": "green", "FAIL": "red", "ERROR": "red", "SKIP": "dim", "INFO": "blue"}.get(ev["status"], "white")
        console.print(f"   [{color}]{ev['message']}[/]")
    elif st == "error":
        console.print(f"[red]{ev['message']}[/]")


def print_run_summary(ctx) -> None:
    t = Table("ID", "sev", "conf", "CWE", "finding", "location", "context", "detectors")
    for f in ctx.findings:
        loc = f.location.short() if f.location else ""
        if len(loc) > 60:
            loc = "…" + loc[-59:]
        t.add_row(f.finding_id.split(":")[-1], f"[{SEV_STYLE.get(f.severity.value, '')}]{f.severity.value}[/]", f.confidence, f.cwe.id if f.cwe else "-", f.title[:60], loc, f.context or "", ",".join(f.detectors)[:40])
    console.print(t)
    g = ctx.manifest.gate
    color = {"PASS": "green", "CONDITIONAL": "yellow", "FAIL": "red"}.get(g.verdict if g else "", "white")
    console.print(f"Gate: [bold {color}]{g.verdict if g else '?'}[/]  ({'; '.join(g.reasons) if g else ''})")
    req = (ctx.manifest.target_info.get("requests") or {}).get("requests")
    if req is not None:
        console.print(f"Requests sent to the service: {req}")
    console.print(f"Run {ctx.run_id}: evidence {ctx.dir}  report {ctx.settings.reports_dir / (ctx.run_id + '.html')}")


def print_plan(target: str, opts: dict) -> None:
    from t3agent.targets.profile import get_target
    from t3agent.tools.static.languages import language_gaps

    prof = get_target(target)
    console.print(f"[bold]Plan for {target}[/] (environment={prof.environment}, kind={prof.kind}) - nothing is sent")
    if prof.source and not opts.get("no_static"):
        lg = language_gaps(prof)
        console.print(f"  static: semgrep rules {lg['rule_packs']} over {sum(lg['detected'].values())} files {lg['detected']}" + (f"  [yellow]no rule pack: {lg['gaps']}[/]" if lg["gaps"] else ""))
        console.print("  secrets scan: yes")
    if prof.sbom:
        console.print(f"  SBOM sources: {[s.type for s in prof.sbom]}")
    if prof.telemetry:
        console.print(f"  telemetry: {[t.type for t in prof.telemetry]}")
    if prof.service and not opts.get("no_dynamic"):
        from t3agent.tools.dynamic.suite import TestEnv, plan, select_tests

        env = TestEnv(prof, params={"nonce_samples": opts.get("nonce_samples", 1500), "level": opts.get("level"), "allow_state_change": opts.get("allow_state_change")})
        pl = plan(env, select_tests(opts.get("tests"), prof))
        r = {"level": env.level, "plan": pl, "est_requests": sum(t["est_requests"] for t in pl)}
        t = Table("test", "level", "action", "~requests", "reason")
        for x in r["plan"]:
            t.add_row(x["test_id"], x["level"] + (" (state)" if x["state_changing"] else ""), "[green]RUN[/]" if x["action"] == "RUN" else "[dim]SKIP[/]", str(x["est_requests"]), x["reason"] or "")
        console.print(t)
        console.print(f"  dynamic level: {r['level']}; estimated requests to {prof.service.base_url}: ~{r['est_requests']} (+ login/health)")


@app.command()
def scan(
    target: str = typer.Option(..., "--target", "-t", help="target profile id"),
    mode: str = typer.Option("pipeline", help="pipeline | agent | llm-only"),
    tests: Optional[List[str]] = typer.Option(None, "--test", help="dynamic tests to run (repeatable); default all"),
    level: Optional[str] = typer.Option(None, help="passive | active | full (default: full in the lab, active elsewhere)"),
    allow_state_change: bool = typer.Option(False, "--allow-state-change", help="allow restart / key-rotation tests on non-lab targets (staging only)"),
    operation_mode: Optional[str] = typer.Option(None, "--operation-mode", help="read-only | safe-active | unconstrained-authorized"),
    policy: Optional[str] = typer.Option(None, "--policy", help="auto | constrained | unconstrained | bypass"),
    plan: bool = typer.Option(False, "--plan", help="show what would run and how many requests it would send; send nothing"),
    no_dynamic: bool = typer.Option(False, help="skip dynamic tests"),
    no_static: bool = typer.Option(False, help="skip static analysis"),
    hunt: bool = typer.Option(False, help="also run threat hunting on the target telemetry"),
    recon: bool = typer.Option(False, "--recon", help="run bounded read-only surface discovery before dynamic tests"),
    task: Optional[str] = typer.Option(None, "--task", help="agent instruction, including a recorded HAR path or a focused hypothesis"),
    recon_max_pages: int = typer.Option(40, help="recon: maximum pages to fetch"),
    nonce_samples: int = typer.Option(1500, help="sequential encryptions for nonce tests"),
    require_vuln_intel: bool = typer.Option(False, help="gate: CVE applicability must be established"),
    connection: Optional[str] = typer.Option(None, "--connection", "-c", help="agent modes: LLM connection (default: `t3 llm use`)"),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="agent modes: model id"),
    effort: Optional[str] = typer.Option(None, help="agent modes: low | medium | high | xhigh | max"),
) -> None:
    """Run the 10-step pre-production workflow against one target."""
    if level and level not in ("passive", "active", "full"):
        raise typer.BadParameter("level must be passive, active or full")
    if operation_mode and operation_mode not in ("read-only", "safe-active", "unconstrained-authorized"):
        raise typer.BadParameter("operation-mode must be read-only, safe-active or unconstrained-authorized")
    if policy and policy not in ("auto", "constrained", "unconstrained", "bypass"):
        raise typer.BadParameter("policy must be auto, constrained, unconstrained or bypass")
    opts = {"tests": tests or None, "no_dynamic": no_dynamic, "no_static": no_static, "hunt": hunt, "recon": recon, "task": task, "recon_max_pages": recon_max_pages,
            "nonce_samples": nonce_samples, "require_vuln_intel": require_vuln_intel, "level": level, "allow_state_change": allow_state_change,
            "operation_mode": operation_mode, "policy": policy}
    if plan:
        print_plan(target, opts)
        raise typer.Exit(0)
    confirm_unrestricted(target, policy, opts)
    if mode == "pipeline":
        from t3agent.agent.pipeline import run_pipeline

        ctx = run_pipeline(target, options=opts, progress=_progress)
    else:
        from t3agent.agent.llm_cli import Printer, print_agent_summary, require_credentials
        from t3agent.agent.loop import run_agent

        if mode not in ("agent", "llm-only"):
            raise typer.BadParameter("mode must be pipeline, agent or llm-only")
        opts["llm"] = {k: v for k, v in {"connection": connection, "model": model, "effort": effort, "task": task}.items() if v}
        require_credentials(connection)
        ctx = run_agent(target, mode=mode, options=opts, progress=_progress, stream=Printer())
        console.print()
        print_agent_summary(ctx)
        verdict = ctx.manifest.gate.verdict if ctx.manifest.gate else "ERROR"
        raise typer.Exit({"PASS": 0, "CONDITIONAL": 0, "FAIL": 3}.get(verdict, 4))
    print_run_summary(ctx)
    verdict = ctx.manifest.gate.verdict if ctx.manifest.gate else "ERROR"
    raise typer.Exit({"PASS": 0, "CONDITIONAL": 0, "FAIL": 3}.get(verdict, 4))


@app.command()
def retest(
    run: str = typer.Option(..., "--run", "-r", help="earlier run whose open findings are re-tested"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="re-test against another profile (e.g. the fixed build); default: same target"),
) -> None:
    """Re-run the checks behind every open finding of an earlier run and mark each fixed / still open / new."""
    from t3agent.agent.retest import retest as do_retest

    ctx, cmp = do_retest(run, target_id=target, progress=_progress)
    t = Table("status", "earlier finding", "now", "tests")
    style = {"fixed": "green", "still_open": "red", "new": "red", "not_reproduced": "yellow"}
    for r in cmp["rows"]:
        o, n = r.get("old") or {}, r.get("new") or {}
        t.add_row(f"[{style.get(r['status'], '')}]{r['status']}[/]", f"{o.get('weakness', '')} {o.get('location', '')[-50:]}", f"{n.get('weakness', '')} {n.get('location', '')[-50:]}",
                  " ".join(f"{k}={v}" for k, v in (r.get("tests") or {}).items())[:60])
    console.print(t)
    console.print(", ".join(f"{k}={v}" for k, v in sorted(cmp["counts"].items())) + f"   (retest run {ctx.run_id}, report {ctx.settings.reports_dir / (ctx.run_id + '.html')})")
    raise typer.Exit(3 if cmp["counts"].get("still_open") or cmp["counts"].get("new") else 0)


@app.command()
def report(run_id: str) -> None:
    """(Re)render the Markdown/HTML report of a run."""
    from t3agent.report.render import render_run

    p = render_run(run_id)
    console.print(f"{p['md']}\n{p['html']}")


@app.command()
def tools() -> None:
    """List the tools available to the pipeline / agent."""
    from t3agent.agent.registry import ToolRegistry

    t = Table("tool", "category", "read-only", "description")
    for tl in sorted(ToolRegistry().tools.values(), key=lambda x: (x.category, x.name)):
        t.add_row(tl.name, tl.category, "yes" if tl.read_only else "no", tl.description[:110])
    console.print(t)
