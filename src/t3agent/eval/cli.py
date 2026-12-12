"""`t3 eval harness` CLI command for benchmarking providers and harness optimizations."""
from __future__ import annotations

import json
from typing import Optional

import typer
from rich.table import Table

from t3agent.cli import console, eval_app


@eval_app.command("harness")
def eval_harness(
    targets: str = typer.Option("productsim-flawed", "--targets", "-t", help="comma-separated target ids"),
    connections: str = typer.Option("", "--connections", "-c", help="comma-separated LLM connection names (empty = pipeline baseline only)"),
    policy: str = typer.Option("constrained", "--policy", help="auto | constrained | unconstrained"),
    no_dynamic: bool = typer.Option(False, help="skip dynamic tests"),
    no_pipeline: bool = typer.Option(False, help="skip deterministic pipeline baseline"),
    max_turns: int = typer.Option(30, help="max turns per agent run"),
    out: Optional[str] = typer.Option(None, "--out", help="optional path to write JSON benchmark results"),
) -> None:
    """Benchmark CryptoAssure harness & providers on ground-truth targets (Recall/F1, Cache Hit, Pruning, Cost, CR-06)."""
    from t3agent.eval.harness_bench import run_benchmark

    tids = [x.strip() for x in targets.split(",") if x.strip()]
    conns = [x.strip() for x in connections.split(",") if x.strip()]
    rows = run_benchmark(tids, conns, include_pipeline=not no_pipeline, policy=policy, no_dynamic=no_dynamic, max_turns=max_turns)

    t = Table("target", "conn/model", "gate", "F1", "rec", "prec", "ground", "reqs", "turns", "cache", "pruned", "leaks", "time")
    for r in rows:
        t.add_row(
            r["target_id"],
            f"{r['connection']}/{r['model']}",
            r["verdict"],
            f"{r['f1']:.2f}",
            f"{r['recall']:.2f}",
            f"{r['precision']:.2f}",
            f"{r['grounding_rate']:.2f}",
            str(r.get("requests", 0)),
            str(r["turns"]),
            f"{r['cache_hit_ratio']:.0%}",
            f"{r['pruned_chars']:,}",
            str(r["secret_leaks"]),
            f"{r['elapsed_s']}s",
        )
    console.print(t)
    if out:
        from pathlib import Path

        Path(out).write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"wrote benchmark report to {out}")


# ------------------------------------------------------------------ crypto-CVE rediscovery benchmark
cve_app = typer.Typer(help="Crypto-CVE rediscovery benchmark: real repositories at vulnerable commits, scored against the fix diff.")
eval_app.add_typer(cve_app, name="cve")


@cve_app.command("list")
def cve_list() -> None:
    """Show the corpus."""
    from t3agent.eval.cve.corpus import load_cases

    t = Table("id", "cve", "tier", "split", "lang", "bug class", "title")
    for c in load_cases("all"):
        t.add_row(c["id"], c["cve"], str(c["tier"]), c["split"], ",".join(c["languages"]), c["bug_class"], c["title"])
    console.print(t)


@cve_app.command("fetch")
def cve_fetch(cases: str = typer.Option("all", "--cases", help="all | dev | held | tier1..3 | K01,K02"), force: bool = False) -> None:
    """Download pinned vulnerable/fixed trees (no .git) and derive line-level ground truth."""
    from t3agent.eval.cve.corpus import fetch_case, load_cases

    for c in load_cases(cases):
        gt = fetch_case(c, force=force, log=console.print)
        console.print(f"{c['id']}: {len(gt['hunks'])} ground-truth hunks, fixed tree: {gt['has_fixed']}")


@cve_app.command("sandbox-build")
def cve_sandbox_build() -> None:
    """Build the Docker image used to run proof-of-concept code."""
    from t3agent.tools.sandbox import build_image

    p = build_image()
    console.print(p.stdout[-2000:] or p.stderr[-2000:])
    raise typer.Exit(p.returncode)


@cve_app.command("run")
def cve_run(
    label: str = typer.Option(..., "--label", help="result set name, e.g. static, v0, v1"),
    cases: str = typer.Option("all", "--cases"),
    arms: str = typer.Option("agent", "--arms", help="static,agent"),
    connection: str = typer.Option("claude-account", "-c", "--connection"),
    fallback_connection: Optional[str] = typer.Option(None, "--fallback-connection", help="switch here if primary connection hits quota"),
    model: Optional[str] = typer.Option(None, "-m", "--model"),
    effort: Optional[str] = typer.Option("high", "--effort"),
    wall_clock: int = typer.Option(1500, "--wall-clock", help="seconds per agent run"),
    max_tool_calls: int = typer.Option(80, "--max-tool-calls"),
    concurrency: int = typer.Option(2, "--concurrency"),
    fixed: str = typer.Option("on-hit", "--fixed", help="always | on-hit | never: when to also run the fixed tree"),
    features: str = typer.Option("", "--features", help="comma-separated agent feature flags (prefix with no_ to disable)"),
    no_resume: bool = typer.Option(False, "--no-resume"),
) -> None:
    """Run the benchmark; results land in reports/bench/cve/<label>/."""
    from t3agent.eval.cve.corpus import load_cases
    from t3agent.eval.cve.runner import run_matrix

    feats: dict[str, bool] = {}
    for raw_f in features.split(","):
        f = raw_f.strip()
        if not f:
            continue
        if f.startswith("no_"):
            feats[f[3:]] = False
        else:
            feats[f] = True
    res = run_matrix(load_cases(cases), arms=[a.strip() for a in arms.split(",") if a.strip()], label=label, concurrency=concurrency,
                     fixed=fixed, resume=not no_resume, fallback_connection=fallback_connection, log=console.print, connection=connection,
                     model=model, effort=effort, wall_clock=wall_clock, max_tool_calls=max_tool_calls, features=feats)
    console.print(f"{len(res)} runs recorded under reports/bench/cve/{label}/")
    cve_report(label=label, compare=None)


@cve_app.command("validate-pocs")
def cve_validate_pocs(label: str = typer.Option(..., "--label")) -> None:
    """Re-run successful PoCs on the fixed trees (differential check) and store the verdicts."""
    from t3agent.eval.cve.corpus import load_gt
    from t3agent.eval.cve.runner import result_path
    from t3agent.eval.cve.scoring import load_results, validate_pocs

    for r in load_results(label):
        if r.get("variant") == "vuln" and r.get("pocs"):
            v = validate_pocs(r, load_gt(r["case"]), save_to=result_path(label, r["case"], "vuln", r["arm"]))
            console.print(f"{r['case']}/{r['arm']}: {v}")


@cve_app.command("report")
def cve_report(label: str = typer.Option(..., "--label"), compare: Optional[str] = typer.Option(None, "--compare", help="other labels, comma-separated")) -> None:
    """Score a result set (and optionally compare labels); writes summary.json and summary.md."""
    from t3agent.eval.cve.report import write_report

    labels = [label] + [x.strip() for x in (compare or "").split(",") if x.strip()]
    md = write_report(labels)
    console.print(md)


@cve_app.command("chart")
def cve_chart(labels: str = typer.Option("static,v0,v1", "--labels"), out_dir: str = typer.Option("docs", "--out")) -> None:
    """Draw the README chart (light and dark SVG) from scored result sets."""
    from t3agent.eval.cve.chart import write_charts

    for p in write_charts([x.strip() for x in labels.split(",") if x.strip()], out_dir):
        console.print(f"wrote {p}")
