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
