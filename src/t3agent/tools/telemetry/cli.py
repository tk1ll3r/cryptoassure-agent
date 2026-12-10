"""`t3 telemetry inspect|show` - look at a target's real log exports before hunting on them."""
from __future__ import annotations

import json
from itertools import islice
from typing import Optional

import typer
from rich.table import Table

from t3agent.cli import app, console

telemetry_app = typer.Typer(no_args_is_help=True, help="Telemetry: normalize and inspect log exports (CloudTrail, auditd, k8s, Vault, JSONL)")
app.add_typer(telemetry_app, name="telemetry")


@telemetry_app.command("inspect")
def telemetry_inspect(target: str = typer.Argument(..., help="target profile id"), top: int = 6) -> None:
    """Per telemetry source: events, time range, results, top principals / actions / resources, parse problems."""
    from t3agent.targets.profile import get_target
    from t3agent.tools.telemetry.normalize import inspect

    prof = get_target(target)
    if not prof.telemetry:
        console.print(f"[yellow]{target} has no telemetry sources[/]")
        raise typer.Exit(1)
    for r in inspect(prof, top):
        head = f"[bold]{r['name'] or r['type']}[/] ({r['type']}) {r['path']}"
        if not r["supported"]:
            console.print(head + "  [yellow]format not normalized yet[/]")
            continue
        console.print(head)
        console.print(f"  files {r['files']} · events {r['events']} · skipped {r['skipped']} · parse errors {r['parse_errors']} · without timestamp {r['no_timestamp']}")
        console.print(f"  {r['first']} → {r['last']} · results {r['results']} · principals {r['distinct_principals']} · source IPs {r['distinct_source_ips']}")
        t = Table("top principals", "top actions", "top resources")
        for i in range(top):
            cell = lambda xs: f"{xs[i][0]} ({xs[i][1]})" if i < len(xs) else ""  # noqa: E731
            t.add_row(cell(r["top_principals"]), cell(r["top_actions"]), cell(r["top_resources"]))
        console.print(t)


@telemetry_app.command("show")
def telemetry_show(target: str, limit: int = 20, source: Optional[str] = typer.Option(None, help="only this source type"), as_json: bool = typer.Option(False, "--json")) -> None:
    """Print normalized events (first N)."""
    from t3agent.targets.profile import get_target
    from t3agent.tools.telemetry.normalize import iter_source

    prof = get_target(target)
    evs = (e for src in prof.telemetry if not source or src.type == source for e in iter_source(src, prof))
    rows = list(islice(evs, limit))
    if as_json:
        for e in rows:
            console.print_json(json.dumps(e, default=str))
        return
    t = Table("ts", "principal", "action", "resource", "result", "source_ip", "source")
    for e in rows:
        t.add_row(e["ts"] or "", (e["principal"] or "")[-40:], e["action"] or "", (e["resource_id"] or "")[-40:], e["result"] or "", e["source_ip"] or "", e["source_type"])
    console.print(t)
