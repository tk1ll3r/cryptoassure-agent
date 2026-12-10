"""`t3 lab ...` commands."""
from __future__ import annotations

import json
from typing import List, Optional

import typer
from rich.table import Table

from t3agent.cli import console, lab_app


def _mgr():
    from t3agent.lab.manager import LabManager

    return LabManager()


@lab_app.command("up")
def lab_up(services: Optional[List[str]] = typer.Argument(None, help="services (default: kms cv-secure cv-flawed tls tls-weak canary)"), rebuild: bool = typer.Option(False, help="rebuild the flawed build first")) -> None:
    """Start lab services."""
    from t3agent.lab import mutate

    if rebuild or not (_mgr().s.lab_build / mutate.FLAWED_NAME).exists():
        p = mutate.build_flawed(None)
        console.print(f"[green]built[/] {p}")
    for r in _mgr().up(services or None):
        console.print(f"[green]up[/] {r['service']:<22} pid={r['pid']} {r['url']} {r.get('note', '')}")


@lab_app.command("down")
def lab_down(services: Optional[List[str]] = typer.Argument(None)) -> None:
    """Stop lab services (all if none given)."""
    for r in _mgr().down(services or None):
        console.print(f"[yellow]down[/] {r['service']} {r.get('note', '')}")


@lab_app.command("restart")
def lab_restart(service: str) -> None:
    r = _mgr().restart(service)
    console.print(f"[green]restarted[/] {service} pid={r['pid']}")


@lab_app.command("status")
def lab_status() -> None:
    t = Table("service", "running", "healthy", "pid", "url", "build")
    for r in _mgr().status():
        t.add_row(r["service"], str(r["running"]), str(r["healthy"]), str(r["pid"] or ""), r["url"], r["build"] or "")
    console.print(t)


@lab_app.command("mutations")
def lab_mutations() -> None:
    """List the mutation catalogue (injected flaws)."""
    from t3agent.lab.mutate import DEFAULT_FLAWED, load_mutations

    t = Table("id", "label", "CWE", "sev", "group", "default", "title")
    for m in load_mutations().values():
        t.add_row(m.id, m.label, m.cwe or "-", m.severity, m.group or "", "x" if m.id in DEFAULT_FLAWED else "", m.title)
    console.print(t)


@lab_app.command("build-flawed")
def lab_build_flawed(mutations: str = typer.Option("default", help="'default' or a list like M01,M04")) -> None:
    """(Re)build lab/build/cryptovault-flawed with the given mutations."""
    from t3agent.lab.mutate import build_flawed

    p = build_flawed(mutations)
    gt = json.loads((p / "ground_truth.json").read_text())
    console.print(f"[green]built[/] {p}  mutations={[m['id'] for m in gt['mutations']]} workers={gt['run']['workers']}")


@lab_app.command("build-variant")
def lab_build_variant(mutation: str, start: bool = typer.Option(False, help="start it on the variant port")) -> None:
    """Build a single-mutant build lab/build/cv-<ID> (target id cv-<ID>)."""
    from t3agent.lab.mutate import build_variant

    p = build_variant(mutation)
    console.print(f"[green]built[/] {p}")
    if start:
        r = _mgr().start(f"variant:{p.name}")
        console.print(f"[green]up[/] {r['service']} {r['url']}")


@lab_app.command("smoke")
def lab_smoke(targets: Optional[List[str]] = typer.Argument(None)) -> None:
    """Functional smoke test (encrypt/decrypt/sign/token/session) through the generic adapter."""
    from t3agent.lab.smoke import smoke
    from t3agent.targets.profile import get_target

    ok_all = True
    for tid in targets or ["cryptovault-secure", "cryptovault-flawed"]:
        res = smoke(get_target(tid))
        ok_all &= res["ok"]
        for c in res["checks"]:
            mark = "[green]ok[/]" if c["ok"] else "[red]FAIL[/]"
            console.print(f"{tid:<20} {mark:<16} {c['check']:<24} {json.dumps(c['detail'])[:90]}")
    raise typer.Exit(0 if ok_all else 1)


@lab_app.command("logs")
def lab_logs(service: str, n: int = 40, app_log: bool = typer.Option(False, "--app", help="application log instead of uvicorn output")) -> None:
    m = _mgr()
    name = m.pidname(service)
    p = m.rt / "logs" / (f"{name}.app.log" if app_log else f"{name}.out")
    if not p.exists():
        console.print(f"no log {p}")
        raise typer.Exit(1)
    console.print("\n".join(p.read_text(errors="replace").splitlines()[-n:]), markup=False, highlight=False)


@lab_app.command("export-cloudtrail")
def lab_export_cloudtrail(out: str = typer.Option("lab/runtime/kms/cloudtrail", help="output directory"), per_file: int = typer.Option(500, help="records per file"),
                          gz: bool = typer.Option(True, help="gzip like CloudTrail does")) -> None:
    """Re-shape the KMS mock audit log as CloudTrail log files ({"Records": [...]}, .json.gz) to exercise the CloudTrail path."""
    import gzip
    import json
    from pathlib import Path

    from t3agent.core.config import get_settings
    from t3agent.tools.telemetry.normalize import json_records, lab_to_cloudtrail

    s = get_settings()
    src = s.root / "lab/runtime/kms/audit.jsonl"
    if not src.exists():
        console.print(f"[red]{src} not found (start the lab and run a scan first)[/]")
        raise typer.Exit(1)
    recs = [lab_to_cloudtrail(r) for _, r in json_records(src)]
    d = Path(out) if Path(out).is_absolute() else s.root / out
    d.mkdir(parents=True, exist_ok=True)
    n = 0
    for i in range(0, len(recs), per_file):
        chunk = recs[i : i + per_file]
        name = f"111122223333_CloudTrail_ap-southeast-1_{chunk[0]['eventTime'].replace(':', '').replace('-', '')}_{i // per_file:04d}.json" + (".gz" if gz else "")
        data = json.dumps({"Records": chunk}, separators=(",", ":")).encode()
        (d / name).write_bytes(gzip.compress(data) if gz else data)
        n += 1
    console.print(f"{len(recs)} records -> {n} file(s) in {d}")
