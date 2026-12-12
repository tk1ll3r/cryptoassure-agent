"""`t3` command line interface (Typer)."""
from __future__ import annotations

import json
import sys
from typing import List, Optional

import typer
from rich.console import Console
from rich.table import Table

from t3agent import __version__

app = typer.Typer(no_args_is_help=True, add_completion=False, help="NT219 Topic 03 - agentic key/nonce assurance, vuln classification & threat hunting")
targets_app = typer.Typer(no_args_is_help=True, help="Target profiles (authorized products)")
runs_app = typer.Typer(no_args_is_help=True, help="Runs and evidence")
lab_app = typer.Typer(no_args_is_help=True, help="Lab: CryptoVault, KMS mock, devicesim, TLS, canary")
data_app = typer.Typer(no_args_is_help=True, help="Datasets D1-D4 and intelligence snapshots")
eval_app = typer.Typer(no_args_is_help=True, help="Experiments E1-E8")
app.add_typer(targets_app, name="targets")
app.add_typer(runs_app, name="runs")
app.add_typer(lab_app, name="lab")
app.add_typer(data_app, name="data")
app.add_typer(eval_app, name="eval")

import os as _os

console = Console(width=int(_os.environ.get("COLUMNS", "160")))


def main() -> None:  # entry point
    app()


@app.command()
def version() -> None:
    """Show version and environment."""
    from t3agent.core.config import get_settings

    s = get_settings()
    console.print(f"t3agent {__version__}  python {sys.version.split()[0]}  root={s.root}")


@app.command()
def policy() -> None:
    """Show the active policy hooks (unconstrained in this build)."""
    from t3agent.core.policy import default_policy

    console.print_json(json.dumps(default_policy().describe()))


# ---------------------------------------------------------------- targets
@targets_app.command("list")
def targets_list() -> None:
    from t3agent.targets.profile import list_targets

    t = Table("id", "kind", "authorized", "env", "description")
    for p in list_targets():
        t.add_row(p.id, p.kind, str(p.authorized), p.environment, (p.description or p.name)[:70])
    console.print(t)


@targets_app.command("show")
def targets_show(target_id: str) -> None:
    from t3agent.targets.profile import get_target

    console.print_json(get_target(target_id).model_dump_json())


@targets_app.command("init")
def targets_init(
    target_id: str = typer.Argument(..., help="id of the new profile, e.g. shop-staging"),
    base_url: Optional[str] = typer.Option(None, help="service base URL, e.g. https://staging.shop.example"),
    openapi: Optional[str] = typer.Option(None, help="OpenAPI document: file, URL, or a path on the service such as /openapi.json"),
    source: Optional[List[str]] = typer.Option(None, help="source directory (repeatable)"),
    git: Optional[str] = typer.Option(None, help="git URL[@ref] to clone at scan time"),
    logs: Optional[List[str]] = typer.Option(None, help="log export path or glob, optionally path:type (repeatable)"),
    environment: str = typer.Option("staging", help="lab | staging | production | ..."),
    ca_bundle: Optional[str] = typer.Option(None, help="CA bundle for a private PKI"),
    out: Optional[str] = typer.Option(None, help="output file (default configs/targets/<id>.yaml)"),
    force: bool = typer.Option(False, help="overwrite an existing profile"),
) -> None:
    """Draft a target profile for an authorized product from its OpenAPI document, source and logs."""
    from pathlib import Path

    from t3agent.core.config import get_settings
    from t3agent.targets.onboard import draft_profile, load_openapi, to_yaml

    s = get_settings()
    dest = Path(out) if out else s.targets_dir / f"{target_id}.yaml"
    if dest.exists() and not force:
        console.print(f"[red]{dest} exists (use --force)[/]")
        raise typer.Exit(1)
    doc = None
    if openapi:
        verify = (str(s.root / ca_bundle) if ca_bundle and not Path(ca_bundle).is_absolute() else ca_bundle) or True
        doc = load_openapi(openapi, base_url, verify=verify)
    prof, notes = draft_profile(target_id, base_url=base_url, openapi=doc, source=list(source or []), git=git, logs=list(logs or []),
                                environment=environment, ca_bundle=ca_bundle)
    from t3agent.targets.profile import TargetProfile

    TargetProfile(**prof)  # the draft must load
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(to_yaml(prof, notes), encoding="utf-8")
    console.print(f"[green]wrote[/] {dest}")
    svc = prof.get("service") or {}
    console.print(f"  auth: {list((svc.get('auth') or {}).keys()) or '-'} · jwt oracle: {(svc.get('jwt') or {}).get('protected', {}).get('path', '-')} · "
                  f"samplers: {[x['id'] for x in svc.get('samplers', [])]} · sbom: {[x['type'] for x in prof.get('sbom', [])]} · telemetry: {[x['type'] for x in prof.get('telemetry', [])]}")
    for n in notes:
        console.print(f"  [yellow]-[/] {n}")
    console.print(f"Next: edit the TODOs, export the credentials, then ./t3 targets check {target_id}")


@targets_app.command("check")
def targets_check(target_id: str, offline: bool = typer.Option(False, help="do not contact the service / git remote")) -> None:
    """Check a profile end to end: env vars, source, SBOM, telemetry, TLS, health, login, JWT oracle, JWKS, samplers, logs."""
    from t3agent.targets.client import reset_state
    from t3agent.targets.onboard import check_profile
    from t3agent.targets.profile import get_target

    prof = get_target(target_id)
    reset_state(prof.id)
    rows = check_profile(prof, send=not offline)
    t = Table("check", "status", "detail")
    color = {"OK": "green", "WARN": "yellow", "FAIL": "red", "SKIP": "dim"}
    for r in rows:
        t.add_row(r["check"], f"[{color[r['status']]}]{r['status']}[/]", r["detail"])
    console.print(t)
    from t3agent.targets.client import request_stats

    console.print(f"requests sent: {request_stats(prof.id)['requests']}")
    raise typer.Exit(1 if any(r["status"] == "FAIL" for r in rows) else 0)


@targets_app.command("record")
def targets_record(
    target_id: str,
    out: Optional[str] = typer.Option(None, "--out", help="workspace output file (default workflows/<target>-<identity>.har)"),
    identity: str = typer.Option("", "--identity", help="configured identity to label this flow, e.g. alice"),
    duration_s: int = typer.Option(180, "--duration", min=1, max=600, help="seconds to interact with the headed browser"),
    headless: bool = typer.Option(False, "--headless", help="capture a headless flow (manual interaction is unavailable)"),
) -> None:
    """Record a bounded, same-origin Playwright workflow and scrub credentials before saving the HAR."""
    import asyncio
    from pathlib import Path

    from t3agent.core.config import get_settings
    from t3agent.targets.profile import get_target
    from t3agent.targets.recorder import record_playwright_har

    settings = get_settings()
    profile = get_target(target_id)
    identity = identity or "anonymous"
    dest = Path(out).expanduser() if out else settings.root / "workflows" / f"{target_id}-{identity}.har"
    if not dest.is_absolute():
        dest = settings.root / dest
    try:
        dest.resolve().relative_to(settings.root.resolve())
    except ValueError:
        console.print("[red]output path must be inside the project workspace[/]")
        raise typer.Exit(2)
    try:
        result = asyncio.run(record_playwright_har(profile, dest, identity_id="" if identity == "anonymous" else identity,
                                                   duration_s=duration_s, headless=headless))
    except Exception as e:
        console.print(f"[red]workflow capture failed:[/] {type(e).__name__}: {e}")
        raise typer.Exit(1)
    console.print(f"[green]saved scrubbed HAR[/] {result['output']}")
    console.print(f"  target={target_id} identity={identity} entries={result['entries']} sha256={result['har_sha256']}")


# ---------------------------------------------------------------- runs / evidence
@runs_app.command("list")
def runs_list(limit: int = 20) -> None:
    from t3agent.core.config import get_settings
    from t3agent.core.runs import RunIndex

    idx = RunIndex(get_settings().evidence_dir / "runs.db")
    t = Table("run_id", "target", "mode", "status", "gate", "findings", "evidence")
    for r in idx.list(limit):
        t.add_row(r["run_id"], r["target_id"] or "", r["mode"] or "", r["status"] or "", r["gate"] or "", str(r["n_findings"]), str(r["n_evidence"]))
    console.print(t)


@runs_app.command("verify")
def runs_verify(run_id: str) -> None:
    """Verify the hash chain of a run's evidence log."""
    from t3agent.core.config import get_settings
    from t3agent.core.evidence import EvidenceStore

    d = get_settings().evidence_dir / run_id
    res = EvidenceStore(d, run_id).verify()
    console.print_json(json.dumps(res))
    raise typer.Exit(0 if res["ok"] else 1)


@runs_app.command("show")
def runs_show(run_id: str) -> None:
    from t3agent.core.runs import load_run

    r = load_run(run_id)
    console.print_json(json.dumps({"manifest": r["manifest"], "findings": len(r["findings"]), "evidence": len(r["evidence"])}))


# Sub-command groups implemented in their own modules are attached lazily so that
# `t3 --help` stays fast and optional dependencies are only imported when used.
def _attach_optional() -> None:
    import importlib

    for mod in (
        "t3agent.lab.cli",
        "t3agent.data.cli",
        "t3agent.agent.cli",
        "t3agent.agent.llm_cli",
        "t3agent.eval.cli",
        "t3agent.web.cli",
        "t3agent.tools.telemetry.cli",
    ):
        try:
            importlib.import_module(mod)
        except ModuleNotFoundError as e:
            if not e.name or not e.name.startswith("t3agent"):
                raise


_attach_optional()
