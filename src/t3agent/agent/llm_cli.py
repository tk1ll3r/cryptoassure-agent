"""`t3 llm ...` (multi-provider account & API connections) and `t3 agent run / resume`."""
from __future__ import annotations

import sys
from typing import List, Optional

import typer
from rich.table import Table

from t3agent.cli import app, console

llm_app = typer.Typer(no_args_is_help=True, help="LLM connections (account-login CLIs & API providers) and model choice")
agent_app = typer.Typer(no_args_is_help=True, help="Run or resume the CryptoAssure LLM agent harness")
app.add_typer(llm_app, name="llm")
app.add_typer(agent_app, name="agent")


def _fmt_price(x) -> str:
    return "-" if x is None else (f"{x:g}")


@llm_app.command("providers")
def providers() -> None:
    """All supported LLM providers (Account-Login CLIs, Direct APIs, Local Ollama) and how each signs in."""
    from t3agent.agent.providers import PROVIDERS

    t = Table("provider", "transport", "platform", "default model", "sign in")
    for p in PROVIDERS.values():
        t.add_row(p.id, p.transport, p.label, p.default_model, p.login)
    console.print(t)


@llm_app.command("connect")
def connect(
    name: str = typer.Argument(..., help="connection name, e.g. claude-account, gpt-account, gemini-account, deepseek"),
    provider: str = typer.Option("claude-account", "--provider", "-p", help="claude-account | gpt-account | gemini-account | deepseek | openai | gemini | openrouter | ollama | openai-compat | anthropic | aws | bedrock | vertex | google-cloud | foundry"),
    profile: Optional[str] = typer.Option(None, help="anthropic: `ant auth login --profile <name>` profile"),
    api_key_env: Optional[str] = typer.Option(None, help="NAME of the environment variable holding an API key"),
    base_url: Optional[str] = typer.Option(None, help="custom OpenAI-compatible base URL (deepseek, ollama, openai-compat, ...)"),
    thinking_mode: Optional[str] = typer.Option(None, help="deepseek/openai-compat thinking mode: auto | enabled | disabled"),
    binary: Optional[str] = typer.Option(None, help="override CLI binary path for claude-account / gpt-account / gemini-account"),
    region: Optional[str] = typer.Option(None, help="aws / bedrock / vertex region"),
    aws_profile: Optional[str] = typer.Option(None, help="AWS profile (aws, bedrock)"),
    workspace_id: Optional[str] = typer.Option(None, help="Claude workspace id (aws, google-cloud)"),
    project: Optional[str] = typer.Option(None, help="Google Cloud project (vertex, google-cloud)"),
    location: Optional[str] = typer.Option(None, help="google-cloud location"),
    resource: Optional[str] = typer.Option(None, help="Foundry resource name"),
    model: Optional[str] = typer.Option(None, help="default model for this connection"),
    default: bool = typer.Option(False, "--default", help="make it the default connection"),
) -> None:
    """Add or update an LLM connection. Stores zero secrets."""
    from t3agent.agent.providers import PROVIDERS, Connection, credential_status, load_config, save_config

    if provider not in PROVIDERS:
        raise typer.BadParameter(f"provider must be one of {', '.join(PROVIDERS)}")
    k = PROVIDERS[provider]
    given = {
        "profile": profile, "api_key_env": api_key_env, "base_url": base_url, "thinking_mode": thinking_mode,
        "binary": binary, "region": region, "aws_profile": aws_profile, "workspace_id": workspace_id,
        "project": project, "location": location, "resource": resource,
    }
    wrong = [f for f, v in given.items() if v and f not in k.fields]
    if wrong:
        raise typer.BadParameter(f"{provider} takes {', '.join(k.fields)}; not {', '.join(wrong)}")
    cfg = load_config()
    entry = {"provider": provider, **{f: v for f, v in given.items() if v}}
    if model:
        entry["model"] = model
    elif k.default_model:
        entry["model"] = k.default_model
    cfg["connections"][name] = entry
    if default or len(cfg["connections"]) == 1:
        cfg["default"]["connection"] = name
        cfg["default"]["model"] = entry.get("model") or k.default_model
    p = save_config(cfg)
    ok, detail = credential_status(Connection(name, provider, entry))
    console.print(f"[green]saved[/] connection '{name}' ({k.label}) in {p}")
    console.print(f"  credential: [{'green' if ok else 'yellow'}]{detail}[/]")
    if not ok:
        console.print(f"  sign in: [bold]{k.login}[/]")
    console.print(f"Next: ./t3 llm check {name}   then   ./t3 llm use -c {name}")


@llm_app.command("disconnect")
def disconnect(name: str) -> None:
    """Remove a connection from configs/llm.yaml (the platform sign-in itself is untouched)."""
    from t3agent.agent.providers import load_config, save_config

    cfg = load_config()
    if name not in cfg["connections"]:
        console.print(f"[red]no connection '{name}'[/]")
        raise typer.Exit(1)
    del cfg["connections"][name]
    if cfg["default"].get("connection") == name:
        cfg["default"]["connection"] = next(iter(cfg["connections"]), "anthropic")
    save_config(cfg)
    console.print(f"removed '{name}'")


@llm_app.command("list")
def list_connections() -> None:
    """Connections, transport, credential state (local/CLI check, zero tokens spent) and default model."""
    from t3agent.agent.providers import connections, credential_status, load_config

    cfg = load_config()
    d = cfg["default"]
    t = Table("", "connection", "provider", "transport", "settings", "credential")
    for c in connections(cfg):
        ok, detail = credential_status(c)
        t.add_row(
            "*" if c.name == d["connection"] else "",
            c.name,
            c.provider,
            c.kind.transport,
            ", ".join(f"{k}={v}" for k, v in c.settings.items()) or "-",
            f"[{'green' if ok else 'yellow'}]{detail}[/]",
        )
    console.print(t)
    console.print(f"default: connection [bold]{d['connection']}[/], model [bold]{d['model']}[/], effort {d['effort']}")


@llm_app.command("check")
def check(connection: Optional[str] = typer.Argument(None, help="connection name (default: the default connection)")) -> None:
    """Verify the sign-in (official CLI auth status for account providers, or free GET /models for APIs)."""
    from t3agent.agent.providers import credential_status, get_connection, list_models

    c = get_connection(connection)
    ok, detail = credential_status(c)
    console.print(f"{c.name} ({c.provider}/{c.kind.transport}): {detail}")
    if not ok:
        console.print(f"sign in: [bold]{c.kind.login}[/]")
        raise typer.Exit(1)
    if c.kind.transport == "cli_account":
        console.print(f"[green]OK[/]: official '{c.kind.cli_binary}' account session is ready (run `./t3 llm test -c {c.name}` for end-to-end ping)")
        return
    if not c.kind.models_api:
        console.print("[yellow]this platform has no free check; verify with `./t3 llm test` (billed)[/]")
        return
    try:
        rows = list_models(c, online=True)
    except Exception as e:
        console.print(f"[red]{type(e).__name__}: {e}[/]")
        raise typer.Exit(1)
    console.print(f"[green]OK[/]: API accepted credential; {len(rows)} models visible")


@llm_app.command("models")
def models(connection: Optional[str] = typer.Option(None, "--connection", "-c"), offline: bool = typer.Option(False, help="catalog only, no API call")) -> None:
    """Models available on a connection, with list prices & context windows."""
    from t3agent.agent.providers import get_connection, list_models, load_config

    c = get_connection(connection)
    try:
        rows = list_models(c, online=not offline)
    except Exception as e:
        console.print(f"[yellow]live model list failed ({type(e).__name__}: {e}); showing catalog[/]")
        rows = list_models(c, online=False)
    cur = load_config()["default"]["model"]
    t = Table("", "model id", "name", "in $/M", "out $/M", "cache $/M", "ctx", "note")
    for r in rows:
        ctx_k = f"{r['context'] // 1000}K" if r.get("context") else "-"
        t.add_row(
            "*" if r["id"] == cur else "",
            r["api_id"],
            r["name"],
            _fmt_price(r["input"]),
            _fmt_price(r["output"]),
            _fmt_price(r["cache_read"]),
            ctx_k,
            r.get("note") or "",
        )
    console.print(t)


def _pick(title: str, options: list[str], current: str | None = None) -> str:
    for i, o in enumerate(options, 1):
        console.print(f"  {i:2d}. {o}{'  (current)' if o == current else ''}")
    ans = typer.prompt(title, default=str(options.index(current) + 1) if current in options else "1")
    return options[int(ans) - 1] if ans.isdigit() and 1 <= int(ans) <= len(options) else ans


@llm_app.command("use")
def use(
    connection: Optional[str] = typer.Option(None, "--connection", "-c"),
    model: Optional[str] = typer.Option(None, "--model", "-m"),
    effort: Optional[str] = typer.Option(None, help="low | medium | high | xhigh | max"),
    offline: bool = typer.Option(False, help="choose from catalog without calling the models API"),
) -> None:
    """Choose the default connection, model and effort for the agent."""
    from t3agent.agent import llm_catalog as cat
    from t3agent.agent.providers import get_connection, list_models, load_config, save_config

    cfg = load_config()
    d = cfg["default"]
    interactive = sys.stdin.isatty()
    if not connection and interactive and len(cfg["connections"]) > 1:
        connection = _pick("connection", list(cfg["connections"]), d["connection"])
    c = get_connection(connection or d["connection"], cfg)
    if not model and interactive:
        try:
            rows = list_models(c, online=not offline)
        except Exception as e:
            console.print(f"[yellow]live model list failed ({type(e).__name__}); using catalog[/]")
            rows = list_models(c, online=False)
        ids = [r["id"] for r in rows] or [c.kind.default_model]
        model = _pick("model", ids, c.get("model") or d["model"])
    model = model or c.get("model") or c.kind.default_model or d["model"]
    mi = cat.info(model)
    if not effort and interactive and mi and mi.efforts:
        effort = _pick("effort", list(mi.efforts), d["effort"] if d["effort"] in mi.efforts else "high")
    d.update({"connection": c.name, "model": model, "effort": effort or d["effort"]})
    save_config(cfg)
    eff = cat.clamp_effort(model, d["effort"])
    console.print(f"default: [bold]{c.name}[/] ({c.provider}/{c.kind.transport}) -> [bold]{model}[/], effort {eff or '-'}")


@llm_app.command("test")
def test(connection: Optional[str] = typer.Option(None, "--connection", "-c"), model: Optional[str] = typer.Option(None, "--model", "-m")) -> None:
    """Send one tiny ping to prove the connection (account CLI or API) and model work end to end."""
    from t3agent.agent.llm import LLM
    from t3agent.agent.providers import get_connection, load_config

    cfg = load_config()
    c = get_connection(connection, cfg)
    use_model = model or c.get("model") or (cfg["default"]["model"] if c.name == cfg["default"]["connection"] else None) or c.kind.default_model
    if c.kind.transport == "cli_account":
        from t3agent.agent.backends.cli_account import ping_cli_account

        res = ping_cli_account(c, use_model)
        console.print(f"[green]OK[/] {c.name}/{use_model} ({c.provider}): reply={res['reply']!r} tokens in {res['input_tokens']} out {res['output_tokens']}")
        return
    llm = LLM(c, use_model, effort="low", max_tokens=1024)
    msg = llm.turn("Reply with the single word OK.", [], [{"role": "user", "content": "ping"}])
    text = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text")
    u = llm.meter.totals()
    console.print(f"[green]OK[/] {c.name}/{llm.api_model}: stop={msg.stop_reason} reply={text.strip()[:60]!r} tokens in {u['input_tokens']} out {u['output_tokens']} cost ${u['cost_usd']:.5f}")


# ---------------------------------------------------------------- live view of an agent run
class Printer:
    def __init__(self, show_text: bool = True):
        self.show_text = show_text
        self.block = None

    def __call__(self, kind: str, data) -> None:
        if kind == "turn":
            console.print(f"\n[bold magenta]── turn {data}[/]")
        elif kind == "block_start":
            if self.block in ("text", "thinking"):
                console.print()
            self.block = data
        elif kind == "thinking" and self.show_text:
            console.print(data, end="", soft_wrap=True, highlight=False, markup=False, style="dim")
        elif kind == "text" and self.show_text:
            console.print(data, end="", soft_wrap=True, highlight=False, markup=False)
        elif kind == "fallback":
            console.print(f"\n[yellow]refusal fallback: {data['from']} -> {data['to']}[/]")
        elif kind == "tool_call":
            if self.block:
                console.print()
                self.block = None
            args = ", ".join(f"{k}={str(v)[:50]}" for k, v in (data["args"] or {}).items())
            console.print(f"  [cyan]→ {data['name']}[/]({args})")
        elif kind == "tool_done":
            st = "[green]ok[/]" if data["ok"] else f"[red]{data['error']}[/]"
            console.print(f"  [cyan]← {data['name']}[/] {st} {data['seconds']}s evidence {data['evidence_id']}")
        elif kind == "usage":
            if self.block:
                console.print()
                self.block = None
            cost = f"${data['cost_usd']:.4f}" if data["cost_usd"] is not None else "$?"
            console.print(f"  [dim]tokens in {data['input_tokens']} (+{data['cache_read_input_tokens']} cached, {data['cache_write_tokens']} written) out {data['output_tokens']}  {cost}[/]")


def require_credentials(connection: str | None) -> None:
    """Stop before creating a run when the connection has no usable sign-in (checked locally)."""
    from t3agent.agent.providers import credential_status, get_connection

    c = get_connection(connection)
    ok, detail = credential_status(c)
    if not ok:
        console.print(f"[red]connection '{c.name}' ({c.provider}): {detail}[/]")
        console.print(f"sign in: [bold]{c.kind.login}[/]")
        raise typer.Exit(2)


def print_agent_summary(ctx) -> None:
    from t3agent.agent.cli import print_run_summary

    print_run_summary(ctx)
    u = ctx.manifest.usage or {}
    if u:
        console.print(
            f"LLM: {u.get('connection')}/{u.get('model')} ({u.get('provider')}/{u.get('transport')}) effort {u.get('effort')} · {u.get('turns')} turns · "
            f"in {u.get('input_tokens')} (+{u.get('cache_read_input_tokens')} cached, hit {u.get('cache_hit_ratio')}) out {u.get('output_tokens')} · "
            f"[bold]${u.get('cost_usd')}[/] · policy={ctx.policy.mode}"
        )
    hm = (ctx.artifacts.get("agent") or {}).get("harness_metrics") or {}
    if hm:
        console.print(
            f"Harness: pruned {hm.get('pruned_blocks', 0)} blocks ({hm.get('pruned_chars', 0):,} chars), "
            f"compactions={hm.get('compactions', 0)}, doom_hints={hm.get('doom_loop_hints', 0)}, retries={hm.get('retries', 0)}"
        )
    rep = ctx.artifacts.get("agent", {}).get("report")
    if rep:
        console.print(f"Agent recommendation: [bold]{rep['verdict_recommendation']}[/] (gate: {ctx.manifest.gate.verdict if ctx.manifest.gate else '?'})")
        console.print(rep["summary"])
    else:
        console.print(f"[yellow]agent stopped without a report ({ctx.artifacts.get('agent', {}).get('stop')})[/]")


@agent_app.command("run")
def agent_run(
    target: str = typer.Option(..., "--target", "-t"),
    connection: Optional[str] = typer.Option(None, "--connection", "-c", help="LLM connection (claude-account, gpt-account, gemini-account, deepseek, ...)"),
    model: Optional[str] = typer.Option(None, "--model", "-m"),
    effort: Optional[str] = typer.Option(None, help="low | medium | high | xhigh | max"),
    policy: Optional[str] = typer.Option(None, "--policy", help="auto | constrained | unconstrained | bypass"),
    task: Optional[str] = typer.Option(None, help="what to do (default: full pre-production assessment)"),
    llm_only: bool = typer.Option(False, "--llm-only", help="ablation: source-reading tools only, no detectors or live tests"),
    max_turns: Optional[int] = typer.Option(None, help="stop after N model turns"),
    budget_usd: Optional[float] = typer.Option(None, help="stop when the list-price cost reaches this amount"),
    wall_clock: Optional[int] = typer.Option(None, "--wall-clock", help="account CLIs: stop the session after N seconds and keep partial results (default 900)"),
    level: Optional[str] = typer.Option(None, help="dynamic level: passive | active | full"),
    allow_state_change: bool = typer.Option(False, "--allow-state-change"),
    operation_mode: Optional[str] = typer.Option(None, "--operation-mode", help="read-only | safe-active | unconstrained-authorized"),
    tests: Optional[List[str]] = typer.Option(None, "--test"),
    nonce_samples: int = typer.Option(1500),
    coverage_advisory: bool = typer.Option(True, "--coverage-advisory/--no-coverage-advisory", help="remind once if target interfaces were skipped before submit_report"),
    auto_recon: bool = typer.Option(True, "--auto-recon/--no-auto-recon", help="run bounded read-only surface discovery and hypothesis planning before the first model turn"),
    quiet: bool = typer.Option(False, help="do not stream the model's text and reasoning summaries"),
) -> None:
    """Run the CryptoAssure LLM agent harness; the deterministic gate always decides the verdict."""
    from t3agent.agent.cli import _progress, confirm_unrestricted
    from t3agent.agent.loop import run_agent

    if level and level not in ("passive", "active", "full"):
        raise typer.BadParameter("level must be passive, active or full")
    if policy and policy not in ("auto", "constrained", "unconstrained", "bypass"):
        raise typer.BadParameter("policy must be auto, constrained, unconstrained or bypass")
    if operation_mode and operation_mode not in ("read-only", "safe-active", "unconstrained-authorized"):
        raise typer.BadParameter("operation-mode must be read-only, safe-active or unconstrained-authorized")
    opts = {
        "tests": tests or None,
        "nonce_samples": nonce_samples,
        "level": level,
        "allow_state_change": allow_state_change,
        "operation_mode": operation_mode,
        "policy": policy,
        "coverage_advisory": coverage_advisory,
        "auto_recon": auto_recon,
        "llm": {k: v for k, v in {"connection": connection, "model": model, "effort": effort, "task": task, "max_turns": max_turns, "budget_usd": budget_usd,
                                       "wall_clock_s": wall_clock}.items() if v is not None},
    }
    require_credentials(connection)
    confirm_unrestricted(target, policy, opts)
    ctx = run_agent(target, mode="llm-only" if llm_only else "agent", options=opts, progress=_progress, stream=Printer(show_text=not quiet))
    console.print()
    print_agent_summary(ctx)
    verdict = ctx.manifest.gate.verdict if ctx.manifest.gate else "ERROR"
    raise typer.Exit({"PASS": 0, "CONDITIONAL": 0, "FAIL": 3}.get(verdict, 4))


@agent_app.command("resume")
def agent_resume(
    run_id: str = typer.Argument(..., help="run id to resume from its persisted harness checkpoint"),
    extra_turns: int = typer.Option(30, help="additional model turns allowed"),
    budget_usd: Optional[float] = typer.Option(None, help="updated USD budget cap"),
    quiet: bool = typer.Option(False),
) -> None:
    """Resume an interrupted or budget-stopped agent run from its SessionSurface checkpoint."""
    from t3agent.agent.cli import _progress
    from t3agent.agent.loop import resume_agent

    ctx = resume_agent(run_id, extra_turns=extra_turns, budget_usd=budget_usd, progress=_progress, stream=Printer(show_text=not quiet))
    console.print()
    print_agent_summary(ctx)
    verdict = ctx.manifest.gate.verdict if ctx.manifest.gate else "ERROR"
    raise typer.Exit({"PASS": 0, "CONDITIONAL": 0, "FAIL": 3}.get(verdict, 4))
