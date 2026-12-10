"""Web dashboard (FastAPI + Jinja2 + plain JS / Server-Sent Events).

No authentication in this build (dashboard_auth is a constraint to add later); it binds to
127.0.0.1 by default. Every action goes through the same tool registry / pipeline as the CLI.
"""
from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape

from t3agent import __version__
from t3agent.core.config import get_settings
from t3agent.core.evidence import EvidenceStore
from t3agent.core.policy import default_policy
from t3agent.core.runs import RunContext, RunIndex, load_run
from t3agent.targets.profile import get_target, list_targets

HERE = Path(__file__).parent
env = Environment(
    loader=ChoiceLoader([FileSystemLoader(str(HERE / "templates")), FileSystemLoader(str(HERE.parent / "report" / "templates"))]),
    autoescape=select_autoescape(["html"]),
)
env.filters["short"] = lambda s, n=12: (s or "")[:n]
env.filters["tail"] = lambda s: (s or "").split(":")[-1]
env.filters["pretty"] = lambda o: json.dumps(o, indent=2, ensure_ascii=False, default=str)

app = FastAPI(title="Topic 03 dashboard", version=__version__)
_jobs: dict[str, threading.Thread] = {}


def page(name: str, request: Request, **kw: Any) -> HTMLResponse:
    s = get_settings()
    return HTMLResponse(env.get_template(name).render(request=request, version=__version__, policy_mode=default_policy().mode, **kw))


def _index() -> RunIndex:
    return RunIndex(get_settings().evidence_dir / "runs.db")


@app.get("/", response_class=HTMLResponse)
def overview(request: Request):
    from t3agent.lab.manager import LabManager

    runs = _index().list(30)
    try:
        lab = LabManager().status()
    except Exception as e:  # pragma: no cover
        lab = [{"service": "lab", "running": False, "healthy": False, "url": str(e), "build": None, "pid": None}]
    targets = list_targets()
    last_by_target: dict[str, dict] = {}
    for r in runs:
        last_by_target.setdefault(r["target_id"], r)
    return page("index.html", request, runs=runs, lab=lab, targets=targets, last=last_by_target)


@app.get("/scan", response_class=HTMLResponse)
def scan_form(request: Request, target: str = ""):
    from t3agent.tools.dynamic.suite import list_tests

    return page("scan.html", request, targets=list_targets(), tests=list_tests(), selected=target)


@app.post("/scan")
def scan_start(target: str = Form(...), mode: str = Form("pipeline"), nonce_samples: int = Form(1500), no_dynamic: bool = Form(False), tests: list[str] = Form(default=[])):
    get_target(target)  # 404 early on unknown targets
    opts = {"nonce_samples": nonce_samples, "no_dynamic": no_dynamic, "tests": tests or None}
    ctx = RunContext(target, mode, options=opts)

    def job():
        try:
            if mode == "pipeline":
                from t3agent.agent.pipeline import run_pipeline

                run_pipeline(target, options=opts, ctx=ctx)
            else:
                from t3agent.agent.loop import run_agent

                run_agent(target, mode=mode, options=opts, ctx=ctx)
        except Exception as e:
            ctx.emit("error", f"{type(e).__name__}: {e}")
            if ctx.manifest.status == "running":
                ctx.finish("error")

    th = threading.Thread(target=job, daemon=True)
    _jobs[ctx.run_id] = th
    th.start()
    return RedirectResponse(f"/runs/{ctx.run_id}", status_code=303)


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def run_detail(request: Request, run_id: str):
    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    s = get_settings()
    report = (s.reports_dir / f"{run_id}.html").exists()
    return page("run.html", request, r=r, m=r["manifest"], report=report, dyn=(r.get("dynamic") or {}).get("results", []), cov=(r.get("coverage") or {}).get("requirements", {}))


@app.get("/runs/{run_id}/events")
async def run_events(run_id: str):
    s = get_settings()
    d = s.evidence_dir / run_id

    async def gen():
        pos = 0
        idle = 0
        while True:
            p = d / "progress.jsonl"
            if p.exists():
                with open(p, encoding="utf-8") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                for line in chunk.splitlines():
                    if line.strip():
                        yield f"data: {line}\n\n"
                        idle = 0
            m = d / "manifest.json"
            status = json.loads(m.read_text()).get("status") if m.exists() else "running"
            if status != "running":
                idle += 1
                if idle > 2:
                    yield 'event: done\ndata: {}\n\n'
                    return
            await asyncio.sleep(0.5)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/runs/{run_id}/verify")
def run_verify(run_id: str):
    d = get_settings().evidence_dir / run_id
    if not d.exists():
        raise HTTPException(404)
    return JSONResponse(EvidenceStore(d, run_id).verify())


@app.get("/runs/{run_id}/evidence/{seq}", response_class=HTMLResponse)
def evidence_detail(request: Request, run_id: str, seq: str):
    d = get_settings().evidence_dir / run_id
    st = EvidenceStore(d, run_id)
    eid = seq if ":" in seq else f"{run_id}:{seq}"
    rec = st.get(eid)
    if not rec:
        raise HTTPException(404)
    return page("evidence.html", request, run_id=run_id, rec=rec.model_dump(), result=st.load_result(eid))


@app.get("/reports/{name}")
def report_file(name: str):
    p = get_settings().reports_dir / Path(name).name
    if not p.exists():
        if name.endswith(".html"):
            from t3agent.report.render import render_run

            render_run(name[:-5])
        else:
            raise HTTPException(404)
    return FileResponse(p)


@app.get("/targets/{target_id}", response_class=HTMLResponse)
def target_detail(request: Request, target_id: str):
    t = get_target(target_id)
    return page("target.html", request, t=t, raw=t.model_dump(mode="json"), runs=_index().list(50, target_id))


@app.get("/lab", response_class=HTMLResponse)
def lab_page(request: Request):
    from t3agent.lab.manager import LabManager
    from t3agent.lab.mutate import DEFAULT_FLAWED, load_mutations

    return page("lab.html", request, lab=LabManager().status(), muts=list(load_mutations().values()), default=DEFAULT_FLAWED)


@app.post("/lab/{action}")
def lab_action(action: str, service: str = Form(""), mutations: str = Form("")):
    from t3agent.lab import mutate
    from t3agent.lab.manager import LabManager

    m = LabManager()
    if action == "build-flawed":
        mutate.build_flawed(mutations or None)
        m.restart("cv-flawed")
    elif action == "build-variant":
        p = mutate.build_variant(mutations)
        m.start(f"variant:{p.name}")
    elif action in ("start", "stop", "restart"):
        getattr(m, action)(service)
    elif action == "up":
        m.up()
    elif action == "down":
        m.down()
    else:
        raise HTTPException(400, "unknown action")
    return RedirectResponse("/lab", status_code=303)


@app.get("/policy", response_class=HTMLResponse)
def policy_page(request: Request):
    from t3agent.agent.registry import ToolRegistry

    return page("policy.html", request, policy=default_policy().describe(), tools=sorted(ToolRegistry().tools.values(), key=lambda t: (t.category, t.name)))


@app.get("/api/runs")
def api_runs():
    return _index().list(100)
