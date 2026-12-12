"""CryptoAssure Studio Web Dashboard (FastAPI + Jinja2 + Vanilla ES6 / SSE).

DeepSeek-Harness-inspired interactive agent workbench:
  * Full-viewport collapsible sidebar with recent sessions & active model indicator
  * Live streaming SSE for thinking, assistant text, tool calls, token/cache/cost & harness compaction
  * Instant model/provider switching (claude-account, gpt-account, gemini-account, deepseek, openai, ollama, ...)
    applied immediately on the very next prompt turn, with optional Save as Default
  * Context optimization controls (balanced / aggressive / verbatim pruning & forced compaction handoff)
"""
from __future__ import annotations

import asyncio
import copy
import json
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape

from t3agent import __version__
from t3agent.core.config import get_settings
from t3agent.core.evidence import EvidenceStore
from t3agent.core.policy import default_policy, resolve_policy
from t3agent.core.runs import RunContext, RunIndex, load_run
from t3agent.targets.profile import get_target, list_targets

HERE = Path(__file__).parent
STATIC_DIR = HERE / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

env = Environment(
    loader=ChoiceLoader([FileSystemLoader(str(HERE / "templates")), FileSystemLoader(str(HERE.parent / "report" / "templates"))]),
    autoescape=select_autoescape(["html"]),
)
env.filters["short"] = lambda s, n=12: (s or "")[:n]
env.filters["tail"] = lambda s: (s or "").split(":")[-1]
env.filters["pretty"] = lambda o: json.dumps(o, indent=2, ensure_ascii=False, default=str)
env.filters["gate_label"] = lambda s: {"PASS": "Pass", "FAIL": "Fail", "CONDITIONAL": "Conditional", "WARN": "Warn", "running": "Running", "done": "Done", "error": "Error", "cancelled": "Cancelled"}.get(str(s or ""), str(s or "").capitalize())

# ------------------------------------------------------------------ i18n (vi default, en optional)
I18N_DIR = HERE / "i18n"
LANGS = ("vi", "en")
THEMES = ("light", "dark", "system")
_i18n_cache: dict[str, dict[str, str]] = {}


def i18n_table(lang: str) -> dict[str, str]:
    lang = lang if lang in LANGS else "vi"
    if lang not in _i18n_cache:
        try:
            _i18n_cache[lang] = json.loads((I18N_DIR / f"{lang}.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _i18n_cache[lang] = {}
    return _i18n_cache[lang]


def translate(lang: str, key: str, **kw: Any) -> str:
    txt = i18n_table(lang).get(key) or i18n_table("vi").get(key) or key
    if kw:
        try:
            txt = txt.format(**kw)
        except (KeyError, IndexError, ValueError):
            pass
    return txt


def request_lang(request: Request | None) -> str:
    if request is None:
        return "vi"
    q = (request.query_params.get("lang") or "").lower()
    if q in LANGS:
        return q
    c = (request.cookies.get("ca_lang") or "").lower()
    return c if c in LANGS else "vi"


def request_theme(request: Request | None) -> str:
    if request is None:
        return "light"
    q = (request.query_params.get("theme") or "").lower()
    if q in THEMES:
        return q
    c = (request.cookies.get("ca_theme") or "").lower()
    return c if c in THEMES else "light"


def _rel_time(iso: str | None, lang: str) -> str:
    from datetime import datetime, timezone

    if not iso:
        return ""
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    secs = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    if secs < 60:
        return translate(lang, "time.now")
    if secs < 3600:
        return translate(lang, "time.min", n=secs // 60)
    if secs < 86400:
        return translate(lang, "time.hour", n=secs // 3600)
    return translate(lang, "time.day", n=secs // 86400)


CHECKPOINT_RE = __import__("re").compile(r"<ASSESSMENT_CHECKPOINT>.*?</ASSESSMENT_CHECKPOINT>\s*(?:Follow-up task:\s*)?", __import__("re").S)


def display_prompt(text: str | None) -> str:
    """The part of a stored task the operator typed (without a compaction/handoff checkpoint)."""
    t = CHECKPOINT_RE.sub("", str(text or "")).strip()
    if t.startswith("Follow-up task:"):
        t = t[len("Follow-up task:"):].strip()
    return t


app = FastAPI(title="CryptoAssure Studio", version=__version__)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
_jobs_lock = threading.Lock()
_jobs: dict[str, threading.Thread] = {}
_cancel_events: dict[str, threading.Event] = {}

VALID_EFFORTS = frozenset({"off", "low", "medium", "high", "xhigh", "max"})
CANONICAL_STEPS = (
    "scope",
    "inventory",
    "requirement_plan",
    "static",
    "dynamic",
    "vuln_enrichment",
    "threat_hunting",
    "evidence_fusion",
    "remediation",
    "release_gate",
)
_TOOL_TO_STEP = {
    "describe_target": "scope",
    "collect_sbom": "inventory",
    "get_requirements": "requirement_plan",
    "list_dynamic_tests": "requirement_plan",
    "run_static_scan": "static",
    "scan_secrets": "static",
    "read_file": "static",
    "search_code": "static",
    "list_files": "static",
    "run_dynamic_suite": "dynamic",
    "inspect_telemetry": "threat_hunting",
    "run_retest": "remediation",
    "submit_report": "release_gate",
}


def _normalize_effort(model: str, raw_effort: Any, *, default_if_empty: str = "") -> str:
    from t3agent.agent import llm_catalog as cat

    eff = str(raw_effort or "").strip().lower()
    if not eff:
        eff = str(default_if_empty or "").strip().lower()
    if not eff:
        return ""
    if eff not in VALID_EFFORTS:
        raise HTTPException(400, f"invalid effort '{raw_effort}' (expected one of {', '.join(sorted(VALID_EFFORTS))})")
    mi = cat.info(model) if model else None
    if eff == "off":
        return "" if (mi is not None and (mi.thinking == "none" or not mi.efforts)) else "off"
    if not model:
        return eff
    clamped = cat.clamp_effort(model, eff)
    return clamped if clamped is not None else ""


def _enrich_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from t3agent import knowledge

    rems = knowledge.remediations()
    out: list[dict[str, Any]] = []
    for f in findings or []:
        item = dict(f)
        rem = item.get("remediation")
        rid = rem.get("remediation_id") if isinstance(rem, dict) else None
        detail = rems.get(rid) if rid else None
        item["remediation_detail"] = copy.deepcopy(detail) if isinstance(detail, dict) else None
        out.append(item)
    return out


def _compute_steps(r: dict[str, Any]) -> dict[str, str]:
    steps: dict[str, str] = {name: "pending" for name in CANONICAL_STEPS}
    for ev in r.get("progress") or []:
        if not isinstance(ev, dict):
            continue
        stage = ev.get("stage")
        if stage == "step":
            sname = ev.get("step")
            if sname in steps:
                if ev.get("status"):
                    steps[sname] = str(ev["status"])
                else:
                    for prev_name, prev_st in list(steps.items()):
                        if prev_st == "running" and prev_name != sname:
                            steps[prev_name] = "PASS"
                    steps[sname] = "running"
        elif stage in ("tool_call", "tool_done"):
            tname = str(ev.get("name") or ev.get("tool") or "")
            sname = _TOOL_TO_STEP.get(tname)
            if sname:
                if stage == "tool_call":
                    if steps[sname] != "PASS":
                        steps[sname] = "running"
                elif stage == "tool_done":
                    if ev.get("ok"):
                        steps[sname] = "PASS"
                    elif steps[sname] != "PASS":
                        steps[sname] = "ERROR"

    manifest = r.get("manifest") or {}
    m_status = str(manifest.get("status") or "running")
    if m_status != "running":
        agent_steps = (r.get("agent") or {}).get("steps")
        if isinstance(agent_steps, dict):
            for k, v in agent_steps.items():
                if k in steps and v:
                    steps[k] = str(v)

        run_id = r.get("run_id") or manifest.get("run_id")
        if run_id:
            try:
                idx_row = _index().get(str(run_id))
                idx_steps = ((idx_row or {}).get("summary") or {}).get("steps")
                if isinstance(idx_steps, dict):
                    for k, v in idx_steps.items():
                        if k in steps and v:
                            steps[k] = str(v)
            except Exception:
                pass

        m_steps = manifest.get("steps")
        if isinstance(m_steps, dict):
            for k, v in m_steps.items():
                if k in steps and v:
                    steps[k] = str(v)

        fallback_st = {
            "done": "PASS",
            "error": "ERROR",
            "cancelled": "CANCELLED",
            "partial": "PARTIAL",
        }.get(m_status, "PASS")
        for k, v in list(steps.items()):
            if v == "running":
                steps[k] = fallback_st
        if m_status == "done" and manifest.get("gate") and steps["release_gate"] == "pending":
            steps["release_gate"] = "PASS"

    return steps


def _index() -> RunIndex:
    return RunIndex(get_settings().evidence_dir / "runs.db")


def _llm_state_payload() -> dict[str, Any]:
    import os
    import shutil

    from t3agent.agent import llm_catalog as cat
    from t3agent.agent.providers import (
        PROVIDERS,
        Connection,
        _cli_status_cache,
        catalog_models,
        connections,
        credential_status,
        load_config,
    )

    cfg = load_config()
    default = dict(cfg.get("default") or {})
    conns_out = []
    for c in connections(cfg):
        ok, detail = credential_status(c)
        models = catalog_models(c)
        for m in models:
            mi = cat.info(m["id"])
            m["label"] = m.get("label") or m.get("name") or m["id"]
            m["thinking"] = m.get("thinking") or (mi.thinking if mi is not None else "unknown")
        c_model = c.get("model") or c.kind.default_model
        if c_model and not any(m["id"] == c_model for m in models):
            mi = cat.info(c_model)
            models.insert(0, {
                "id": c_model,
                "api_id": c_model,
                "label": mi.name if mi is not None else c_model,
                "name": mi.name if mi is not None else c_model,
                "input": mi.input if mi is not None else None,
                "output": mi.output if mi is not None else None,
                "cache_read": mi.cache_read if mi is not None else None,
                "efforts": list(mi.efforts) if mi is not None else ["low", "medium", "high"],
                "thinking": mi.thinking if mi is not None else "unknown",
                "context": mi.context_window if mi is not None else 200_000,
                "note": mi.note if (mi is not None and mi.note) else "configured",
                "source": "config",
            })
        conns_out.append({
            "name": c.name,
            "provider": c.provider,
            "label": c.kind.label,
            "category": c.kind.category,
            "badge": c.kind.badge,
            "transport": c.kind.transport,
            "model": c_model,
            "settings": c.settings,
            "ok": ok,
            "detail": detail,
            "login": c.kind.login,
            "login_cmd": c.kind.login_cmd,
            "models": models,
        })
    providers_out = []
    for p in PROVIDERS.values():
        p_models = [m["id"] for m in catalog_models(Connection(p.id, p.id, {}))]
        if p.default_model and p.default_model not in p_models:
            p_models.insert(0, p.default_model)
        # Fast, zero-subprocess local readiness probe (uses warm cache if available)
        if p.transport == "cli_account":
            bin_path = shutil.which(p.cli_binary) if p.cli_binary else None
            cached = _cli_status_cache.get((p.id, str(bin_path or "")))
            if not bin_path:
                readiness = {"state": "not_installed", "ok": False, "installed": False, "binary": "", "detail": f"'{p.cli_binary}' not in PATH"}
            elif cached:
                ok_c, det_c = cached[1]
                readiness = {"state": "ready" if ok_c else "needs_login", "ok": ok_c, "installed": True, "binary": bin_path, "detail": det_c}
            else:
                readiness = {"state": "installed", "ok": False, "installed": True, "binary": bin_path, "detail": f"{bin_path}"}
        elif p.category == "local" and not p.default_env:
            readiness = {"state": "ready", "ok": True, "installed": True, "binary": "", "detail": p.default_base_url or "local"}
        elif p.default_env:
            has_env = bool(os.environ.get(p.default_env))
            readiness = {
                "state": "ready" if has_env else "missing_env",
                "ok": has_env,
                "installed": True,
                "binary": "",
                "detail": f"${p.default_env} set" if has_env else f"${p.default_env} not set",
            }
        else:
            readiness = {"state": "configurable", "ok": False, "installed": True, "binary": "", "detail": p.login}
        providers_out.append({
            "id": p.id,
            "label": p.label,
            "transport": p.transport,
            "category": p.category,
            "badge": p.badge,
            "description": p.description,
            "fields": list(p.fields),
            "default_model": p.default_model,
            "default_env": p.default_env,
            "default_base_url": p.default_base_url,
            "cli_binary": p.cli_binary,
            "login": p.login,
            "login_cmd": p.login_cmd,
            "models": p_models[:12],
            "readiness": readiness,
        })
    return {"default": default, "connections": conns_out, "providers": providers_out}


def _active_llm_summary() -> dict[str, Any]:
    try:
        from t3agent.agent import llm_catalog as cat
        from t3agent.agent.providers import credential_status, get_connection, load_config

        cfg = load_config()
        d = cfg.get("default") or {}
        c = get_connection(d.get("connection"), cfg)
        ok, detail = credential_status(c)
        model = d.get("model") or c.get("model") or c.kind.default_model
        mi = cat.info(model)
        efforts = list(mi.efforts) if mi is not None else ["low", "medium", "high"]
        thinking = mi.thinking if mi is not None else "unknown"
        raw_effort = str(d.get("effort") or "high")
        if raw_effort == "off":
            eff = "off"
        elif efforts:
            eff = cat.clamp_effort(model, raw_effort) or raw_effort
        else:
            eff = raw_effort
        return {
            "connection": c.name,
            "provider": c.provider,
            "transport": c.kind.transport,
            "model": model,
            "effort": eff,
            "efforts": efforts,
            "thinking": thinking,
            "ok": ok,
            "detail": detail,
        }
    except Exception as e:
        return {
            "connection": "none",
            "provider": "unknown",
            "transport": "",
            "model": "-",
            "effort": "high",
            "efforts": ["low", "medium", "high"],
            "thinking": "unknown",
            "ok": False,
            "detail": str(e),
        }


def _git_branch(path: Path) -> str | None:
    try:
        head = path / ".git" / "HEAD"
        if not head.is_file():
            return None
        txt = head.read_text(encoding="utf-8").strip()
        if txt.startswith("ref: refs/heads/"):
            return txt[len("ref: refs/heads/") :]
        return txt[:8] if txt else None
    except Exception:
        return None


def _workspaces_summary() -> list[dict[str, Any]]:
    s = get_settings()
    out: list[dict[str, Any]] = []
    for t in list_targets():
        dirs = t.source_dirs() if t.source else []
        first_dir = dirs[0] if dirs else None
        exists = bool(first_dir and first_dir.exists())
        prof_file = s.targets_dir / f"{t.id}.yaml"
        is_attached = prof_file.exists() and t.id.startswith("local-")
        out.append({
            "id": t.id,
            "name": t.name or t.id,
            "kind": t.kind,
            "environment": t.environment,
            "local_path": str(first_dir) if first_dir else "",
            "exists": exists,
            "git_branch": _git_branch(first_dir) if exists and first_dir else None,
            "is_attached": is_attached,
        })
    return out


def _run_meta(run_id: str) -> dict[str, Any]:
    """Light manifest fields used for session titles and threads (cached by mtime)."""
    p = get_settings().evidence_dir / run_id / "manifest.json"
    try:
        st = p.stat()
    except OSError:
        return {}
    hit = _meta_cache.get(run_id)
    if hit and hit[0] == st.st_mtime:
        return hit[1]
    try:
        m = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    opts = m.get("options") or {}
    meta = {"task": (opts.get("llm") or {}).get("task") or opts.get("task") or "", "display_task": opts.get("display_task") or "",
            "handoff_from": opts.get("handoff_from") or "", "status": m.get("status"), "created_at": m.get("created_at"),
            "gate": (m.get("gate") or {}).get("verdict"), "mode": m.get("mode"), "target_id": m.get("target_id")}
    _meta_cache[run_id] = (st.st_mtime, meta)
    return meta


_meta_cache: dict[str, tuple[float, dict[str, Any]]] = {}
STALE_AFTER_S = 900  # a "running" run with no live job and no progress for 15 min is shown as interrupted


def _last_activity(run_id: str) -> float:
    d = get_settings().evidence_dir / run_id
    ts = 0.0
    for name in ("progress.jsonl", "manifest.json", "evidence.jsonl"):
        try:
            ts = max(ts, (d / name).stat().st_mtime)
        except OSError:
            pass
    return ts


def _effective_status(run_id: str, status: str | None) -> str:
    if status != "running":
        return status or ""
    with _jobs_lock:
        alive = run_id in _jobs
    if alive:
        return "running"
    last = _last_activity(run_id)
    return "interrupted" if last and time.time() - last > STALE_AFTER_S else "running"


def _thread(run_id: str, limit: int = 12) -> list[dict[str, Any]]:
    """Earlier turns of a session (follow-ups chain through options.handoff_from), oldest first."""
    chain: list[dict[str, Any]] = []
    cur = _run_meta(run_id).get("handoff_from")
    while cur and len(chain) < limit:
        meta = _run_meta(cur)
        if not meta:
            break
        chain.append({"run_id": cur, "prompt": display_prompt(meta.get("display_task") or meta.get("task")), "gate": meta.get("gate"),
                      "status": meta.get("status"), "created_at": meta.get("created_at")})
        cur = meta.get("handoff_from")
    return list(reversed(chain))


def run_title(meta: dict[str, Any], lang: str) -> str:
    t = display_prompt(meta.get("display_task") or meta.get("task"))
    if t:
        first = t.splitlines()[0].strip()
        return (first[:72] + "…") if len(first) > 73 else first
    return translate(lang, "session.untitled_" + ("pipeline" if meta.get("mode") == "pipeline" else "agent"))


def _sidebar_groups(runs: list[dict[str, Any]], lang: str) -> list[dict[str, Any]]:
    """Sessions grouped by target; a follow-up chain (handoff_from) counts as one session."""
    from t3agent.web import folders as folder_mod

    fstate = folder_mod.load_state()
    pinned_set = set(fstate.get("pinned") or [])
    ws_map = {w["id"]: w for w in _workspaces_summary()}
    groups: dict[str, dict[str, Any]] = {}
    seen_parents: set[str] = set()
    names = {t.id: (t.name or t.id) for t in list_targets()}
    for r in runs:
        meta = _run_meta(r["run_id"])
        if meta.get("handoff_from"):
            seen_parents.add(meta["handoff_from"])
    for r in runs:
        if r["run_id"] in seen_parents:
            continue  # shown through its latest follow-up
        meta = _run_meta(r["run_id"])
        status = _effective_status(r["run_id"], r.get("status"))
        tid = r["target_id"]
        ws = ws_map.get(tid) or {}
        g = groups.setdefault(tid, {
            "target_id": tid,
            "name": names.get(tid, tid),
            "is_attached": bool(ws.get("is_attached")),
            "local_path": ws.get("local_path", ""),
            "git_branch": ws.get("git_branch"),
            "pinned": tid in pinned_set,
            "sessions": [],
        })
        g["sessions"].append({"run_id": r["run_id"], "title": run_title(meta, lang), "rel": _rel_time(r.get("created_at"), lang),
                              "status": status, "gate": r.get("gate"), "n_findings": r.get("n_findings"), "mode": r.get("mode")})
    # Also ensure attached local-* workspaces and pinned targets appear even with 0 runs
    for tid, ws in ws_map.items():
        if tid not in groups and (ws.get("is_attached") or tid in pinned_set):
            groups[tid] = {
                "target_id": tid,
                "name": ws.get("name") or tid,
                "is_attached": bool(ws.get("is_attached")),
                "local_path": ws.get("local_path", ""),
                "git_branch": ws.get("git_branch"),
                "pinned": tid in pinned_set,
                "sessions": [],
            }
    # Sort pinned workspaces first, preserving recency order within each bucket
    out = list(groups.values())
    out.sort(key=lambda g: (0 if g["pinned"] else 1))
    return out


def _sidebar_custom_folders(groups: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition sidebar target groups into user-created virtual folders and top-level workspaces."""
    from t3agent.web import folders as folder_mod

    fstate = folder_mod.load_state()
    by_id = {g["target_id"]: g for g in groups}
    ws_map = {w["id"]: w for w in _workspaces_summary()}
    assigned: set[str] = set()
    custom_out: list[dict[str, Any]] = []
    for f in fstate.get("folders") or []:
        items: list[dict[str, Any]] = []
        for tid in f.get("targets") or []:
            if tid in by_id:
                items.append(by_id[tid])
                assigned.add(tid)
            elif tid in ws_map:
                ws = ws_map[tid]
                items.append({
                    "target_id": tid,
                    "name": ws.get("name") or tid,
                    "is_attached": bool(ws.get("is_attached")),
                    "local_path": ws.get("local_path", ""),
                    "git_branch": ws.get("git_branch"),
                    "pinned": False,
                    "sessions": [],
                })
                assigned.add(tid)
        custom_out.append({
            "id": f["id"],
            "name": f["name"],
            "targets": list(f.get("targets") or []),
            "groups": items,
            "session_count": sum(len(g["sessions"]) for g in items),
        })
    remaining = [g for g in groups if g["target_id"] not in assigned]
    return custom_out, remaining


def page(name: str, request: Request, active_nav: str = "studio", **kw: Any) -> HTMLResponse:
    runs = _index().list(80)
    lang = request_lang(request)
    groups = _sidebar_groups(runs, lang)
    custom_folders, top_groups = _sidebar_custom_folders(groups)
    resp = HTMLResponse(
        env.get_template(name).render(
            request=request,
            version=__version__,
            policy_mode=default_policy().mode,
            sidebar_runs=runs,
            sidebar_groups=top_groups,
            sidebar_all_groups=groups,
            sidebar_folders=custom_folders,
            sidebar_workspaces=_workspaces_summary(),
            active_llm=_active_llm_summary(),
            active_nav=active_nav,
            lang=lang,
            theme=request_theme(request),
            t=lambda key, **v: translate(lang, key, **v),
            i18n=i18n_table(lang),
            **kw,
        )
    )
    if request is not None and request.query_params.get("lang") in LANGS:
        resp.set_cookie("ca_lang", request.query_params["lang"], max_age=31536000, samesite="lax")
    return resp


def _emit_progress_dir(run_dir: Path, stage: str, message: str, **data: Any) -> None:
    from t3agent.core.util import canonical_json, now_iso

    ev = {"ts": now_iso(), "stage": stage, "message": message, **data}
    with open(run_dir / "progress.jsonl", "a", encoding="utf-8") as f:
        f.write(canonical_json(ev).decode() + "\n")


def _make_stream_emitter(target: RunContext | Path):
    """Bridge live Agent / CliAccountRunner stream events into progress.jsonl with lightweight coalescing."""
    lock = threading.RLock()
    buf_kind: list[str | None] = [None]
    buf_chunks: list[str] = []
    last_flush = [time.monotonic()]
    emit_fn = target.emit if isinstance(target, RunContext) else (lambda st, msg, **kw: _emit_progress_dir(target, st, msg, **kw))

    def flush() -> None:
        with lock:
            if buf_kind[0] and buf_chunks:
                txt = "".join(buf_chunks)
                k = buf_kind[0]
                buf_chunks.clear()
                buf_kind[0] = None
                last_flush[0] = time.monotonic()
                emit_fn(k, txt)

    def emit(kind: str, data: Any) -> None:
        with lock:
            if kind in ("text", "thinking"):
                if buf_kind[0] and buf_kind[0] != kind:
                    flush()
                buf_kind[0] = kind
                buf_chunks.append(str(data))
                if sum(len(x) for x in buf_chunks) >= 240 or (time.monotonic() - last_flush[0]) >= 0.12:
                    flush()
                return
            flush()
            if kind == "turn":
                emit_fn("turn", f"Turn {data}", turn=data)
            elif kind == "tool_call":
                emit_fn("tool_call", f"{data.get('name', '')}", call_id=data.get("id"), name=data.get("name"), args=data.get("args"))
            elif kind == "tool_done":
                emit_fn(
                    "tool_done",
                    f"{data.get('name', '')} ({'ok' if data.get('ok') else data.get('error')})",
                    call_id=data.get("id"),
                    name=data.get("name"),
                    ok=data.get("ok"),
                    evidence_id=data.get("evidence_id"),
                    error=data.get("error"),
                    seconds=data.get("seconds"),
                )
            elif kind == "usage":
                emit_fn("usage", "usage update", usage=data)
            elif kind == "fallback":
                emit_fn("fallback", f"fallback {data.get('from')} -> {data.get('to')}", **data)

    emit.flush = flush  # type: ignore[attr-defined]
    return emit


def _spawn_run(
    target_id: str,
    *,
    mode: str = "agent",
    connection: str = "",
    model: str = "",
    effort: str = "",
    policy: str = "auto",
    task: str = "",
    level: str = "",
    allow_state_change: bool = False,
    operation_mode: str = "",
    no_dynamic: bool = False,
    tests: list[str] | None = None,
    nonce_samples: int = 1500,
    coverage_advisory: bool = True,
    context_profile: str = "balanced",
    handoff_from: str = "",
    display_task: str = "",
) -> RunContext:
    prof = get_target(target_id)
    if level and level not in ("passive", "active", "full"):
        level = ""
    if policy not in ("auto", "constrained", "unconstrained", "bypass"):
        policy = "auto"
    if context_profile not in ("balanced", "aggressive", "verbatim"):
        context_profile = "balanced"

    eff_conn = connection
    eff_model = model
    eff_effort = ""
    conn_obj = None
    if mode != "pipeline":
        from t3agent.agent.providers import get_connection, load_config

        cfg = load_config()
        d = cfg.get("default") or {}
        s_llm = get_settings().llm
        try:
            conn_obj = get_connection(connection or None, cfg)
        except KeyError as e:
            raise HTTPException(404, str(e))
        eff_conn = conn_obj.name
        eff_model = (
            model
            or conn_obj.get("model")
            or (d.get("model") if conn_obj.name == d.get("connection") else None)
            or conn_obj.kind.default_model
            or s_llm.model
        )
        default_eff = (d.get("effort") if conn_obj.name == d.get("connection") else None) or s_llm.effort
        eff_effort = _normalize_effort(eff_model, effort, default_if_empty=default_eff)
    elif effort:
        eff_effort = _normalize_effort(model, effort)

    llm_opts = {k: v for k, v in {"connection": eff_conn, "model": eff_model, "effort": eff_effort, "task": task}.items() if v}
    opts: dict[str, Any] = {
        "nonce_samples": int(nonce_samples),
        "no_dynamic": bool(no_dynamic),
        "tests": tests or None,
        "level": level or None,
        "allow_state_change": bool(allow_state_change),
        "operation_mode": operation_mode or None,
        "policy": policy,
        "coverage_advisory": bool(coverage_advisory),
        "context_profile": context_profile,
    }
    if handoff_from:
        opts["handoff_from"] = handoff_from
    if display_task:
        opts["display_task"] = display_task
    if eff_effort:
        opts["effort"] = eff_effort
    if llm_opts:
        opts["llm"] = llm_opts
    ctx = RunContext(target_id, mode, policy=resolve_policy(prof, policy), options=opts)
    if mode != "pipeline" and conn_obj is not None:
        ctx.manifest.model = eff_model
        ctx.manifest.usage = {
            "connection": eff_conn,
            "provider": conn_obj.provider,
            "transport": conn_obj.kind.transport,
            "model": eff_model,
            "effort": eff_effort,
        }
        ctx.save_manifest()
    elif eff_effort:
        ctx.manifest.usage = {"effort": eff_effort}
        ctx.save_manifest()

    stream_fn = _make_stream_emitter(ctx)
    if task:
        ctx.emit(
            "user_prompt",
            display_task or display_prompt(task) or task,
            target=target_id,
            connection=eff_conn or None,
            model=eff_model or None,
            effort=eff_effort or None,
            mode=mode,
            policy=ctx.policy.mode,
            context_profile=context_profile,
        )

    cancel_ev = threading.Event()
    th_ref: list[threading.Thread | None] = [None]

    def job():
        try:
            if mode == "pipeline":
                from t3agent.agent.pipeline import run_pipeline

                run_pipeline(target_id, options=opts, ctx=ctx, cancel_event=cancel_ev)
            else:
                from t3agent.agent.loop import run_agent

                run_agent(target_id, mode=mode, options=opts, ctx=ctx, stream=stream_fn, cancel_event=cancel_ev)
        except Exception as e:
            stream_fn.flush()
            if cancel_ev.is_set():
                ctx.emit("cancelled", "Run cancelled by user")
                if ctx.manifest.status == "running":
                    ctx.finish("cancelled")
            else:
                ctx.emit("error", f"{type(e).__name__}: {e}")
                if ctx.manifest.status == "running":
                    ctx.finish("error")
        finally:
            stream_fn.flush()
            if cancel_ev.is_set() and ctx.manifest.status == "running":
                ctx.emit("cancelled", "Run cancelled by user")
                ctx.finish("cancelled")
            with _jobs_lock:
                if _cancel_events.get(ctx.run_id) is cancel_ev:
                    _cancel_events.pop(ctx.run_id, None)
                if th_ref[0] is not None and _jobs.get(ctx.run_id) is th_ref[0]:
                    _jobs.pop(ctx.run_id, None)

    th = threading.Thread(target=job, daemon=True)
    th_ref[0] = th
    with _jobs_lock:
        _cancel_events[ctx.run_id] = cancel_ev
        _jobs[ctx.run_id] = th
    th.start()
    return ctx


# ================================================================== HTML PAGES
@app.get("/", response_class=HTMLResponse)
def studio_home(request: Request, target: str = ""):
    from t3agent.lab.manager import LabManager

    targets = list_targets()
    try:
        lab = LabManager().status()
    except Exception:
        lab = []
    runs = _index().list(30)
    last_by_target: dict[str, dict] = {}
    for r in runs:
        last_by_target.setdefault(r["target_id"], r)
    sel_target = target  # no fixed default: the target comes from the prompt unless the operator picked one
    return page(
        "index.html",
        request,
        active_nav="studio",
        targets=targets,
        selected_target=sel_target,
        lab=lab,
        runs=runs,
        last=last_by_target,
        llm_state=_llm_state_payload(),
    )


@app.get("/scan", response_class=HTMLResponse)
def scan_form(request: Request, target: str = "", level: str = "", allow_state_change: bool = False):
    from t3agent.agent.providers import connections as llm_connections, load_config as load_llm_cfg
    from t3agent.tools.dynamic.suite import TestEnv, list_tests, plan, select_tests

    prof = get_target(target) if target else None
    pl, est, eff_level = [], 0, None
    if prof and prof.service:
        env_t = TestEnv(prof, params={"level": level or None, "allow_state_change": allow_state_change})
        pl = plan(env_t, select_tests(None, prof))
        est, eff_level = sum(x["est_requests"] for x in pl), env_t.level
    llm_cfg = load_llm_cfg()
    llm_state = _llm_state_payload()
    return page(
        "scan.html",
        request,
        active_nav="targets",
        targets=list_targets(),
        tests=list_tests(prof),
        selected=target,
        prof=prof,
        plan=pl,
        est=est,
        level=level,
        eff_level=eff_level,
        allow_state_change=allow_state_change,
        llm_connections=llm_connections(llm_cfg),
        default_connection=llm_cfg["default"]["connection"],
        llm_state=llm_state,
    )


@app.post("/scan")
def scan_start(
    target: str = Form(...),
    mode: str = Form("pipeline"),
    connection: str = Form(""),
    model: str = Form(""),
    effort: str = Form(""),
    policy: str = Form("auto"),
    task: str = Form(""),
    context_profile: str = Form("balanced"),
    nonce_samples: int = Form(1500),
    no_dynamic: bool = Form(False),
    tests: list[str] = Form(default=[]),
    level: str = Form(""),
    allow_state_change: bool = Form(False),
):
    ctx = _spawn_run(
        target,
        mode=mode,
        connection=connection,
        model=model,
        effort=effort,
        policy=policy,
        task=task,
        level=level,
        allow_state_change=allow_state_change,
        no_dynamic=no_dynamic,
        tests=tests or None,
        nonce_samples=nonce_samples,
        context_profile=context_profile,
    )
    return RedirectResponse(f"/runs/{ctx.run_id}", status_code=303)


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def run_detail(request: Request, run_id: str):
    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    steps = _compute_steps(r)
    r["findings"] = _enrich_findings(r.get("findings") or [])
    s = get_settings()
    report = (s.reports_dir / f"{run_id}.html").exists()
    has_checkpoint = (r["dir"] / "checkpoint.json").exists()
    m = r["manifest"]
    m["status"] = _effective_status(run_id, m.get("status"))
    lang = request_lang(request)
    return page(
        "run.html",
        request,
        active_nav="studio",
        active_run_id=run_id,
        thread=_thread(run_id),
        session_title=run_title(_run_meta(run_id), lang),
        prompt_text=display_prompt(((m.get("options") or {}).get("display_task")) or ((m.get("options") or {}).get("llm") or {}).get("task")),
        r=r,
        m=m,
        steps=steps,
        report=report,
        has_checkpoint=has_checkpoint,
        dyn=(r.get("dynamic") or {}).get("results", []),
        cov=(r.get("coverage") or {}).get("requirements", {}),
        targets=list_targets(),
        llm_state=_llm_state_payload(),
    )


@app.get("/runs/{run_id}/events")
async def run_events(run_id: str, request: Request):
    s = get_settings()
    d = s.evidence_dir / run_id
    if not d.exists():
        raise HTTPException(404, "unknown run")
    # EventSource sends Last-Event-ID on reconnect: resume after that byte offset instead of replaying the log
    try:
        start = max(0, int(request.headers.get("last-event-id") or request.query_params.get("from") or 0))
    except ValueError:
        start = 0

    async def gen():
        pos = start
        idle = 0
        beat = 0
        yield "retry: 2000\n\n"
        while True:
            p = d / "progress.jsonl"
            if p.exists():
                try:
                    with open(p, "rb") as f:
                        f.seek(pos)
                        raw = f.read()
                except OSError:
                    raw = b""
                # only complete lines; a partially written last line is read again on the next poll
                cut = raw.rfind(b"\n") + 1
                for bline in raw[:cut].splitlines(keepends=True):
                    pos += len(bline)
                    line = bline.decode("utf-8", "replace").strip()
                    if line:
                        yield f"id: {pos}\ndata: {line}\n\n"
                        idle = 0
                        beat = 0
            m = d / "manifest.json"
            status = "running"
            if m.exists():
                try:
                    status = json.loads(m.read_text(encoding="utf-8")).get("status") or "running"
                except (OSError, json.JSONDecodeError):
                    status = "running"
            if status == "running" and _effective_status(run_id, status) == "interrupted":
                status = "interrupted"
            if status != "running":
                idle += 1
                if idle > 2:
                    yield "event: done\ndata: {}\n\n"
                    return
            beat += 1
            if beat >= 75:  # ~15 s keep-alive comment so proxies keep the stream open
                beat = 0
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.2)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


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
    return page("evidence.html", request, active_nav="studio", active_run_id=run_id, run_id=run_id, rec=rec.model_dump(), result=st.load_result(eid))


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
    return page("target.html", request, active_nav="targets", tgt=t, raw=t.model_dump(mode="json"), runs=_index().list(50, target_id))


@app.get("/lab", response_class=HTMLResponse)
def lab_page(request: Request):
    from t3agent.lab.manager import LabManager
    from t3agent.lab.mutate import DEFAULT_FLAWED, load_mutations

    return page("lab.html", request, active_nav="lab", lab=LabManager().status(), muts=list(load_mutations().values()), default=DEFAULT_FLAWED)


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
        raise HTTPException(400, f"unknown action {action}")
    return RedirectResponse("/lab", status_code=303)


@app.get("/policy", response_class=HTMLResponse)
def policy_page(request: Request):
    from t3agent.agent.registry import ToolRegistry

    reg = ToolRegistry()
    return page("policy.html", request, active_nav="policy", policy=default_policy().describe(), tools=list(reg.tools.values()))


# ================================================================== STUDIO JSON APIs
@app.get("/bench", response_class=HTMLResponse)
def bench_page(request: Request, label: str = ""):
    """Crypto-CVE rediscovery results (reports/bench/cve/<label>/summary.json)."""
    from t3agent.eval.cve.corpus import load_cases

    base = get_settings().reports_dir / "bench" / "cve"
    labels = sorted([d.name for d in base.iterdir() if d.is_dir() and (d / "summary.json").exists()]) if base.exists() else []
    order = {"static": 0, "v0": 1, "v1": 2, "v2": 3}
    labels.sort(key=lambda x: (order.get(x, 9), x))
    summaries = {}
    for lb in labels:
        try:
            summaries[lb] = json.loads((base / lb / "summary.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
    cases: dict[str, dict[str, Any]] = {}
    for lb, sm in summaries.items():
        for row in sm.get("rows", []):
            c = cases.setdefault(row["case"], {"case": row["case"], "cve": row.get("cve"), "title": row.get("title"), "tier": row.get("tier"),
                                               "split": row.get("split"), "bug_class": row.get("bug_class"), "by": {}})
            c["by"][lb] = row
    charts = {th: (get_settings().root / "docs" / f"bench-cve-{th}.svg") for th in ("light", "dark")}
    chart_svg = {th: p.read_text(encoding="utf-8") for th, p in charts.items() if p.exists()}
    corpus_cases = load_cases("all")
    return page(
        "bench.html",
        request,
        active_nav="bench",
        labels=list(summaries),
        summaries=summaries,
        cases=sorted(cases.values(), key=lambda x: x["case"]),
        corpus_cases=corpus_cases,
        chart_svg=chart_svg,
        llm_state=_llm_state_payload(),
    )


@app.get("/api/llm/state")
def api_llm_state():
    return JSONResponse(_llm_state_payload())


@app.get("/api/llm/providers/detect")
def api_llm_providers_detect(refresh: bool = False):
    from t3agent.agent.providers import detect_all_providers

    return JSONResponse({"ok": True, "providers": detect_all_providers(refresh=refresh)})


@app.delete("/api/llm/connections/{name}")
def api_llm_disconnect(name: str):
    from t3agent.agent.providers import delete_connection

    try:
        cfg = delete_connection(name)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, "removed": name, "default": cfg.get("default") or {}})


@app.post("/api/llm/test-draft")
def api_llm_test_draft(body: dict[str, Any] = Body(...)):
    """Check credentials (and optionally send a live ping) for an unsaved provider form draft."""
    from t3agent.agent.llm import LLM
    from t3agent.agent.providers import PROVIDERS, Connection, clear_cli_status_cache, credential_status

    provider = str(body.get("provider") or "").strip()
    if provider not in PROVIDERS:
        raise HTTPException(400, f"unknown provider '{provider}'")
    k = PROVIDERS[provider]
    settings = {f: str(body[f]).strip() for f in k.fields if body.get(f) not in (None, "")}
    conn = Connection(str(body.get("name") or provider), provider, settings)
    clear_cli_status_cache()
    ok, detail = credential_status(conn)
    if not body.get("ping"):
        return JSONResponse({"ok": ok, "detail": detail, "login": k.login, "login_cmd": k.login_cmd})
    if not ok:
        return JSONResponse({"ok": False, "error": detail, "login": k.login}, status_code=400)
    model = str(body.get("model") or conn.get("model") or k.default_model)
    try:
        if k.transport == "cli_account":
            from t3agent.agent.backends.cli_account import ping_cli_account

            res = ping_cli_account(conn, model)
            return JSONResponse({"ok": True, "provider": provider, "model": model, **res})
        llm = LLM(conn, model, effort="low", max_tokens=256)
        msg = llm.turn("Reply with the single word OK.", [], [{"role": "user", "content": "ping"}])
        txt = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text")
        return JSONResponse({"ok": True, "provider": provider, "model": llm.api_model, "reply": txt.strip()[:80], **llm.meter.totals()})
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=400)


@app.post("/api/llm/use")
def api_llm_use(body: dict[str, Any] = Body(...)):
    from t3agent.agent.providers import get_connection, load_config, save_config

    cfg = load_config()
    conn_name = str(body.get("connection") or cfg["default"]["connection"])
    try:
        c = get_connection(conn_name, cfg)
    except KeyError as e:
        raise HTTPException(404, str(e))
    model = str(body.get("model") or c.get("model") or c.kind.default_model)
    eff = _normalize_effort(model, body.get("effort") or cfg["default"].get("effort"), default_if_empty="high")
    cfg["default"] = {"connection": c.name, "model": model, "effort": eff}
    save_config(cfg)
    return JSONResponse({"ok": True, "default": cfg["default"]})


@app.post("/api/llm/connect")
def api_llm_connect(body: dict[str, Any] = Body(...)):
    from t3agent.agent.providers import PROVIDERS, Connection, credential_status, load_config, save_config

    name = str(body.get("name") or "").strip()
    provider = str(body.get("provider") or "").strip()
    if not name or provider not in PROVIDERS:
        raise HTTPException(400, f"name required and provider must be one of {', '.join(PROVIDERS)}")
    k = PROVIDERS[provider]
    entry: dict[str, Any] = {"provider": provider}
    for f in k.fields:
        val = body.get(f)
        if val not in (None, ""):
            entry[f] = str(val).strip()
    if "model" not in entry and k.default_model:
        entry["model"] = k.default_model
    cfg = load_config()
    cfg["connections"][name] = entry
    if body.get("default"):
        cfg["default"]["connection"] = name
        cfg["default"]["model"] = entry.get("model") or k.default_model
    save_config(cfg)
    ok, detail = credential_status(Connection(name, provider, entry))
    return JSONResponse({"ok": True, "name": name, "provider": provider, "credential_ok": ok, "credential_detail": detail, "login": k.login})


@app.post("/api/llm/check")
def api_llm_check(body: dict[str, Any] = Body(...)):
    from t3agent.agent.providers import credential_status, get_connection, list_models

    try:
        c = get_connection(body.get("connection"))
    except KeyError as e:
        raise HTTPException(404, str(e))
    ok, detail = credential_status(c)
    if not ok:
        return JSONResponse({"ok": False, "detail": detail, "login": c.kind.login})
    if c.kind.transport == "cli_account" or not c.kind.models_api:
        return JSONResponse({"ok": True, "detail": detail})
    try:
        rows = list_models(c, online=True)
        return JSONResponse({"ok": True, "detail": f"API accepted credential ({len(rows)} models)", "models": rows[:40]})
    except Exception as e:
        return JSONResponse({"ok": False, "detail": f"{type(e).__name__}: {e}"})


@app.post("/api/llm/test")
def api_llm_test(body: dict[str, Any] = Body(...)):
    from t3agent.agent.llm import LLM
    from t3agent.agent.providers import get_connection, load_config

    cfg = load_config()
    try:
        c = get_connection(body.get("connection"), cfg)
    except KeyError as e:
        raise HTTPException(404, str(e))
    model = str(body.get("model") or c.get("model") or c.kind.default_model)
    try:
        if c.kind.transport == "cli_account":
            from t3agent.agent.backends.cli_account import ping_cli_account

            res = ping_cli_account(c, model)
            return JSONResponse({"ok": True, "connection": c.name, "model": model, **res})
        llm = LLM(c, model, effort="low", max_tokens=512)
        msg = llm.turn("Reply with the single word OK.", [], [{"role": "user", "content": "ping"}])
        txt = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text")
        u = llm.meter.totals()
        return JSONResponse({"ok": True, "connection": c.name, "model": llm.api_model, "reply": txt.strip()[:80], **u})
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=400)


@app.post("/api/targets/resolve")
def api_targets_resolve(body: dict[str, Any] = Body(...)):
    """Parse the targets written in a prompt (no side effects): URLs, repos, folders and @mentions."""
    from t3agent.targets.resolve import parse_target_refs

    text = str(body.get("text") or "")[:20000]
    return JSONResponse({"refs": [r.to_dict() for r in parse_target_refs(text)]})


def _targets_for_start(body: dict[str, Any]) -> list[str]:
    """An explicit `target` wins; otherwise `targets` specs, otherwise references found in the task text."""
    from t3agent.targets.resolve import resolve_prompt

    target = str(body.get("target") or "").strip()
    if target:
        try:
            get_target(target)
        except Exception as e:
            raise HTTPException(404, str(e))
        return [target]
    specs = [str(x) for x in (body.get("targets") or []) if str(x).strip()]
    task = str(body.get("task") or "")
    if not specs and not task.strip():
        raise HTTPException(400, "target is required: name it in the prompt (URL, github.com/owner/repo@ref, folder path or @target)")
    out = resolve_prompt(task, explicit=specs, scope_ack=[str(x) for x in (body.get("scope_ack") or [])])
    if out["needs_ack"]:
        raise HTTPException(409, {"needs_scope_ack": out["needs_ack"], "message": "confirm that you are authorized to test these hosts"})
    if not out["targets"]:
        detail = "; ".join(out["errors"]) or "no target found in the prompt: add a URL, github.com/owner/repo@ref, a folder path or @target"
        raise HTTPException(400, detail)
    return out["targets"]


@app.post("/api/runs/start")
def api_runs_start(body: dict[str, Any] = Body(...)):
    target_ids = _targets_for_start(body)
    target = target_ids[0]

    mode = str(body.get("mode") or "agent")
    if mode not in ("agent", "pipeline", "llm-only"):
        raise HTTPException(400, f"invalid mode '{mode}'")

    connection = str(body.get("connection") or "")
    model = str(body.get("model") or "")
    effort = str(body.get("effort") or "")

    # Pre-check credentials locally before spawning an agent run so the user gets immediate inline feedback
    if mode != "pipeline":
        from t3agent.agent.providers import credential_status, get_connection

        try:
            c = get_connection(connection or None)
        except KeyError as e:
            raise HTTPException(404, str(e))
        ok, detail = credential_status(c)
        if not ok:
            raise HTTPException(400, f"{c.name} ({c.provider}): {detail} — {c.kind.login}")
        connection = c.name
        if effort.strip():
            _normalize_effort(model or c.get("model") or c.kind.default_model, effort)
    elif effort.strip():
        _normalize_effort(model, effort)

    ctx = _spawn_run(
        target,
        mode=mode,
        connection=connection,
        model=model,
        effort=effort,
        policy=str(body.get("policy") or "auto"),
        task=str(body.get("task") or ""),
        level=str(body.get("level") or ""),
        allow_state_change=bool(body.get("allow_state_change", False)),
        operation_mode=str(body.get("operation_mode") or ""),
        no_dynamic=bool(body.get("no_dynamic", False)),
        tests=body.get("tests") or None,
        nonce_samples=int(body.get("nonce_samples") or 1500),
        coverage_advisory=bool(body.get("coverage_advisory", True)),
        context_profile=str(body.get("context_profile") or "balanced"),
    )
    extra = []
    for tid in target_ids[1:]:  # one run per additional target named in the prompt
        c2 = _spawn_run(tid, mode=mode, connection=connection, model=model, effort=effort, policy=str(body.get("policy") or "auto"),
                        task=str(body.get("task") or ""), no_dynamic=bool(body.get("no_dynamic", False)),
                        allow_state_change=bool(body.get("allow_state_change", False)),
                        operation_mode=str(body.get("operation_mode") or ""),
                        context_profile=str(body.get("context_profile") or "balanced"))
        extra.append({"run_id": c2.run_id, "target": tid, "url": f"/runs/{c2.run_id}"})
    return JSONResponse({"ok": True, "run_id": ctx.run_id, "url": f"/runs/{ctx.run_id}", "policy": ctx.policy.mode, "target": target, "more_runs": extra})


@app.post("/api/runs/{run_id}/continue")
def api_runs_continue(run_id: str, body: dict[str, Any] = Body(...)):
    """Continue/follow-up on a run with immediate model switching & optional context compaction."""
    s = get_settings()
    run_dir = s.evidence_dir / run_id
    if not run_dir.exists():
        raise HTTPException(404, f"unknown run '{run_id}'")
    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, f"unknown run '{run_id}'")

    m = r["manifest"]
    target_id = m.get("target_id")
    if not target_id:
        raise HTTPException(400, "run manifest missing target_id")

    connection = str(body.get("connection") or "")
    model = str(body.get("model") or "")
    effort = str(body.get("effort") or "")
    task = str(body.get("task") or "").strip()
    force_compact = bool(body.get("force_compact", False))
    context_profile = str(body.get("context_profile") or "balanced")
    policy = str(body.get("policy") or m.get("policy_mode") or "auto")

    from t3agent.agent.providers import credential_status, get_connection

    try:
        c = get_connection(connection or None)
    except KeyError as e:
        raise HTTPException(404, str(e))
    ok, detail = credential_status(c)
    if not ok:
        raise HTTPException(400, f"{c.name} ({c.provider}): {detail} — {c.kind.login}")

    prior_conn = (
        (m.get("usage") or {}).get("connection")
        or ((m.get("options") or {}).get("llm") or {}).get("connection")
        or ""
    )
    conn_switched = bool(prior_conn) and c.name != prior_conn
    if model:
        eff_model = model
        next_model = model
    elif conn_switched:
        eff_model = c.get("model") or c.kind.default_model
        next_model = eff_model
    else:
        eff_model = m.get("model") or (m.get("usage") or {}).get("model") or c.get("model") or c.kind.default_model
        next_model = ""
    eff_effort = _normalize_effort(eff_model, effort) if effort.strip() else ""

    ck_path = run_dir / "checkpoint.json"
    # If checkpoint exists AND user wants in-place resume with Direct API (or explicit force_compact resume)
    if ck_path.exists() and bool(body.get("in_place_resume", False)):
        from t3agent.agent.loop import resume_agent

        cancel_ev = threading.Event()
        th_ref: list[threading.Thread | None] = [None]
        stream_fn = _make_stream_emitter(run_dir)

        def job():
            try:
                ctx_res = resume_agent(
                    run_id,
                    extra_turns=int(body.get("extra_turns") or 30),
                    task=task or None,
                    llm_override={"connection": c.name, "model": next_model or None, "effort": eff_effort or None},
                    force_compact=force_compact,
                    context_profile=context_profile,
                    stream=stream_fn,
                    cancel_event=cancel_ev,
                )
                if cancel_ev.is_set() and ctx_res.manifest.status == "running":
                    ctx_res.emit("cancelled", "Run cancelled by user")
                    ctx_res.finish("cancelled")
            except Exception as e:
                from t3agent.core.util import canonical_json, now_iso, read_json, write_json

                stream_fn.flush()
                term_status = "cancelled" if cancel_ev.is_set() else "error"
                msg_txt = "Run cancelled by user" if cancel_ev.is_set() else f"{type(e).__name__}: {e}"
                try:
                    ev = {"ts": now_iso(), "stage": term_status, "message": msg_txt}
                    with open(run_dir / "progress.jsonl", "a", encoding="utf-8") as f:
                        f.write(canonical_json(ev).decode() + "\n")
                except Exception:
                    pass
                try:
                    m_path = run_dir / "manifest.json"
                    finished_at = now_iso()
                    if m_path.exists():
                        m_data = read_json(m_path)
                        cur_status = m_data.get("status") or "running"
                        if cur_status not in ("error", "cancelled") or (term_status == "cancelled" and cur_status != "cancelled"):
                            m_data["status"] = term_status
                            m_data["finished_at"] = finished_at
                            write_json(m_path, m_data)
                            _index().upsert(run_id, finished_at=finished_at, status=term_status)
                    else:
                        _index().upsert(run_id, finished_at=finished_at, status=term_status)
                except Exception:
                    pass
                try:
                    done_ev = {"ts": now_iso(), "stage": "done", "message": f"run {term_status}"}
                    with open(run_dir / "progress.jsonl", "a", encoding="utf-8") as f:
                        f.write(canonical_json(done_ev).decode() + "\n")
                except Exception:
                    pass
            finally:
                stream_fn.flush()
                with _jobs_lock:
                    if _cancel_events.get(run_id) is cancel_ev:
                        _cancel_events.pop(run_id, None)
                    if th_ref[0] is not None and _jobs.get(run_id) is th_ref[0]:
                        _jobs.pop(run_id, None)

        th = threading.Thread(target=job, daemon=True)
        th_ref[0] = th
        with _jobs_lock:
            existing = _jobs.get(run_id)
            if existing is not None and existing.is_alive():
                raise HTTPException(409, "run already active")
            from t3agent.core.util import canonical_json, now_iso, read_json, write_json

            m_path = run_dir / "manifest.json"
            if m_path.exists():
                m_data = read_json(m_path)
                m_data["status"] = "running"
                m_data["finished_at"] = None
                write_json(m_path, m_data)
            _index().upsert(run_id, status="running", finished_at=None)
            if task:
                ev = {
                    "ts": now_iso(),
                    "stage": "user_prompt",
                    "message": task,
                    "task": task,
                    "target": target_id,
                    "connection": c.name or None,
                    "model": eff_model or None,
                    "effort": eff_effort or None,
                    "mode": str(m.get("mode") or "agent"),
                    "policy": policy,
                    "context_profile": context_profile,
                }
                with open(run_dir / "progress.jsonl", "a", encoding="utf-8") as f:
                    f.write(canonical_json(ev).decode() + "\n")
            _cancel_events[run_id] = cancel_ev
            _jobs[run_id] = th
            th.start()
        return JSONResponse({"ok": True, "run_id": run_id, "url": f"/runs/{run_id}", "resumed": True})

    # Cross-model / follow-up continuation: compile compact <ASSESSMENT_CHECKPOINT> handoff (optimal context!)
    from t3agent.agent.loop import build_run_handoff_context

    handoff = build_run_handoff_context(run_id)
    follow_prompt = f"{handoff}\n\nFollow-up task:\n{task or 'Review remaining gaps, run any missing checks, and submit updated report.'}"
    ctx = _spawn_run(
        target_id,
        mode=str(body.get("mode") or "agent"),
        connection=c.name,
        model=next_model,
        effort=eff_effort,
        policy=policy,
        task=follow_prompt,
        level=str(body.get("level") or ""),
        allow_state_change=bool(body.get("allow_state_change", False)),
        operation_mode=str(body.get("operation_mode") or ""),
        no_dynamic=bool(body.get("no_dynamic", False)),
        context_profile=context_profile,
        coverage_advisory=bool(body.get("coverage_advisory", True)),
        handoff_from=run_id,
        display_task=task,
    )
    return JSONResponse({"ok": True, "run_id": ctx.run_id, "url": f"/runs/{ctx.run_id}", "handoff_from": run_id})


@app.post("/api/runs/{run_id}/cancel")
def api_runs_cancel(run_id: str):
    d = get_settings().evidence_dir / run_id
    with _jobs_lock:
        ev = _cancel_events.get(run_id)
        th = _jobs.get(run_id)
        active = ev is not None and (th is None or th.is_alive())
        if not d.exists() and ev is None:
            raise HTTPException(404, f"unknown run '{run_id}'")
        if active and ev is not None:
            ev.set()
            return JSONResponse({"ok": True, "run_id": run_id, "cancelled": True})
    return JSONResponse({"ok": True, "run_id": run_id, "cancelled": False})


@app.get("/api/runs/{run_id}/state")
def api_run_state(run_id: str):
    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    s = get_settings()
    steps = _compute_steps(r)
    findings = _enrich_findings(r.get("findings") or [])
    return JSONResponse({
        "run_id": run_id,
        "manifest": r.get("manifest") or {},
        "findings": findings,
        "steps": steps,
        "dynamic": (r.get("dynamic") or {}).get("results", []),
        "coverage": (r.get("coverage") or {}).get("requirements", {}),
        "evidence": r.get("evidence") or [],
        "agent": r.get("agent") or {},
        "transcript": r.get("transcript") or {},
        "progress": r.get("progress") or [],
        "has_checkpoint": (r["dir"] / "checkpoint.json").exists(),
        "has_report": (s.reports_dir / f"{run_id}.html").exists(),
    })


@app.get("/api/runs/{run_id}/evidence/{seq}/json")
def api_evidence_json(run_id: str, seq: str):
    d = get_settings().evidence_dir / run_id
    if not d.exists():
        raise HTTPException(404)
    st = EvidenceStore(d, run_id)
    eid = seq if ":" in seq else f"{run_id}:{seq}"
    rec = st.get(eid)
    if not rec:
        raise HTTPException(404)
    return JSONResponse({"record": rec.model_dump(), "result": st.load_result(eid)})


@app.get("/api/runs/{run_id}/sarif")
def api_run_sarif(run_id: str):
    from t3agent.report.sarif import write_sarif

    try:
        load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    sarif_path = write_sarif(run_id)
    return FileResponse(sarif_path, media_type="application/sarif+json", filename=f"{run_id}.sarif.json")


@app.get("/api/targets/{target_id}/plan")
def api_target_plan(target_id: str, level: str = "", allow_state_change: bool = False, nonce_samples: int = 1500):
    from t3agent.tools.dynamic.suite import TestEnv, plan, select_tests
    from t3agent.tools.static.languages import language_gaps

    try:
        prof = get_target(target_id)
    except Exception as e:
        raise HTTPException(404, str(e))
    out: dict[str, Any] = {
        "target_id": prof.id,
        "name": prof.name,
        "kind": prof.kind,
        "environment": prof.environment,
        "effective_policy": resolve_policy(prof, "auto").mode,
        "languages": language_gaps(prof) if prof.source else None,
        "sbom": [s.type for s in prof.sbom],
        "telemetry": [t.type for t in prof.telemetry],
        "dynamic": None,
    }
    if prof.service:
        env_t = TestEnv(prof, params={"level": level or None, "allow_state_change": allow_state_change, "nonce_samples": nonce_samples})
        pl = plan(env_t, select_tests(None, prof))
        out["dynamic"] = {
            "base_url": prof.service.base_url,
            "level": env_t.level,
            "est_requests": sum(x["est_requests"] for x in pl),
            "tests": pl,
        }
    return JSONResponse(out)


# ================================================================== LOCAL WORKSPACE SYNC APIs
@app.get("/api/fs/browse")
def api_fs_browse(path: str = "", show_hidden: bool = False):
    """Browse directories on the local host to attach/sync a project folder with Studio."""
    import os

    s = get_settings()
    home = Path.home().resolve()
    target_path = Path(os.path.expanduser(path)).resolve() if path.strip() else home
    if not target_path.exists() or not target_path.is_dir():
        raise HTTPException(404, f"Không tìm thấy thư mục: {target_path}")

    entries: list[dict[str, Any]] = []
    try:
        for child in sorted(target_path.iterdir(), key=lambda p: p.name.lower()):
            if not show_hidden and child.name.startswith("."):
                continue
            try:
                if not child.is_dir():
                    continue
            except OSError:
                continue
            entries.append({
                "name": child.name,
                "path": str(child),
                "is_git": (child / ".git").exists(),
            })
            if len(entries) >= 160:
                break
    except PermissionError:
        raise HTTPException(403, f"Không có quyền đọc thư mục: {target_path}")

    quick_roots = [
        {"label": "Home (~)", "path": str(home)},
        {"label": "Dự án hiện tại", "path": str(s.root.resolve())},
    ]
    for candidate_name in ("Desktop", "Documents", "Projects", "Workspace", "src", "code"):
        cand = home / candidate_name
        if cand.is_dir():
            quick_roots.append({"label": candidate_name, "path": str(cand)})

    parent = str(target_path.parent) if target_path.parent != target_path else ""
    return JSONResponse({
        "current": str(target_path),
        "parent": parent,
        "is_git": (target_path / ".git").exists(),
        "git_branch": _git_branch(target_path),
        "quick_roots": quick_roots,
        "entries": entries,
    })


@app.get("/api/workspaces")
def api_workspaces_list():
    return JSONResponse({"workspaces": _workspaces_summary()})


@app.post("/api/workspaces/attach")
def api_workspaces_attach(body: dict[str, Any] = Body(...)):
    """Attach & live-sync any local directory on this machine as a CryptoAssure target profile."""
    import os
    import re

    from t3agent.targets.onboard import draft_profile, to_yaml
    from t3agent.targets.profile import TargetProfile

    raw_path = str(body.get("path") or "").strip()
    if not raw_path:
        raise HTTPException(400, "Vui lòng nhập hoặc chọn đường dẫn thư mục")
    folder = Path(os.path.expanduser(raw_path)).resolve()
    if not folder.exists() or not folder.is_dir():
        raise HTTPException(404, f"Thư mục không tồn tại trên máy: {folder}")

    raw_name = str(body.get("name") or folder.name).strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", raw_name).strip("-") or "workspace"
    target_id = slug if slug.startswith("local-") else f"local-{slug}"
    base_url = str(body.get("base_url") or "").strip() or None
    environment = str(body.get("environment") or "staging").strip() or "staging"
    if environment not in ("lab", "staging", "prod", "coursework"):
        environment = "staging"

    prof, notes = draft_profile(target_id, source=[str(folder)], base_url=base_url, environment=environment)
    prof["name"] = str(body.get("name") or folder.name).strip() or target_id
    prof["description"] = f"Thư mục cục bộ đồng bộ trực tiếp từ {folder}"
    TargetProfile(**prof)  # validate schema before writing

    s = get_settings()
    dest = s.targets_dir / f"{target_id}.yaml"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(to_yaml(prof, notes), encoding="utf-8")

    return JSONResponse({
        "ok": True,
        "target_id": target_id,
        "name": prof["name"],
        "path": str(folder),
        "languages": (prof.get("source") or {}).get("languages", []),
        "sbom": [x.get("type") for x in prof.get("sbom", [])],
        "git_branch": _git_branch(folder),
        "profile_path": str(dest),
        "notes": notes,
    })


@app.post("/api/workspaces/sync")
def api_workspaces_sync(body: dict[str, Any] = Body(...)):
    """Re-scan languages & lockfiles on disk for an attached local folder target."""
    import yaml

    from t3agent.targets.onboard import scan_source

    target_id = str(body.get("target_id") or "").strip()
    if not target_id:
        raise HTTPException(400, "target_id is required")
    try:
        prof = get_target(target_id)
    except Exception as e:
        raise HTTPException(404, str(e))
    dirs = prof.source_dirs() if prof.source else []
    if not dirs or not dirs[0].exists():
        raise HTTPException(404, "Mục tiêu không có thư mục nguồn cục bộ tồn tại trên máy")

    sc = scan_source(dirs)
    langs = list(sc.get("languages") or {})
    s = get_settings()
    dest = s.targets_dir / f"{target_id}.yaml"
    if dest.exists():
        raw = yaml.safe_load(dest.read_text(encoding="utf-8")) or {}
        if isinstance(raw.get("source"), dict) and langs:
            raw["source"]["languages"] = langs
        if sc.get("sbom"):
            raw["sbom"] = sc["sbom"]
        dest.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True, width=160), encoding="utf-8")

    return JSONResponse({
        "ok": True,
        "target_id": target_id,
        "path": str(dirs[0]),
        "languages": sc.get("languages") or {},
        "sbom": [x.get("type") for x in (sc.get("sbom") or [])],
        "git_branch": _git_branch(dirs[0]),
    })


@app.delete("/api/workspaces/{target_id}")
def api_workspaces_delete(target_id: str):
    """Unlink a Studio-attached local-* workspace profile (never deletes files on disk)."""
    if not target_id.startswith("local-"):
        raise HTTPException(400, "Chỉ có thể gỡ các thư mục cục bộ được thêm từ Studio (local-*)")
    dest = get_settings().targets_dir / f"{target_id}.yaml"
    if not dest.exists():
        raise HTTPException(404, f"Không tìm thấy workspace '{target_id}'")
    dest.unlink()
    return JSONResponse({"ok": True, "removed": target_id})


# ================================================================== SIDEBAR FOLDERS, MKDIR & REPO ONBOARDING
@app.post("/api/fs/mkdir")
def api_fs_mkdir(body: dict[str, Any] = Body(...)):
    """Create a new subfolder inside an existing local directory."""
    import os

    parent_raw = str(body.get("parent") or "").strip()
    name = str(body.get("name") or "").strip()
    if not parent_raw or not name:
        raise HTTPException(400, "parent and name are required")
    if "/" in name or "\\" in name or name in (".", "..") or "\x00" in name:
        raise HTTPException(400, "invalid folder name")
    parent = Path(os.path.expanduser(parent_raw)).resolve()
    if not parent.exists() or not parent.is_dir():
        raise HTTPException(404, f"parent directory not found: {parent}")
    dest = parent / name
    try:
        dest.mkdir(parents=False, exist_ok=False)
    except FileExistsError:
        raise HTTPException(409, f"folder already exists: {dest.name}")
    except OSError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, "path": str(dest), "name": dest.name})


@app.post("/api/workspaces/add-repo")
def api_workspaces_add_repo(body: dict[str, Any] = Body(...)):
    """Add a GitHub repo (github.com/owner/repo@ref) or web URL as a sidebar workspace target."""
    from t3agent.targets.resolve import resolve_prompt

    spec = str(body.get("spec") or "").strip()
    if not spec:
        raise HTTPException(400, "spec is required (e.g. github.com/owner/repo@ref or https://staging.example)")
    scope_ack = [str(x) for x in (body.get("scope_ack") or [])]
    out = resolve_prompt(spec, explicit=[spec], scope_ack=scope_ack)
    if out.get("needs_ack"):
        raise HTTPException(409, {"needs_scope_ack": out["needs_ack"], "message": "confirm that you are authorized to test these hosts"})
    if not out.get("targets"):
        raise HTTPException(400, "; ".join(out.get("errors") or []) or "could not resolve workspace target")
    tid = out["targets"][0]
    prof = get_target(tid)
    folder_id = str(body.get("folder_id") or "").strip()
    if folder_id:
        from t3agent.web import folders as folder_mod

        try:
            folder_mod.assign_target(tid, folder_id)
        except (KeyError, ValueError):
            pass
    return JSONResponse({"ok": True, "target_id": tid, "name": prof.name or tid, "kind": prof.kind})


@app.get("/api/sidebar/folders")
def api_sidebar_folders_list():
    from t3agent.web import folders as folder_mod

    return JSONResponse(folder_mod.load_state())


@app.post("/api/sidebar/folders")
def api_sidebar_folders_create(body: dict[str, Any] = Body(...)):
    from t3agent.web import folders as folder_mod

    try:
        folder = folder_mod.create_folder(str(body.get("name") or ""), targets=body.get("targets"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, "folder": folder})


@app.patch("/api/sidebar/folders/{folder_id}")
def api_sidebar_folders_rename(folder_id: str, body: dict[str, Any] = Body(...)):
    from t3agent.web import folders as folder_mod

    try:
        folder = folder_mod.rename_folder(folder_id, str(body.get("name") or ""))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, "folder": folder})


@app.delete("/api/sidebar/folders/{folder_id}")
def api_sidebar_folders_delete(folder_id: str):
    from t3agent.web import folders as folder_mod

    try:
        res = folder_mod.delete_folder(folder_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    return JSONResponse({"ok": True, **res})


@app.post("/api/sidebar/folders/assign")
def api_sidebar_folders_assign(body: dict[str, Any] = Body(...)):
    from t3agent.web import folders as folder_mod

    try:
        res = folder_mod.assign_target(str(body.get("target_id") or ""), body.get("folder_id") or None)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, **res})


@app.post("/api/sidebar/pin")
def api_sidebar_pin(body: dict[str, Any] = Body(...)):
    from t3agent.web import folders as folder_mod

    try:
        res = folder_mod.toggle_pin(str(body.get("target_id") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse({"ok": True, **res})


@app.delete("/api/runs/{run_id}")
def api_runs_delete(run_id: str):
    """Remove an inactive run from the local index and evidence directory."""
    import shutil

    if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
        raise HTTPException(400, "invalid run_id")
    with _jobs_lock:
        th = _jobs.get(run_id)
        if th is not None and th.is_alive():
            raise HTTPException(409, "cannot delete a running session; stop it first")
    s = get_settings()
    d = s.evidence_dir / run_id
    if not d.exists():
        raise HTTPException(404, f"unknown run '{run_id}'")
    shutil.rmtree(d, ignore_errors=True)
    try:
        idx = _index()
        with idx._conn() as c:
            c.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
    except Exception:
        pass
    _meta_cache.pop(run_id, None)
    return JSONResponse({"ok": True, "removed": run_id})


# ================================================================== POC RE-RUN, CROSS-VERIFY & AUDIT BUNDLE
@app.post("/api/runs/{run_id}/rerun-poc")
def api_runs_rerun_poc(run_id: str, body: dict[str, Any] = Body(...)):
    """Re-execute a recorded PoC inside the isolated Docker sandbox against the target source."""
    from t3agent.tools.sandbox import run_poc

    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    m = r.get("manifest") or {}
    tid = m.get("target_id")
    src_dir: Path | None = None
    if tid:
        try:
            prof = get_target(tid)
            dirs = prof.source_dirs() if prof.source else []
            if dirs and dirs[0].exists():
                src_dir = dirs[0]
        except Exception:
            pass
    code = str(body.get("code") or "")
    language = str(body.get("language") or "python")
    eid = str(body.get("evidence_id") or "").strip()
    if eid and not code:
        d = get_settings().evidence_dir / run_id
        st = EvidenceStore(d, run_id)
        full_eid = eid if ":" in eid else f"{run_id}:{eid}"
        rec = st.get(full_eid)
        if not rec:
            raise HTTPException(404, f"unknown evidence '{eid}'")
        code = str((rec.args or {}).get("code") or "")
        language = str((rec.args or {}).get("language") or language)
    if not code.strip():
        raise HTTPException(400, "PoC code or evidence_id is required")
    res = run_poc(code, language=language, source_dir=src_dir, timeout_s=min(int(body.get("timeout_s") or 60), 120))
    return JSONResponse(res)


@app.post("/api/runs/{run_id}/cross-verify")
def api_runs_cross_verify(run_id: str, body: dict[str, Any] = Body(...)):
    """Launch an adversarial skeptic verification pass on High/Critical findings using a second model/provider."""
    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    m = r.get("manifest") or {}
    target_id = m.get("target_id")
    if not target_id:
        raise HTTPException(400, "run manifest missing target_id")
    findings = r.get("findings") or []
    hi = [f for f in findings if str(f.get("severity") or "").lower() in ("critical", "high")]
    sample = (hi or findings)[:12]
    lines = [
        f"Cross-model independent verification of run {run_id} (target: {target_id}).",
        "Act as an adversarial skeptic: for each candidate finding below, inspect the exact file/function and attempt to "
        "write & execute an isolated proof-of-concept via `run_poc` (where source is runnable). Confirm genuine exploitable "
        "vulnerabilities with `poc_evidence_id`, and explicitly call out false positives or defense-in-depth hardening items.",
        "",
        "Findings to verify:",
    ]
    for f in sample:
        loc = f.get("location") or {}
        where = f"{loc.get('file', '?')}:{loc.get('line', '?')}" if loc else "-"
        lines.append(f"- [{f.get('severity')}] {f.get('title')} ({where}) — {(f.get('description') or '')[:220]}")
    task_txt = "\n".join(lines)
    connection = str(body.get("connection") or "")
    model = str(body.get("model") or "")
    effort = str(body.get("effort") or "high")
    ctx = _spawn_run(
        target_id,
        mode="agent",
        connection=connection,
        model=model,
        effort=effort,
        policy=str(m.get("policy_mode") or "auto"),
        task=task_txt,
        no_dynamic=True,
        context_profile="balanced",
        handoff_from=run_id,
        display_task=f"Cross-verify {len(sample)} findings from {run_id[-9:]}",
    )
    return JSONResponse({"ok": True, "run_id": ctx.run_id, "url": f"/runs/{ctx.run_id}", "verified_count": len(sample)})


@app.get("/api/runs/{run_id}/bundle.zip")
def api_run_bundle_zip(run_id: str):
    """Export a self-contained signed audit bundle (HTML, MD, SARIF, SHA-256 evidence chain, PoCs)."""
    import io
    import zipfile

    from fastapi.responses import Response

    from t3agent.report.render import render_run
    from t3agent.report.sarif import write_sarif

    try:
        r = load_run(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "unknown run")
    s = get_settings()
    run_dir = r["dir"]
    html_p = s.reports_dir / f"{run_id}.html"
    md_p = s.reports_dir / f"{run_id}.md"
    if not html_p.exists() or not md_p.exists():
        try:
            render_run(run_id)
        except Exception:
            pass
    sarif_p = None
    try:
        sarif_p = write_sarif(run_id)
    except Exception:
        pass
    verify_res = EvidenceStore(run_dir, run_id).verify()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in ("manifest.json", "findings.json", "evidence.jsonl", "coverage.json", "agent.json"):
            fp = run_dir / fname
            if fp.exists():
                zf.write(fp, arcname=f"{run_id}/{fname}")
        zf.writestr(f"{run_id}/sha256_verify.json", json.dumps(verify_res, indent=2))
        if html_p.exists():
            zf.write(html_p, arcname=f"{run_id}/report.html")
        if md_p.exists():
            zf.write(md_p, arcname=f"{run_id}/report.md")
        if sarif_p and sarif_p.exists():
            zf.write(sarif_p, arcname=f"{run_id}/{run_id}.sarif.json")
        # Include any sandbox PoCs recorded in evidence
        ext_map = {"python": "py", "c": "c", "cpp": "cpp", "javascript": "js", "js": "js", "go": "go", "sh": "sh"}
        for ev in r.get("evidence") or []:
            if ev.get("tool") == "run_poc":
                args = ev.get("args") or {}
                code = args.get("code")
                if code:
                    ext = ext_map.get(str(args.get("language") or "python"), "txt")
                    seq = str(ev.get("evidence_id") or "poc").split(":")[-1]
                    zf.writestr(f"{run_id}/pocs/{seq}.{ext}", str(code))
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{run_id}-audit-bundle.zip"'},
    )


# ================================================================== INTERACTIVE CVE BENCHMARK APIs
_bench_lock = threading.Lock()
_bench_job: dict[str, Any] = {"running": False, "label": "", "logs": [], "error": None, "started_at": None, "finished_at": None}


@app.get("/api/bench/cve/cases")
def api_bench_cve_cases():
    from t3agent.eval.cve.corpus import load_cases

    with _bench_lock:
        job = dict(_bench_job)
    return JSONResponse({"cases": load_cases("all"), "job": job})


@app.get("/api/bench/cve/status")
def api_bench_cve_status():
    with _bench_lock:
        return JSONResponse(dict(_bench_job))


@app.post("/api/bench/cve/run")
def api_bench_cve_run(body: dict[str, Any] = Body(...)):
    """Trigger an interactive CVE benchmark run from /bench in a background thread."""
    from t3agent.core.util import now_iso
    from t3agent.eval.cve.corpus import load_cases, load_gt
    from t3agent.eval.cve.report import write_report
    from t3agent.eval.cve.runner import result_path, run_matrix
    from t3agent.eval.cve.scoring import load_results, validate_pocs

    label = str(body.get("label") or "v1").strip()
    if not label or "/" in label or ".." in label:
        raise HTTPException(400, "invalid label")
    select = str(body.get("cases") or "dev").strip()
    cases = load_cases(select)
    if not cases:
        raise HTTPException(400, f"no cases matched '{select}'")
    arms = [str(x).strip() for x in (body.get("arms") or ["agent"]) if str(x).strip()]
    connection = str(body.get("connection") or "claude-account")
    model = str(body.get("model") or "") or None
    effort = str(body.get("effort") or "high")
    fixed = str(body.get("fixed") or "on-hit")
    raw_feats = body.get("features") or []
    feats = {str(x).strip(): True for x in raw_feats if str(x).strip()} if isinstance(raw_feats, list) else dict(raw_feats)

    with _bench_lock:
        if _bench_job["running"]:
            raise HTTPException(409, "a benchmark job is already running")
        _bench_job.update({"running": True, "label": label, "cases": [c["id"] for c in cases], "logs": [f"Starting {label} on {len(cases)} case(s)..."],
                           "error": None, "started_at": now_iso(), "finished_at": None})

    def _log(msg: Any) -> None:
        with _bench_lock:
            _bench_job["logs"] = (_bench_job["logs"] + [str(msg)])[-120:]

    def _worker() -> None:
        try:
            run_matrix(cases, arms=arms, label=label, concurrency=1, fixed=fixed, resume=True, log=_log,
                       connection=connection, model=model, effort=effort, features=feats)
            for res in load_results(label):
                if res.get("variant") == "vuln" and res.get("pocs"):
                    validate_pocs(res, load_gt(res["case"]), save_to=result_path(label, res["case"], "vuln", res["arm"]))
            write_report([label])
            try:
                from t3agent.eval.cve.chart import write_charts

                base = get_settings().reports_dir / "bench" / "cve"
                all_lbs = [d.name for d in base.iterdir() if d.is_dir() and (d / "summary.json").exists()] if base.exists() else [label]
                write_charts(all_lbs, str(get_settings().root / "docs"))
            except Exception as ce:
                _log(f"chart skipped: {ce}")
            _log(f"Completed benchmark '{label}'.")
        except Exception as e:
            with _bench_lock:
                _bench_job["error"] = f"{type(e).__name__}: {e}"
            _log(f"ERROR: {type(e).__name__}: {e}")
        finally:
            with _bench_lock:
                _bench_job["running"] = False
                _bench_job["finished_at"] = now_iso()

    threading.Thread(target=_worker, daemon=True).start()
    return JSONResponse({"ok": True, "label": label, "cases": [c["id"] for c in cases]})


@app.get("/api/bench/cve/{label}/{case_id}")
def api_bench_cve_detail(label: str, case_id: str):
    """Detailed vuln + fixed benchmark artifact for one case (for /bench drill-down modal)."""
    from t3agent.eval.cve.corpus import load_cases

    if any(bad in label or bad in case_id for bad in ("/", "\\", "..")):
        raise HTTPException(400, "invalid parameter")
    base = get_settings().reports_dir / "bench" / "cve" / label
    if not base.exists():
        raise HTTPException(404, f"unknown benchmark label '{label}'")
    cid = case_id.upper()
    c_meta = next((c for c in load_cases("all") if c.get("id") == cid), {"id": cid})
    out: dict[str, Any] = {"label": label, "case": c_meta, "case_id": cid, "variants": {}, "vuln": {}, "fixed": {}, "poc": {}}
    for p in sorted(base.glob(f"{cid}-*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out["variants"][p.stem] = data
            if data.get("variant") == "vuln":
                out["vuln"] = data
                if data.get("poc_validation"):
                    out["poc"] = data["poc_validation"]
            elif data.get("variant") == "fixed":
                out["fixed"] = data
        except (OSError, json.JSONDecodeError):
            continue
    if not out["variants"]:
        raise HTTPException(404, f"no results for {label}/{case_id}")
    return JSONResponse(out)
