"""End-to-end tests for CryptoAssure Studio Web Dashboard & JSON APIs."""
from __future__ import annotations

import re
import time
from pathlib import Path

from fastapi.testclient import TestClient

from t3agent.web import app as web_mod

EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"
    "\U00002600-\U000027BF"
    "]",
    flags=re.UNICODE,
)


def test_stream_emitter_preserves_tool_call_id_for_parallel_rows(tmp_path):
    import json

    emit = web_mod._make_stream_emitter(tmp_path)
    emit("tool_call", {"id": "call-2", "name": "get_surface", "args": {"target_id": "demo"}})
    emit("tool_done", {"id": "call-2", "name": "get_surface", "ok": True, "seconds": 0.1})
    events = [json.loads(line) for line in (tmp_path / "progress.jsonl").read_text().splitlines()]
    assert [event["call_id"] for event in events] == ["call-2", "call-2"]


def test_studio_html_routes_and_static_assets():
    client = TestClient(web_mod.app)
    for path in ("/", "/scan", "/scan?target=productsim-flawed", "/lab", "/policy", "/targets/productsim-flawed"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} failed: {r.status_code}"
        assert 'data-theme="light"' in r.text  # light-first (DeepSeek Harness style); dark via cookie/localStorage
        assert "/static/studio.css" in r.text
        assert "/static/studio.js" in r.text

    css = client.get("/static/studio.css")
    assert css.status_code == 200
    assert "--accent:" in css.text
    assert "prefers-reduced-motion" in css.text

    js = client.get("/static/studio.js")
    assert js.status_code == 200
    assert "setImmediateSelection" in js.text


def test_templates_have_zero_emojis_and_accessibility_landmarks():
    tmpl_dir = Path(web_mod.HERE) / "templates"
    for p in sorted(tmpl_dir.glob("*.html")):
        txt = p.read_text(encoding="utf-8")
        assert not EMOJI_RE.search(txt), f"Unexpected emoji in template {p.name}"
    base = (tmpl_dir / "base.html").read_text(encoding="utf-8")
    assert 'role="dialog"' in base
    assert 'aria-modal="true"' in base
    assert 'aria-live="polite"' in base


def test_api_llm_state_and_isolated_connect_use(tmp_path, monkeypatch):
    from t3agent.agent import providers as prov

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-secret-do-not-leak-999")

    client = TestClient(web_mod.app)
    r = client.get("/api/llm/state")
    assert r.status_code == 200
    data = r.json()
    assert "default" in data and "connections" in data and "providers" in data
    assert "sk-secret-do-not-leak-999" not in r.text
    names = {c["name"] for c in data["connections"]}
    assert {"claude-account", "gpt-account", "gemini-account"}.issubset(names)

    # Connect a new OpenAI-compatible provider
    r2 = client.post(
        "/api/llm/connect",
        json={
            "name": "ds-test",
            "provider": "deepseek",
            "model": "deepseek-reasoner",
            "api_key_env": "DEEPSEEK_API_KEY",
            "default": True,
        },
    )
    assert r2.status_code == 200
    assert r2.json()["ok"] is True
    assert r2.json()["credential_ok"] is True

    # Switch default via /api/llm/use
    r3 = client.post(
        "/api/llm/use",
        json={"connection": "gpt-account", "model": "auto", "effort": "medium"},
    )
    assert r3.status_code == 200
    assert r3.json()["default"] == {"connection": "gpt-account", "model": "auto", "effort": "medium"}


def test_api_target_plan_dry_run():
    client = TestClient(web_mod.app)
    r = client.get("/api/targets/productsim-flawed/plan")
    assert r.status_code == 200
    d = r.json()
    assert d["target_id"] == "productsim-flawed"
    assert d["effective_policy"] == "unconstrained"
    assert d["dynamic"] is not None
    assert d["dynamic"]["est_requests"] > 0


def test_api_run_start_state_evidence_sarif_and_immediate_model_switch_continue(monkeypatch):
    client = TestClient(web_mod.app)

    # 1. Start a fast deterministic pipeline run (no_dynamic) via Studio API
    r = client.post(
        "/api/runs/start",
        json={
            "target": "productsim-flawed",
            "mode": "pipeline",
            "policy": "constrained",
            "no_dynamic": True,
            "context_profile": "aggressive",
            "task": "Fast static studio check",
        },
    )
    assert r.status_code == 200, r.text
    run_id = r.json()["run_id"]

    # Wait for background pipeline thread to finish
    th = web_mod._jobs.get(run_id)
    if th:
        th.join(timeout=30)
    deadline = time.monotonic() + 10
    state = {}
    while time.monotonic() < deadline:
        st = client.get(f"/api/runs/{run_id}/state")
        assert st.status_code == 200
        state = st.json()
        if state["manifest"].get("status") != "running":
            break
        time.sleep(0.2)
    assert state["manifest"]["status"] == "done"
    assert len(state["findings"]) > 0
    assert len(state["evidence"]) > 0

    # 2. Run Studio page, Evidence JSON drawer API, Verify SHA-256, and SARIF export
    rp = client.get(f"/runs/{run_id}")
    assert rp.status_code == 200
    assert run_id in rp.text

    ev_seq = state["evidence"][0]["evidence_id"].split(":")[-1]
    ev_r = client.get(f"/api/runs/{run_id}/evidence/{ev_seq}/json")
    assert ev_r.status_code == 200
    assert ev_r.json()["record"]["evidence_id"].endswith(ev_seq)

    ev_page = client.get(f"/runs/{run_id}/evidence/{ev_seq}")
    assert ev_page.status_code == 200

    ver = client.get(f"/runs/{run_id}/verify")
    assert ver.status_code == 200
    assert ver.json()["ok"] is True

    sarif = client.get(f"/api/runs/{run_id}/sarif")
    assert sarif.status_code == 200
    assert sarif.json()["version"] == "2.1.0"

    # 3. Verify compact handoff context helper
    from t3agent.agent.loop import build_run_handoff_context

    handoff = build_run_handoff_context(run_id)
    assert "<ASSESSMENT_CHECKPOINT " in handoff
    assert "</ASSESSMENT_CHECKPOINT>" in handoff
    assert run_id in handoff
    assert len(handoff) < 4000

    # 4. Verify immediate model switch on /api/runs/{id}/continue
    captured: dict = {}

    class _DummyCtx:
        run_id = "R-FOLLOWUP-MOCK"

    def fake_spawn(target_id, **kwargs):
        captured["target_id"] = target_id
        captured.update(kwargs)
        return _DummyCtx()

    from t3agent.agent import providers as prov

    monkeypatch.setattr(prov, "credential_status", lambda c: (True, "mocked ok"))
    monkeypatch.setattr(web_mod, "_spawn_run", fake_spawn)

    cont = client.post(
        f"/api/runs/{run_id}/continue",
        json={
            "connection": "gpt-account",
            "model": "auto",
            "effort": "high",
            "context_profile": "aggressive",
            "force_compact": True,
            "task": "Verify JWT signature bypass and summarize fixes.",
        },
    )
    assert cont.status_code == 200, cont.text
    assert cont.json()["run_id"] == "R-FOLLOWUP-MOCK"
    assert captured["target_id"] == "productsim-flawed"
    assert captured["connection"] == "gpt-account"
    assert captured["model"] == "auto"
    assert captured["context_profile"] == "aggressive"
    assert "<ASSESSMENT_CHECKPOINT " in captured["task"]
    assert "Verify JWT signature bypass" in captured["task"]


def test_local_machine_folder_browse_attach_sync_and_unlink(tmp_path):
    client = TestClient(web_mod.app)

    # Create a real temporary project folder on disk
    proj = tmp_path / "demo_crypto_app"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "auth.py").write_text("import hashlib\ndef h(x): return hashlib.md5(x).hexdigest()\n", encoding="utf-8")

    # 1. Browse parent directory on the machine
    br = client.get("/api/fs/browse", params={"path": str(tmp_path)})
    assert br.status_code == 200
    bd = br.json()
    assert bd["current"] == str(tmp_path.resolve())
    assert any(e["name"] == "demo_crypto_app" for e in bd["entries"])

    # 2. Attach & live-sync the local directory as a Studio workspace
    target_id = "local-test-sync-demo"
    try:
        att = client.post(
            "/api/workspaces/attach",
            json={"path": str(proj), "name": "test-sync-demo", "environment": "staging"},
        )
        assert att.status_code == 200, att.text
        ad = att.json()
        assert ad["ok"] is True
        assert ad["target_id"] == target_id
        assert "python" in ad["languages"]

        # 3. Verify it appears in /api/workspaces and Studio Home HTML
        ws = client.get("/api/workspaces")
        assert ws.status_code == 200
        assert any(w["id"] == target_id and w["is_attached"] for w in ws.json()["workspaces"])

        home = client.get(f"/?target={target_id}")
        assert home.status_code == 200
        assert target_id in home.text

        # 4. Add a new file on disk and re-sync
        (proj / "src" / "app.js").write_text("const k = 'abc';\n", encoding="utf-8")
        sy = client.post("/api/workspaces/sync", json={"target_id": target_id})
        assert sy.status_code == 200
        assert sy.json()["ok"] is True
        assert "python" in sy.json()["languages"]
    finally:
        # 5. Unlink cleanly without deleting files on disk
        rm = client.delete(f"/api/workspaces/{target_id}")
        assert rm.status_code == 200
        assert proj.exists()


def test_api_llm_state_exposes_label_efforts_and_thinking(tmp_path, monkeypatch):
    from t3agent.agent import providers as prov

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds-test")

    client = TestClient(web_mod.app)
    client.post(
        "/api/llm/connect",
        json={"name": "ds-state", "provider": "deepseek", "model": "deepseek-reasoner", "api_key_env": "DEEPSEEK_API_KEY"},
    )
    r = client.get("/api/llm/state")
    assert r.status_code == 200
    data = r.json()
    for conn in data["connections"]:
        for m in conn["models"]:
            assert "id" in m and "label" in m and "efforts" in m and "thinking" in m
    by_name = {c["name"]: c for c in data["connections"]}
    gpt_models = {m["id"]: m for m in by_name["gpt-account"]["models"]}
    assert gpt_models["auto"]["efforts"] == ["low", "medium", "high"]
    assert gpt_models["auto"]["thinking"] == "unknown"

    ds_models = {m["id"]: m for m in by_name["ds-state"]["models"]}
    assert ds_models["deepseek-reasoner"]["efforts"] == ["off", "low", "medium", "high"]
    assert ds_models["deepseek-reasoner"]["thinking"] == "deepseek"
    assert ds_models["deepseek-chat"]["efforts"] == ["off", "low", "medium", "high"]

    # /api/llm/use rejects invalid effort with 400 and preserves "off"
    bad = client.post("/api/llm/use", json={"connection": "ds-state", "model": "deepseek-chat", "effort": "bogus"})
    assert bad.status_code == 400
    good_off = client.post("/api/llm/use", json={"connection": "ds-state", "model": "deepseek-chat", "effort": "off"})
    assert good_off.status_code == 200
    assert good_off.json()["default"]["effort"] == "off"


def test_api_effort_propagation_start_continue_resume_and_scan(tmp_path, monkeypatch):
    import json
    import httpx
    from anthropic.types.beta import BetaMessage, BetaToolUseBlock, BetaUsage
    from t3agent.agent import providers as prov
    from t3agent.agent.backends import anthropic_backend, openai_compat
    from t3agent.agent.loop import dump_block

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev"))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-test")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)

    client = TestClient(web_mod.app)
    assert client.post("/api/llm/connect", json={"name": "oai-m1", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"}).status_code == 200
    assert client.post("/api/llm/connect", json={"name": "or-m1", "provider": "openrouter", "model": "deepseek/deepseek-r1", "api_key_env": "OPENROUTER_API_KEY"}).status_code == 200
    assert client.post("/api/llm/connect", json={"name": "ant-m1", "provider": "anthropic", "model": "claude-opus-4-6", "api_key_env": "ANTHROPIC_API_KEY"}).status_code == 200

    captured_oai: list[dict] = []
    real_httpx_client = httpx.Client

    def oai_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        captured_oai.append(payload)
        sse = (
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [{'delta': {'tool_calls': [{'index': 0, 'id': 'tc1', 'function': {'name': 'submit_report', 'arguments': json.dumps({'summary': 'OK', 'verdict_recommendation': 'PASS'})}}]}, 'finish_reason': 'tool_calls'}]})}\n\n"
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [], 'usage': {'prompt_tokens': 50, 'completion_tokens': 10}})}\n\n"
            "data: [DONE]\n\n"
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)

    monkeypatch.setattr(openai_compat.httpx, "Client", lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)))

    def _join_and_state(run_id: str) -> dict:
        th = web_mod._jobs.get(run_id)
        if th:
            th.join(timeout=20)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            st = client.get(f"/api/runs/{run_id}/state").json()
            if st["manifest"].get("status") != "running":
                return st
            time.sleep(0.05)
        return client.get(f"/api/runs/{run_id}/state").json()

    # Invalid effort rejected with 400 across start, continue, and scan
    assert client.post("/api/runs/start", json={"target": "productsim-flawed", "mode": "agent", "connection": "oai-m1", "model": "gpt-5", "effort": "bogus"}).status_code == 400
    assert client.post("/scan", data={"target": "productsim-flawed", "mode": "agent", "connection": "oai-m1", "model": "gpt-5", "effort": "bogus"}).status_code == 400

    # 1. /api/runs/start propagates effort="low" to OpenAI wire payload, user_prompt SSE, and manifest
    r1 = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "agent", "connection": "oai-m1", "model": "gpt-5", "effort": "low", "no_dynamic": True, "task": "Check RNG"},
    )
    assert r1.status_code == 200, r1.text
    run1 = r1.json()["run_id"]
    st1 = _join_and_state(run1)
    assert st1["manifest"]["status"] == "done"
    assert captured_oai[-1]["reasoning_effort"] == "low"
    assert st1["manifest"]["usage"]["effort"] == "low"
    assert st1["manifest"]["options"]["effort"] == "low"
    up_events = [p for p in st1["progress"] if p.get("stage") == "user_prompt"]
    assert up_events and up_events[0]["effort"] == "low" and up_events[0]["target"] == "productsim-flawed"

    assert client.post(f"/api/runs/{run1}/continue", json={"connection": "oai-m1", "effort": "bogus"}).status_code == 400

    # 2. /api/runs/{id}/continue (follow-up) propagates effort="medium" to custom OpenRouter model
    r2 = client.post(
        f"/api/runs/{run1}/continue",
        json={"connection": "or-m1", "model": "deepseek/deepseek-r1", "effort": "medium", "no_dynamic": True, "task": "Follow up"},
    )
    assert r2.status_code == 200, r2.text
    run2 = r2.json()["run_id"]
    st2 = _join_and_state(run2)
    assert st2["manifest"]["status"] == "done"
    assert captured_oai[-1]["model"] == "deepseek/deepseek-r1"
    assert captured_oai[-1]["reasoning_effort"] == "medium"
    assert st2["manifest"]["usage"]["effort"] == "medium"

    # 3. /scan propagates effort="medium"
    r_scan = client.post(
        "/scan",
        data={"target": "productsim-flawed", "mode": "agent", "connection": "oai-m1", "model": "gpt-5", "effort": "medium", "no_dynamic": "true", "task": "Scan form"},
        follow_redirects=False,
    )
    assert r_scan.status_code == 303
    run_scan = r_scan.headers["location"].split("/")[-1]
    st_scan = _join_and_state(run_scan)
    assert st_scan["manifest"]["status"] == "done"
    assert captured_oai[-1]["reasoning_effort"] == "medium"
    assert st_scan["manifest"]["usage"]["effort"] == "medium"

    # 4. /api/runs/{id}/continue (in_place_resume=True) clamps effort="xhigh" on claude-opus-4-6 and updates manifest
    anth_calls: list[dict] = []

    class _FakeStream:
        def __init__(self, m):
            self.m = m
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def __iter__(self): return iter([])
        def get_final_message(self): return self.m

    class _FakeAnthropic:
        def __init__(self):
            outer = self
            class _M:
                def stream(self, **kw):
                    anth_calls.append(json.loads(json.dumps(kw, default=lambda o: dump_block(o))))
                    m = BetaMessage.model_construct(
                        id="m_ant", type="message", role="assistant", model="claude-opus-4-6",
                        content=[BetaToolUseBlock.model_construct(type="tool_use", id="tu_1", name="submit_report", input={"summary": "Resumed OK", "verdict_recommendation": "PASS"})],
                        stop_reason="tool_use", stop_sequence=None, stop_details=None,
                        usage=BetaUsage.model_construct(input_tokens=100, output_tokens=20, cache_read_input_tokens=0, cache_creation_input_tokens=0, cache_creation=None, iterations=None),
                    )
                    return _FakeStream(m)
            class _B:
                messages = _M()
            self.beta = _B()

    monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: _FakeAnthropic())
    ck_path = tmp_path / "ev" / run1 / "checkpoint.json"
    assert ck_path.exists()
    r3 = client.post(
        f"/api/runs/{run1}/continue",
        json={"in_place_resume": True, "connection": "ant-m1", "model": "claude-opus-4-6", "effort": "xhigh", "task": "Resume in place"},
    )
    assert r3.status_code == 200, r3.text
    assert r3.json()["resumed"] is True
    st3 = _join_and_state(run1)
    assert st3["manifest"]["status"] == "done"
    assert anth_calls and anth_calls[-1]["output_config"]["effort"] in ("high", "max")
    assert st3["manifest"]["usage"]["effort"] in ("high", "max")


def test_api_run_cancel_endpoint_and_sse_termination(tmp_path, monkeypatch):
    import json
    import threading
    from t3agent.agent.registry import ToolRegistry

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev_cancel"))
    client = TestClient(web_mod.app)

    assert client.post("/api/runs/R-DOES-NOT-EXIST/cancel").status_code == 404

    entered = threading.Event()
    release = threading.Event()
    orig_invoke = ToolRegistry.invoke

    def slow_invoke(self, ctx, name, args=None, *, caller="pipeline", target_id=None):
        if name == "run_static_scan":
            entered.set()
            release.wait(timeout=10)
        return orig_invoke(self, ctx, name, args, caller=caller, target_id=target_id)

    monkeypatch.setattr(ToolRegistry, "invoke", slow_invoke)

    r = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True, "task": "Cancellable scan"},
    )
    assert r.status_code == 200
    run_id = r.json()["run_id"]
    assert entered.wait(timeout=5)

    c1 = client.post(f"/api/runs/{run_id}/cancel")
    assert c1.status_code == 200
    assert c1.json() == {"ok": True, "run_id": run_id, "cancelled": True}

    release.set()
    th = web_mod._jobs.get(run_id)
    if th:
        th.join(timeout=15)

    deadline = time.monotonic() + 10
    st = {}
    while time.monotonic() < deadline:
        st = client.get(f"/api/runs/{run_id}/state").json()
        if st["manifest"].get("status") != "running":
            break
        time.sleep(0.05)

    assert st["manifest"]["status"] == "cancelled"
    assert any(p.get("stage") == "cancelled" for p in st["progress"])
    assert st["progress"][-1]["stage"] == "done"

    ver = client.get(f"/runs/{run_id}/verify")
    assert ver.status_code == 200 and ver.json()["ok"] is True

    # SSE stream yields cancelled event and terminates with event: done
    with client.stream("GET", f"/runs/{run_id}/events") as sse:
        assert sse.status_code == 200
        body = "".join(sse.iter_text())
    assert '"stage": "cancelled"' in body or '"stage":"cancelled"' in body
    assert "event: done\ndata: {}" in body

    # Second cancel after completion reports cancelled: False
    c2 = client.post(f"/api/runs/{run_id}/cancel")
    assert c2.status_code == 200
    assert c2.json() == {"ok": True, "run_id": run_id, "cancelled": False}


def test_api_run_state_enriches_remediation_detail_and_steps(tmp_path, monkeypatch):
    import json
    from t3agent import knowledge

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev_state"))
    client = TestClient(web_mod.app)

    r = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
    )
    assert r.status_code == 200
    run_id = r.json()["run_id"]
    th = web_mod._jobs.get(run_id)
    if th:
        th.join(timeout=20)
    deadline = time.monotonic() + 10
    st = {}
    while time.monotonic() < deadline:
        st = client.get(f"/api/runs/{run_id}/state").json()
        if st["manifest"].get("status") != "running":
            break
        time.sleep(0.05)

    assert st["manifest"]["status"] == "done"
    assert st["steps"]["scope"] == "PASS"
    assert st["steps"]["static"] == "PASS"
    assert st["steps"]["dynamic"] == "SKIPPED"
    assert st["steps"]["evidence_fusion"] == "PASS"
    assert st["steps"]["release_gate"] == "PASS"

    rems = knowledge.remediations()
    enriched = [f for f in st["findings"] if f.get("remediation_detail") is not None]
    assert len(enriched) > 0
    for f in enriched:
        rid = f["remediation"]["remediation_id"]
        assert f["remediation_detail"]["title"] == rems[rid]["title"]
        assert f["remediation_detail"]["fix"] == rems[rid]["fix"]
        assert f["remediation_detail"]["retest"] == rems[rid]["retest"]

    # findings.json on disk must NOT be mutated
    disk_findings = json.loads((tmp_path / "ev_state" / run_id / "findings.json").read_text(encoding="utf-8"))
    assert all("remediation_detail" not in df for df in disk_findings)


def test_api_continue_cross_connection_empty_model_and_concurrency_and_fixed_effort(tmp_path, monkeypatch):
    import json
    import threading
    import httpx
    from anthropic.types.beta import BetaMessage, BetaToolUseBlock, BetaUsage
    from t3agent.agent import providers as prov
    from t3agent.agent.backends import anthropic_backend, openai_compat
    from t3agent.agent.loop import dump_block

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev_cc"))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-cc")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-cc")

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)

    client = TestClient(web_mod.app)
    assert client.post("/api/llm/connect", json={"name": "oai-cc", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"}).status_code == 200
    assert client.post("/api/llm/connect", json={"name": "ant-cc", "provider": "anthropic", "model": "claude-opus-5-5", "api_key_env": "ANTHROPIC_API_KEY"}).status_code == 200

    oai_payloads: list[dict] = []
    real_httpx_client = httpx.Client

    def oai_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        oai_payloads.append(payload)
        sse = (
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [{'delta': {'tool_calls': [{'index': 0, 'id': 'tc1', 'function': {'name': 'submit_report', 'arguments': json.dumps({'summary': 'OK', 'verdict_recommendation': 'PASS'})}}]}, 'finish_reason': 'tool_calls'}]})}\n\n"
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [], 'usage': {'prompt_tokens': 50, 'completion_tokens': 10}})}\n\n"
            "data: [DONE]\n\n"
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)

    monkeypatch.setattr(openai_compat.httpx, "Client", lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)))

    def _wait_done(run_id: str) -> dict:
        th = web_mod._jobs.get(run_id)
        if th:
            th.join(timeout=20)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            st = client.get(f"/api/runs/{run_id}/state").json()
            if st["manifest"].get("status") != "running":
                return st
            time.sleep(0.05)
        return client.get(f"/api/runs/{run_id}/state").json()

    # 1. Fixed-model (gpt-4.1) _normalize_effort consistency
    u_fixed = client.post("/api/llm/use", json={"connection": "oai-cc", "model": "gpt-4.1", "effort": "high"})
    assert u_fixed.status_code == 200
    assert u_fixed.json()["default"]["effort"] == ""
    u_fixed_off = client.post("/api/llm/use", json={"connection": "oai-cc", "model": "gpt-4.1", "effort": "off"})
    assert u_fixed_off.status_code == 200
    assert u_fixed_off.json()["default"]["effort"] == ""

    r_fixed = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "agent", "connection": "oai-cc", "model": "gpt-4.1", "effort": "high", "no_dynamic": True, "task": "Fixed model run"},
    )
    assert r_fixed.status_code == 200
    st_fixed = _wait_done(r_fixed.json()["run_id"])
    assert st_fixed["manifest"]["status"] == "done"
    assert "reasoning_effort" not in oai_payloads[-1]
    assert "effort" not in st_fixed["manifest"]["options"]
    assert st_fixed["manifest"]["usage"]["effort"] is None
    up_fixed = [p for p in st_fixed["progress"] if p.get("stage") == "user_prompt"]
    assert up_fixed and up_fixed[0].get("effort") is None

    # 2. Start base run on oai-cc (gpt-5)
    r_base = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "agent", "connection": "oai-cc", "model": "gpt-5", "effort": "low", "no_dynamic": True, "task": "Base oai"},
    )
    assert r_base.status_code == 200
    base_id = r_base.json()["run_id"]
    st_base = _wait_done(base_id)
    assert st_base["manifest"]["status"] == "done"

    anth_calls: list[dict] = []
    entered = threading.Event()
    release = threading.Event()

    class _FakeStream:
        def __init__(self, m):
            self.m = m
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def __iter__(self): return iter([])
        def get_final_message(self): return self.m

    class _FakeAnthropic:
        def __init__(self, *, block: bool = False):
            class _M:
                def stream(self_m, **kw):
                    anth_calls.append(json.loads(json.dumps(kw, default=lambda o: dump_block(o))))
                    if block:
                        entered.set()
                        release.wait(timeout=10)
                    m = BetaMessage.model_construct(
                        id="m_ant_cc", type="message", role="assistant", model="claude-opus-5-5",
                        content=[BetaToolUseBlock.model_construct(type="tool_use", id="tu_cc", name="submit_report", input={"summary": "CC OK", "verdict_recommendation": "PASS"})],
                        stop_reason="tool_use", stop_sequence=None, stop_details=None,
                        usage=BetaUsage.model_construct(input_tokens=100, output_tokens=20, cache_read_input_tokens=0, cache_creation_input_tokens=0, cache_creation=None, iterations=None),
                    )
                    return _FakeStream(m)
            class _B:
                messages = _M()
            self.beta = _B()

    # 3. Cross-connection continue (in_place_resume=False) with model="" switches to ant-cc default (claude-opus-5-5) and preserves xhigh
    monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: _FakeAnthropic(block=False))
    r_cc_new = client.post(
        f"/api/runs/{base_id}/continue",
        json={"in_place_resume": False, "connection": "ant-cc", "model": "", "effort": "xhigh", "no_dynamic": True, "task": "Switch follow-up"},
    )
    assert r_cc_new.status_code == 200
    st_cc_new = _wait_done(r_cc_new.json()["run_id"])
    assert st_cc_new["manifest"]["status"] == "done"
    assert anth_calls[-1]["model"] == "claude-opus-5-5"
    assert anth_calls[-1]["output_config"]["effort"] == "xhigh"
    assert st_cc_new["manifest"]["usage"]["effort"] == "xhigh"

    # 4. Cross-connection continue (in_place_resume=True) with model="" switches model to claude-opus-5-5, emits user_prompt, and rejects concurrent resume with 409
    monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: _FakeAnthropic(block=True))
    r_cc_ip = client.post(
        f"/api/runs/{base_id}/continue",
        json={"in_place_resume": True, "connection": "ant-cc", "model": "", "effort": "xhigh", "task": "Switch in place"},
    )
    assert r_cc_ip.status_code == 200
    assert entered.wait(timeout=5)
    r_dup = client.post(
        f"/api/runs/{base_id}/continue",
        json={"in_place_resume": True, "connection": "ant-cc", "model": "", "effort": "high", "task": "Concurrent"},
    )
    assert r_dup.status_code == 409
    release.set()

    st_cc_ip = _wait_done(base_id)
    assert st_cc_ip["manifest"]["status"] == "done"
    assert anth_calls[-1]["model"] == "claude-opus-5-5"
    assert anth_calls[-1]["output_config"]["effort"] == "xhigh"
    ups_ip = [p for p in st_cc_ip["progress"] if p.get("stage") == "user_prompt"]
    assert len(ups_ip) == 2
    assert ups_ip[-1]["task"] == "Switch in place" and ups_ip[-1]["model"] == "claude-opus-5-5" and ups_ip[-1]["effort"] == "xhigh"


def test_in_place_resume_slow_make_llm_sse_stream_steps_and_error_reconciliation(tmp_path, monkeypatch):
    import json
    import threading
    from types import SimpleNamespace
    import httpx
    from anthropic.types.beta import BetaMessage, BetaToolUseBlock, BetaUsage
    from t3agent import knowledge
    from t3agent.agent import loop as loop_mod
    from t3agent.agent import providers as prov
    from t3agent.agent.backends import anthropic_backend, openai_compat
    from t3agent.agent.loop import dump_block
    from t3agent.agent.registry import ToolRegistry

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev_ip"))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-ip")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-ip")

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)

    client = TestClient(web_mod.app)
    assert client.post("/api/llm/connect", json={"name": "oai-ip", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"}).status_code == 200
    assert client.post("/api/llm/connect", json={"name": "ant-ip", "provider": "anthropic", "model": "claude-opus-5-5", "api_key_env": "ANTHROPIC_API_KEY"}).status_code == 200

    # 0. _normalize_effort symmetry for claude-haiku-4-5 ("off" == "high" == "")
    haiku_high = client.post("/api/llm/use", json={"connection": "ant-ip", "model": "claude-haiku-4-5", "effort": "high"})
    haiku_off = client.post("/api/llm/use", json={"connection": "ant-ip", "model": "claude-haiku-4-5", "effort": "off"})
    assert haiku_high.status_code == 200 and haiku_high.json()["default"]["effort"] == ""
    assert haiku_off.status_code == 200 and haiku_off.json()["default"]["effort"] == ""

    # Deepcopy protection on _enrich_findings
    rems = knowledge.remediations()
    sample_rid = next(iter(rems))
    orig_retest = list(rems[sample_rid].get("retest") or [])
    enriched = web_mod._enrich_findings([{"remediation": {"remediation_id": sample_rid}}])
    if isinstance(enriched[0]["remediation_detail"].get("retest"), list):
        enriched[0]["remediation_detail"]["retest"].append("MUTATED")
        assert list(knowledge.remediations()[sample_rid]["retest"]) == orig_retest

    # Create initial agent run on oai-ip (gpt-5) skipping run_static_scan so prior agent.json has static=SKIPPED
    real_httpx_client = httpx.Client

    def oai_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        sse = (
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [{'delta': {'tool_calls': [{'index': 0, 'id': 'tc1', 'function': {'name': 'submit_report', 'arguments': json.dumps({'summary': 'Init', 'verdict_recommendation': 'CONDITIONAL'})}}]}, 'finish_reason': 'tool_calls'}]})}\n\n"
            f"data: {json.dumps({'id': 'c1', 'model': payload['model'], 'choices': [], 'usage': {'prompt_tokens': 20, 'completion_tokens': 5}})}\n\n"
            "data: [DONE]\n\n"
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)

    monkeypatch.setattr(openai_compat.httpx, "Client", lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)))
    r0 = client.post(
        "/api/runs/start",
        json={"target": "productsim-flawed", "mode": "agent", "connection": "oai-ip", "model": "gpt-5", "effort": "low", "no_dynamic": True, "task": "Initial"},
    )
    assert r0.status_code == 200
    run_id = r0.json()["run_id"]
    th0 = web_mod._jobs.get(run_id)
    if th0:
        th0.join(timeout=15)
    st0 = client.get(f"/api/runs/{run_id}/state").json()
    assert st0["manifest"]["status"] == "done"
    assert st0["steps"]["static"] == "SKIPPED"

    # 1. Switch default connection via /api/llm/use and call continue with connection="", model=""
    assert client.post("/api/llm/use", json={"connection": "ant-ip", "model": "claude-opus-5-5", "effort": "high"}).status_code == 200

    anth_calls: list[dict] = []
    static_entered = threading.Event()
    static_release = threading.Event()
    orig_invoke = ToolRegistry.invoke
    orig_make_llm = loop_mod.make_llm
    turn_counter = [0]

    class _FakeStream:
        def __init__(self, m, chunks=()):
            self.m = m
            self._chunks = chunks
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def __iter__(self): return iter(self._chunks)
        def get_final_message(self): return self.m

    class _FakeAnthropic:
        def __init__(self):
            class _M:
                def stream(self_m, **kw):
                    anth_calls.append(json.loads(json.dumps(kw, default=lambda o: dump_block(o))))
                    turn_counter[0] += 1
                    if turn_counter[0] == 1:
                        m = BetaMessage.model_construct(
                            id="m1", type="message", role="assistant", model="claude-opus-5-5",
                            content=[BetaToolUseBlock.model_construct(type="tool_use", id="tu_s1", name="run_static_scan", input={"target_id": "productsim-flawed"})],
                            stop_reason="tool_use", stop_sequence=None, stop_details=None,
                            usage=BetaUsage.model_construct(input_tokens=50, output_tokens=10, cache_read_input_tokens=0, cache_creation_input_tokens=0, cache_creation=None, iterations=None),
                        )
                        return _FakeStream(m, [SimpleNamespace(type="text", text="Running static scan now.")])
                    m = BetaMessage.model_construct(
                        id="m2", type="message", role="assistant", model="claude-opus-5-5",
                        content=[BetaToolUseBlock.model_construct(type="tool_use", id="tu_s2", name="submit_report", input={"summary": "Resumed OK", "verdict_recommendation": "FAIL"})],
                        stop_reason="tool_use", stop_sequence=None, stop_details=None,
                        usage=BetaUsage.model_construct(input_tokens=50, output_tokens=10, cache_read_input_tokens=0, cache_creation_input_tokens=0, cache_creation=None, iterations=None),
                    )
                    return _FakeStream(m)
            class _B:
                messages = _M()
            self.beta = _B()

    monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: _FakeAnthropic())

    def slow_make_llm(llm_opts):
        time.sleep(0.85)  # Exceeds SSE 3x0.2s idle window if manifest were still "done"
        return orig_make_llm(llm_opts)

    def gated_invoke(self, ctx, name, args=None, *, caller="pipeline", target_id=None):
        if name == "run_static_scan":
            static_entered.set()
            static_release.wait(timeout=10)
        return orig_invoke(self, ctx, name, args, caller=caller, target_id=target_id)

    monkeypatch.setattr(loop_mod, "make_llm", slow_make_llm)
    monkeypatch.setattr(ToolRegistry, "invoke", gated_invoke)

    # Also test in_place_resume=False implicit connection="" switch resolves claude-opus-5-5 + xhigh
    r_cc_implicit = client.post(
        f"/api/runs/{run_id}/continue",
        json={"in_place_resume": False, "connection": "", "model": "", "effort": "xhigh", "no_dynamic": True, "task": "Implicit new run"},
    )
    assert r_cc_implicit.status_code == 200
    imp_id = r_cc_implicit.json()["run_id"]
    assert static_entered.wait(timeout=10)
    static_release.set()
    th_imp = web_mod._jobs.get(imp_id)
    if th_imp:
        th_imp.join(timeout=15)
    assert anth_calls[-1]["model"] == "claude-opus-5-5"
    assert anth_calls[-1]["output_config"]["effort"] == "xhigh"

    # Reset for in_place_resume=True test with SSE + live steps + stream events
    turn_counter[0] = 0
    static_entered.clear()
    static_release.clear()

    r_ip = client.post(
        f"/api/runs/{run_id}/continue",
        json={"in_place_resume": True, "connection": "", "model": "", "effort": "xhigh", "task": "Implicit in-place resume"},
    )
    assert r_ip.status_code == 200

    # Immediately verify manifest is "running" on disk/state before slow_make_llm finishes
    st_init = client.get(f"/api/runs/{run_id}/state").json()
    assert st_init["manifest"]["status"] == "running"

    def _release_once_static_enters():
        if static_entered.wait(timeout=10):
            # Check live /state while run_static_scan is executing: steps["static"] must be "running", not stale "SKIPPED"
            st_live = client.get(f"/api/runs/{run_id}/state").json()
            assert st_live["manifest"]["status"] == "running"
            assert st_live["steps"]["static"] == "running"
            static_release.set()

    rel_th = threading.Thread(target=_release_once_static_enters, daemon=True)
    rel_th.start()

    with client.stream("GET", f"/runs/{run_id}/events") as sse:
        assert sse.status_code == 200
        sse_body = "".join(sse.iter_text())

    rel_th.join(timeout=10)
    th_ip = web_mod._jobs.get(run_id)
    if th_ip:
        th_ip.join(timeout=15)

    assert "event: done\ndata: {}" in sse_body
    # Stream events from in_place_resume must have been emitted over SSE after slow make_llm
    assert '"stage": "turn"' in sse_body or '"stage":"turn"' in sse_body
    assert '"stage": "text"' in sse_body or '"stage":"text"' in sse_body
    assert '"stage": "tool_call"' in sse_body or '"stage":"tool_call"' in sse_body
    assert "Running static scan now." in sse_body
    assert anth_calls[-1]["model"] == "claude-opus-5-5"
    assert anth_calls[-1]["output_config"]["effort"] == "xhigh"

    st_done = client.get(f"/api/runs/{run_id}/state").json()
    assert st_done["manifest"]["status"] == "done"
    assert st_done["steps"]["static"] == "PASS"

    # 2. Pre-RunContext exception in make_llm during in_place_resume=True must set manifest.status == "error"
    def boom_make_llm(llm_opts):
        raise RuntimeError("boom before RunContext")

    monkeypatch.setattr(loop_mod, "make_llm", boom_make_llm)
    r_err = client.post(
        f"/api/runs/{run_id}/continue",
        json={"in_place_resume": True, "connection": "ant-ip", "model": "claude-opus-5-5", "effort": "high", "task": "Fail before RunContext"},
    )
    assert r_err.status_code == 200
    th_err = web_mod._jobs.get(run_id)
    if th_err:
        th_err.join(timeout=10)

    deadline = time.monotonic() + 5
    st_err = {}
    while time.monotonic() < deadline:
        st_err = client.get(f"/api/runs/{run_id}/state").json()
        if st_err["manifest"].get("status") != "running":
            break
        time.sleep(0.05)
    assert st_err["manifest"]["status"] == "error"
    assert web_mod._index().get(run_id)["status"] == "error"
    assert st_err["progress"][-1]["stage"] == "done"
    assert any(p.get("stage") == "error" and "boom before RunContext" in p.get("message", "") for p in st_err["progress"])


def test_provider_studio_sidebar_folders_mkdir_and_bundle_api(tmp_path, monkeypatch):
    import zipfile
    import io as _io
    from t3agent.agent import providers as prov
    from t3agent.core.runs import RunContext

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path / "ev"))
    cfg_file = tmp_path / "llm.yaml"
    real_cfg = prov.config_path()
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)
    monkeypatch.setenv("GROQ_API_KEY", "gsk-fake-test")

    client = TestClient(web_mod.app)

    # 1. Provider catalog includes new providers (antigravity, cline, codex, groq, xai, lmstudio)
    st = client.get("/api/llm/state").json()
    p_ids = {p["id"] for p in st["providers"]}
    assert {"antigravity-account", "cline-account", "codex-account", "opencode-account", "cursor-account", "copilot-account", "groq", "xai", "mistral", "lmstudio"}.issubset(p_ids)

    # 2. Detect + test-draft + connect + delete connection
    det = client.get("/api/llm/providers/detect")
    assert det.status_code == 200
    assert "groq" in det.json()["providers"]
    assert det.json()["providers"]["groq"]["ok"] is True

    td = client.post("/api/llm/test-draft", json={"provider": "groq", "api_key_env": "GROQ_API_KEY"})
    assert td.status_code == 200 and td.json()["ok"] is True

    add = client.post("/api/llm/connect", json={"name": "my-groq", "provider": "groq", "model": "llama-3.3-70b-versatile", "api_key_env": "GROQ_API_KEY"})
    assert add.status_code == 200
    rm = client.delete("/api/llm/connections/my-groq")
    assert rm.status_code == 200 and rm.json()["removed"] == "my-groq"

    # 3. Folder mkdir + Sidebar virtual folder CRUD + assign + pin
    base_dir = tmp_path / "projects"
    base_dir.mkdir()
    mk = client.post("/api/fs/mkdir", json={"parent": str(base_dir), "name": "audit-demo"})
    assert mk.status_code == 200 and (base_dir / "audit-demo").is_dir()
    assert client.post("/api/fs/mkdir", json={"parent": str(base_dir), "name": "../escape"}).status_code == 400

    cf = client.post("/api/sidebar/folders", json={"name": "CVE Targets"})
    assert cf.status_code == 200
    fid = cf.json()["folder"]["id"]
    assert client.patch(f"/api/sidebar/folders/{fid}", json={"name": "Hard CVEs"}).status_code == 200
    assert client.post("/api/sidebar/folders/assign", json={"target_id": "productsim-flawed", "folder_id": fid}).status_code == 200
    pin = client.post("/api/sidebar/pin", json={"target_id": "productsim-flawed"})
    assert pin.status_code == 200 and pin.json()["pinned"] is True
    home = client.get("/")
    assert home.status_code == 200 and "Hard CVEs" in home.text
    assert client.delete(f"/api/sidebar/folders/{fid}").status_code == 200

    # 4. Signed audit bundle (.zip) & delete run
    ctx = RunContext("productsim-flawed", "agent")
    ctx.evidence.add(kind="tool_call", tool="run_poc", tool_version="1.0", args={"language": "python", "code": "print('ok')"}, result={"ok": True, "demonstrated": True}, summary="PoC ok", target_id="productsim-flawed")
    ctx.finish(status="done")
    z = client.get(f"/api/runs/{ctx.run_id}/bundle.zip")
    assert z.status_code == 200
    with zipfile.ZipFile(_io.BytesIO(z.content)) as zf:
        names = set(zf.namelist())
        pref = f"{ctx.run_id}/"
        assert f"{pref}manifest.json" in names and f"{pref}evidence.jsonl" in names and f"{pref}sha256_verify.json" in names
        assert any(n.startswith(f"{pref}pocs/") for n in names)

    dr = client.delete(f"/api/runs/{ctx.run_id}")
    assert dr.status_code == 200 and dr.json()["ok"] is True
    assert not ctx.dir.exists()

    # 5. Bench cases endpoint
    bc = client.get("/api/bench/cve/cases")
    assert bc.status_code == 200 and len(bc.json()["cases"]) >= 16


