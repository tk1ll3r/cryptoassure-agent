"""Opaque-box 4-tier E2E test suite for CryptoAssure Studio (R1-R4, M1 & M2 contracts).

Written strictly against the target Interface Contracts in PROJECT.md, PLAN.md, and
ORIGINAL_REQUEST.md. Runs completely offline and isolated inside tmp_path with zero
repository pollution.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import threading
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
from anthropic.types.beta import (
    BetaMessage,
    BetaTextBlock,
    BetaThinkingBlock,
    BetaToolUseBlock,
    BetaUsage,
)
from fastapi.testclient import TestClient

from t3agent import knowledge
from t3agent.agent import llm_catalog as cat
from t3agent.agent import providers as prov
from t3agent.agent.backends import anthropic_backend, cli_account, openai_compat
from t3agent.core import config as config_mod
from t3agent.core import runs as runs_mod
from t3agent.harness.mcp_server import HarnessMCPServer
from t3agent.report import render as render_mod
from t3agent.report import sarif as sarif_mod
from t3agent.targets import profile as profile_mod
from t3agent.targets.profile import get_target
from t3agent.web import app as web_mod

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "src" / "t3agent" / "web"
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"

# False-positive-safe emoji regex: catches UI emoji glyphs while explicitly excluding
# valid macOS Command symbol (U+2318), arrows (U+2192), punctuation (·, —, …), and UTF-8 text.
EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"
    "\U0001F1E6-\U0001F1FF"
    "\U0001F000-\U0001F02F"
    "\U0001F0A0-\U0001F0FF"
    "\U00002600-\U000027BF"
    "\U0000231A-\U0000231B"
    "\U000023E9-\U000023FA"
    "\U00002B50\U00002B55"
    "\U000025AA-\U000025AB\U000025B6\U000025C0\U000025FB-\U000025FE"
    "\U0000FE0F"
    "]",
    flags=re.UNICODE,
)


# ===================================================================== HTML & CSS Helpers
class StudioHTMLInspector(HTMLParser):
    """Stdlib HTML DOM inspector (replaces bs4/lxml without extra dependencies)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[dict[str, Any]] = []
        self._stack: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: ("" if v is None else v) for k, v in attrs}
        classes = set((attr_map.get("class") or "").split())
        node: dict[str, Any] = {
            "tag": tag.lower(),
            "attrs": attr_map,
            "classes": classes,
            "text_parts": [],
            "children": [],
            "parent": self._stack[-1] if self._stack else None,
        }
        self.elements.append(node)
        if self._stack:
            self._stack[-1]["children"].append(node)
        if tag.lower() not in {"meta", "link", "input", "br", "hr", "img", "line", "polyline", "rect", "circle", "path"}:
            self._stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx]["tag"] == t:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if self._stack:
            self._stack[-1]["text_parts"].append(data)

    @staticmethod
    def text_of(node: dict[str, Any]) -> str:
        parts = list(node["text_parts"])
        for ch in node["children"]:
            parts.append(StudioHTMLInspector.text_of(ch))
        return re.sub(r"\s+", " ", "".join(parts)).strip()

    @staticmethod
    def own_text_of(node: dict[str, Any]) -> str:
        return re.sub(r"\s+", " ", "".join(node["text_parts"])).strip()

    def by_id(self, el_id: str) -> dict[str, Any] | None:
        for el in self.elements:
            if el["attrs"].get("id") == el_id:
                return el
        return None

    def find_all(
        self,
        *,
        tag: str | None = None,
        cls: str | None = None,
        attr: str | None = None,
        attr_val: str | None = None,
        root: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        pool = self.elements if root is None else self._descendants(root)
        out = []
        for el in pool:
            if tag and el["tag"] != tag.lower():
                continue
            if cls and cls not in el["classes"]:
                continue
            if attr is not None:
                if attr not in el["attrs"]:
                    continue
                if attr_val is not None and el["attrs"][attr] != attr_val:
                    continue
            out.append(el)
        return out

    def _descendants(self, root: dict[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for ch in root["children"]:
            out.append(ch)
            out.extend(self._descendants(ch))
        return out

    def has_ancestor(self, node: dict[str, Any], ancestor: dict[str, Any]) -> bool:
        cur = node["parent"]
        while cur is not None:
            if cur is ancestor:
                return True
            cur = cur["parent"]
        return False


def parse_html(html_text: str) -> StudioHTMLInspector:
    insp = StudioHTMLInspector()
    insp.feed(html_text)
    insp.close()
    return insp


def _hex_to_rgb(color: str) -> tuple[int, int, int]:
    c = color.strip().lower()
    if c.startswith("#"):
        h = c[1:]
        if len(h) == 3:
            h = "".join(ch * 2 for ch in h)
        if len(h) == 6:
            return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    raise ValueError(f"Unsupported color literal for WCAG luminance: {color!r}")


def _rel_luminance(rgb: tuple[int, int, int]) -> float:
    def chan(v: int) -> float:
        s = v / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b)


def wcag_contrast_ratio(c1: str, c2: str) -> float:
    l1 = _rel_luminance(_hex_to_rgb(c1))
    l2 = _rel_luminance(_hex_to_rgb(c2))
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def parse_css_theme_vars(css_text: str) -> dict[str, dict[str, str]]:
    """Extract custom properties for dark and light themes from studio.css."""
    themes: dict[str, dict[str, str]] = {"dark": {}, "light": {}}
    for m in re.finditer(r"([^{}]+)\{([^{}]+)\}", css_text, flags=re.DOTALL):
        sel = " ".join(m.group(1).split())
        body = m.group(2)
        target_theme: str | None = None
        if '[data-theme="dark"]' in sel or sel == ":root":
            target_theme = "dark"
        elif '[data-theme="light"]' in sel:
            target_theme = "light"
        if target_theme:
            for vm in re.finditer(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;]+);", body):
                themes[target_theme][vm.group(1)] = vm.group(2).strip()
    return themes


# ===================================================================== SSE & Backend Seam Helpers
def _beta_usage(i: int = 400, o: int = 80, r: int = 100, w: int = 50) -> BetaUsage:
    return BetaUsage.model_construct(
        input_tokens=i,
        output_tokens=o,
        cache_read_input_tokens=r,
        cache_creation_input_tokens=w,
        cache_creation=None,
        iterations=None,
    )


def _beta_msg(content: list[Any], stop: str = "tool_use", model: str = "claude-opus-5-5") -> BetaMessage:
    return BetaMessage.model_construct(
        id="msg_e2e",
        type="message",
        role="assistant",
        model=model,
        content=content,
        stop_reason=stop,
        stop_sequence=None,
        stop_details=None,
        usage=_beta_usage(),
    )


def _beta_tu(i: int, name: str, inp: dict[str, Any]) -> BetaToolUseBlock:
    return BetaToolUseBlock.model_construct(type="tool_use", id=f"toolu_e2e_{i}", name=name, input=inp)


def _beta_text(t: str) -> BetaTextBlock:
    return BetaTextBlock.model_construct(type="text", text=t, citations=None)


def _beta_thinking(t: str) -> BetaThinkingBlock:
    return BetaThinkingBlock.model_construct(type="thinking", thinking=t, signature="sig_e2e")


class FakeStream:
    def __init__(self, msg: BetaMessage) -> None:
        self.msg = msg

    def __enter__(self) -> "FakeStream":
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def __iter__(self):
        return iter([])

    def get_final_message(self) -> BetaMessage:
        return self.msg


class FakeAnthropicClient:
    def __init__(self, script) -> None:
        self.script = script
        self.calls: list[dict[str, Any]] = []
        outer = self

        class _Messages:
            def stream(self, **kw: Any) -> FakeStream:
                outer.calls.append(json.loads(json.dumps(kw, default=str)))
                return FakeStream(outer.script(len(outer.calls), kw))

        class _Beta:
            messages = _Messages()

        self.beta = _Beta()


def _openai_sse(*chunks: dict[str, Any]) -> bytes:
    lines = [f"data: {json.dumps(c)}\n\n" for c in chunks]
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode("utf-8")


def parse_sse_text(raw_text: str) -> list[dict[str, Any]]:
    """Parse SSE text into a list of {event, data} frames."""
    frames: list[dict[str, Any]] = []
    cur_event = "message"
    cur_data: list[str] = []
    for line in raw_text.splitlines():
        if not line.strip():
            if cur_data:
                joined = "\n".join(cur_data)
                try:
                    parsed: Any = json.loads(joined)
                except json.JSONDecodeError:
                    parsed = joined
                frames.append({"event": cur_event, "data": parsed})
                cur_event = "message"
                cur_data = []
            continue
        if line.startswith("event:"):
            cur_event = line[len("event:") :].strip()
        elif line.startswith("data:"):
            cur_data.append(line[len("data:") :].strip())
    if cur_data:
        joined = "\n".join(cur_data)
        try:
            parsed = json.loads(joined)
        except json.JSONDecodeError:
            parsed = joined
        frames.append({"event": cur_event, "data": parsed})
    return frames


def wait_for_run_terminal(client: TestClient, run_id: str, timeout: float = 15.0) -> dict[str, Any]:
    th = web_mod._jobs.get(run_id)
    if th is not None:
        th.join(timeout=timeout)
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        r = client.get(f"/api/runs/{run_id}/state")
        assert r.status_code == 200, r.text
        last = r.json()
        if (last.get("manifest") or {}).get("status") != "running":
            return last
        time.sleep(0.1)
    raise AssertionError(f"Run {run_id} did not reach terminal status within {timeout}s: {last.get('manifest')}")


def consume_sse_events(client: TestClient, run_id: str, timeout: float = 15.0) -> list[dict[str, Any]]:
    wait_for_run_terminal(client, run_id, timeout=timeout)
    with client.stream("GET", f"/runs/{run_id}/events") as resp:
        assert resp.status_code == 200
        assert resp.headers.get("content-type", "").startswith("text/event-stream")
        body = "".join(resp.iter_text())
    return parse_sse_text(body)


def _node_available() -> bool:
    return shutil.which("node") is not None


# ===================================================================== Fixtures
@pytest.fixture
def isolated_studio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Fully isolate Studio evidence, reports, target profiles, llm.yaml, env keys & threads."""
    evidence_dir = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    targets_dir = tmp_path / "targets"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    targets_dir.mkdir(parents=True, exist_ok=True)

    real_targets_dir = REPO_ROOT / "configs" / "targets"
    for p in real_targets_dir.glob("*.yaml"):
        shutil.copy2(p, targets_dir / p.name)

    cfg_file = tmp_path / "llm.yaml"
    real_cfg = REPO_ROOT / "configs" / "llm.yaml"
    if real_cfg.exists():
        cfg_file.write_text(real_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(prov, "config_path", lambda: cfg_file)

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-e2e-secret-do-not-leak")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds-e2e-secret-do-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-e2e-secret-do-not-leak")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-e2e-secret-do-not-leak")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-e2e-secret-do-not-leak")

    orig_get_settings = config_mod.get_settings
    orig_get_settings.cache_clear()
    base_s = orig_get_settings()
    iso_s = base_s.model_copy(deep=True)
    iso_s.paths.evidence = str(evidence_dir)
    iso_s.paths.reports = str(reports_dir)
    iso_s.paths.targets = str(targets_dir)

    for mod in (config_mod, web_mod, runs_mod, profile_mod, render_mod, sarif_mod):
        if hasattr(mod, "get_settings"):
            monkeypatch.setattr(mod, "get_settings", lambda s=iso_s: s)

    client = TestClient(web_mod.app)
    try:
        yield client, tmp_path
    finally:
        cancel_map = getattr(web_mod, "_cancel_events", None)
        if isinstance(cancel_map, dict):
            for ev in list(cancel_map.values()):
                if hasattr(ev, "set"):
                    ev.set()
        for th in list(web_mod._jobs.values()):
            th.join(timeout=10)
        web_mod._jobs.clear()
        if isinstance(cancel_map, dict):
            cancel_map.clear()
        orig_get_settings.cache_clear()


@pytest.fixture
def temp_workspaces(tmp_path: Path) -> dict[str, Path]:
    """Two isolated sample project directories with distinct crypto defects."""
    ws_alpha = tmp_path / "ws_alpha"
    (ws_alpha / "src").mkdir(parents=True)
    (ws_alpha / "src" / "token_gen.py").write_text(
        "import hashlib\nimport random\n\n"
        "def issue_token(user: str) -> str:\n"
        "    nonce = random.randint(1000, 9999)\n"
        "    return hashlib.md5(f'{user}:{nonce}'.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    ws_beta = tmp_path / "ws_beta"
    (ws_beta / "src").mkdir(parents=True)
    (ws_beta / "src" / "cipher_box.py").write_text(
        "from Crypto.Cipher import AES\n\n"
        "STATIC_KEY = b'0123456789abcdef'\n\n"
        "def encrypt_block(pt: bytes) -> bytes:\n"
        "    return AES.new(STATIC_KEY, AES.MODE_ECB).encrypt(pt)\n",
        encoding="utf-8",
    )
    return {"alpha": ws_alpha, "beta": ws_beta}


# ===================================================================== TIER 1: Feature Coverage
class TestTier1PromptBarControls:
    """Tier 1: Prompt bar capsule controls on /, /runs/{id}, /scan, and /api/llm/state."""

    def test_home_prompt_bar_integrates_workspace_model_and_effort_controls(self, isolated_studio):
        client, _ = isolated_studio
        resp = client.get("/")
        assert resp.status_code == 200
        dom = parse_html(resp.text)

        form = dom.by_id("studio-composer-form")
        assert form is not None, "Home page must render #studio-composer-form"
        assert "composer-box" in form["classes"], "Composer form must carry .composer-box"

        bar_els = dom.find_all(cls="composer-bar", root=form)
        assert bar_els, "Composer must contain .composer-bar"
        bar = bar_els[0]

        target_sel = dom.by_id("composer-target")
        assert target_sel is not None and target_sel["tag"] == "select"
        assert dom.has_ancestor(target_sel, bar), "#composer-target must live inside .composer-bar"

        model_btns = dom.find_all(attr="data-open-model-picker", root=bar)
        assert model_btns, "Model picker pill [data-open-model-picker] must be inside .composer-bar"
        assert dom.find_all(attr="data-active-model-label", root=model_btns[0])

        effort_sel = dom.by_id("composer-effort")
        assert effort_sel is not None and effort_sel["tag"] == "select", (
            "Prompt bar on / must integrate inline #composer-effort <select>"
        )
        assert dom.has_ancestor(effort_sel, bar), "#composer-effort must live directly inside .composer-bar"

        assert dom.by_id("composer-submit-btn") is not None
        assert dom.by_id("composer-plan-btn") is not None
        assert dom.find_all(attr="data-open-folder-modal"), "Folder browse trigger must exist on /"

    def test_run_studio_prompt_bar_integrates_workspace_effort_stop_and_dock(self, isolated_studio):
        client, _ = isolated_studio
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        assert start.status_code == 200, start.text
        run_id = start.json()["run_id"]
        wait_for_run_terminal(client, run_id)

        resp = client.get(f"/runs/{run_id}")
        assert resp.status_code == 200
        dom = parse_html(resp.text)

        form = dom.by_id("studio-composer-form")
        assert form is not None
        assert form["attrs"].get("data-run-id") == run_id
        assert form["attrs"].get("data-target-id") == "productsim-flawed"
        bar = dom.find_all(cls="composer-bar", root=form)[0]

        target_sel = dom.by_id("composer-target")
        assert target_sel is not None and target_sel["tag"] == "select", (
            "Run Studio /runs/{id} prompt bar must integrate workspace switcher #composer-target"
        )
        assert dom.has_ancestor(target_sel, bar)

        effort_sel = dom.by_id("composer-effort")
        assert effort_sel is not None and effort_sel["tag"] == "select", (
            "Run Studio /runs/{id} prompt bar must integrate inline #composer-effort <select>"
        )
        assert dom.has_ancestor(effort_sel, bar)

        assert dom.find_all(attr="data-open-model-picker", root=bar)
        assert dom.by_id("composer-submit-btn") is not None
        assert dom.by_id("composer-stop-btn") is not None, (
            "Run Studio prompt bar must provide #composer-stop-btn for cooperative scan cancellation"
        )
        assert dom.by_id("composer-compact-btn") is not None
        assert dom.find_all(cls="composer-dock"), "Run Studio must render .composer-dock"
        assert dom.by_id("composer-ctx-ring") is not None, (
            "Run Studio telemetry dock must render #composer-ctx-ring SVG context meter"
        )

    def test_scan_form_exposes_model_and_effort_selectors(self, isolated_studio):
        client, _ = isolated_studio
        resp = client.get("/scan?target=productsim-flawed")
        assert resp.status_code == 200
        dom = parse_html(resp.text)

        conn_sels = dom.find_all(tag="select", attr="name", attr_val="connection")
        model_sels = dom.find_all(tag="select", attr="name", attr_val="model")
        effort_sels = dom.find_all(tag="select", attr="name", attr_val="effort")
        assert conn_sels, "/scan must render <select name='connection'>"
        assert model_sels, "/scan must expose <select name='model'>"
        assert effort_sels, "/scan must expose <select name='effort'>"

    def test_model_modal_effort_selector_supports_xhigh_and_capitalized_options(self, isolated_studio):
        client, _ = isolated_studio
        resp = client.get("/")
        assert resp.status_code == 200
        dom = parse_html(resp.text)

        modal = dom.by_id("model-modal")
        assert modal is not None
        effort_sel = dom.by_id("model-picker-effort")
        assert effort_sel is not None and effort_sel["tag"] == "select"
        options = dom.find_all(tag="option", root=effort_sel)
        vals = [o["attrs"].get("value", "") for o in options]
        labels = [dom.text_of(o) for o in options]

        assert "xhigh" in vals, "#model-picker-effort must include 'xhigh'"
        assert {"low", "medium", "high"}.issubset(set(vals))
        for lbl in labels:
            assert lbl and lbl[0].isupper(), f"Effort option label must be capitalized: {lbl!r}"

    def test_api_llm_state_exposes_model_aware_efforts_and_metadata(self, isolated_studio):
        client, _ = isolated_studio
        resp = client.get("/api/llm/state")
        assert resp.status_code == 200
        data = resp.json()
        assert {"default", "connections", "providers"}.issubset(data.keys())
        assert {"connection", "model", "effort"}.issubset(data["default"].keys())

        allowed = {"off", "low", "medium", "high", "xhigh", "max"}
        by_conn = {c["name"]: c for c in data["connections"]}
        assert {"claude-account", "gpt-account", "gemini-account"}.issubset(by_conn.keys())

        for conn in data["connections"]:
            for m in conn["models"]:
                assert "id" in m and "efforts" in m
                assert "label" in m, f"Contract #1 requires 'label' on model {m['id']}"
                assert "thinking" in m, f"Contract #1 requires 'thinking' on model {m['id']}"
                assert isinstance(m["efforts"], list)
                assert set(m["efforts"]).issubset(allowed)

        claude_models = {m["id"]: m for m in by_conn["claude-account"]["models"]}
        assert "xhigh" in claude_models["sonnet"]["efforts"] and "max" in claude_models["sonnet"]["efforts"]
        assert "max" in claude_models["claude-opus-4-6"]["efforts"]
        assert "xhigh" not in claude_models["claude-opus-4-6"]["efforts"]
        assert set(claude_models["claude-haiku-4-5"]["efforts"]).issubset({"off"})

        gpt_models = {m["id"]: m for m in by_conn["gpt-account"]["models"]}
        assert "xhigh" in gpt_models["gpt-5.3-codex"]["efforts"]
        assert "max" not in gpt_models["gpt-5.3-codex"]["efforts"]
        assert set(gpt_models["gpt-4.1"]["efforts"]).issubset({"off"})

        gem_models = {m["id"]: m for m in by_conn["gemini-account"]["models"]}
        assert {"low", "medium", "high"}.issubset(set(gem_models["gemini-2.5-pro"]["efforts"]))
        assert "xhigh" not in gem_models["gemini-2.5-pro"]["efforts"]

    def test_composer_js_wires_effort_stop_and_workspace_switch_contracts(self, isolated_studio):
        client, _ = isolated_studio
        js_resp = client.get("/static/studio.js")
        assert js_resp.status_code == 200
        js = js_resp.text
        assert "#composer-effort" in js, "studio.js must wire #composer-effort"
        assert "#composer-stop-btn" in js, "studio.js must wire #composer-stop-btn"
        assert "/cancel" in js, "studio.js must invoke POST /api/runs/{id}/cancel on Stop"
        assert "effort" in js and "StudioState" in js


class TestTier1EffortModelWorkspacePropagation:
    """Tier 1: End-to-end propagation of effort, model, and workspace across API & backends."""

    def test_api_llm_use_persists_connection_model_and_effort(self, isolated_studio):
        client, tmp_path = isolated_studio
        res = client.post(
            "/api/llm/use",
            json={"connection": "gpt-account", "model": "gpt-5.3-codex", "effort": "xhigh"},
        )
        assert res.status_code == 200, res.text
        assert res.json()["default"] == {
            "connection": "gpt-account",
            "model": "gpt-5.3-codex",
            "effort": "xhigh",
        }
        state = client.get("/api/llm/state").json()
        assert state["default"] == {
            "connection": "gpt-account",
            "model": "gpt-5.3-codex",
            "effort": "xhigh",
        }
        assert "xhigh" in (tmp_path / "llm.yaml").read_text(encoding="utf-8")

    def test_anthropic_backend_receives_effort_from_runs_start_and_emits_metadata(self, isolated_studio, monkeypatch):
        client, tmp_path = isolated_studio

        def script(n: int, kw: dict[str, Any]) -> BetaMessage:
            return _beta_msg(
                [
                    _beta_thinking("Checking PRNG flaws."),
                    _beta_tu(1, "submit_report", {"summary": "Anthropic xhigh done", "verdict_recommendation": "PASS"}),
                ],
                model="claude-opus-5-5",
            )

        fake_client = FakeAnthropicClient(script)
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: fake_client)

        start = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-5-5",
                "effort": "xhigh",
                "no_dynamic": True,
                "task": "Verify RNG quality at xhigh effort",
            },
        )
        assert start.status_code == 200, start.text
        run_id = start.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)

        assert state["manifest"]["status"] == "done"
        assert len(fake_client.calls) >= 1
        assert fake_client.calls[0].get("output_config") == {"effort": "xhigh"}

        usage = state["manifest"].get("usage") or {}
        opts = state["manifest"].get("options") or {}
        assert usage.get("effort") == "xhigh" or opts.get("effort") == "xhigh" or (opts.get("llm") or {}).get("effort") == "xhigh"

        frames = consume_sse_events(client, run_id)
        user_prompts = [f["data"] for f in frames if isinstance(f["data"], dict) and f["data"].get("stage") == "user_prompt"]
        assert user_prompts, "user_prompt SSE event must be emitted"
        assert user_prompts[0].get("effort") == "xhigh", f"user_prompt SSE missing effort: {user_prompts[0]}"
        assert user_prompts[0].get("target") == "productsim-flawed", f"user_prompt SSE missing target: {user_prompts[0]}"

    def test_openai_compat_backend_receives_reasoning_effort_for_custom_openrouter_model(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        conn_res = client.post(
            "/api/llm/connect",
            json={
                "name": "or-custom",
                "provider": "openrouter",
                "model": "anthropic/claude-3.7-sonnet",
                "api_key_env": "OPENROUTER_API_KEY",
            },
        )
        assert conn_res.status_code == 200, conn_res.text

        captured_payloads: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            payload = json.loads(request.content.decode("utf-8"))
            captured_payloads.append(payload)
            body = _openai_sse(
                {
                    "id": "or_1",
                    "model": "anthropic/claude-3.7-sonnet",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_or_1",
                                        "function": {
                                            "name": "submit_report",
                                            "arguments": json.dumps({"summary": "OpenRouter OK", "verdict_recommendation": "PASS"}),
                                        },
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                },
                {"id": "or_1", "model": "anthropic/claude-3.7-sonnet", "choices": [], "usage": {"prompt_tokens": 300, "completion_tokens": 50}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        real_httpx_client = httpx.Client
        monkeypatch.setattr(
            openai_compat.httpx,
            "Client",
            lambda **kw: real_httpx_client(transport=httpx.MockTransport(handler)),
        )

        start = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "or-custom",
                "model": "anthropic/claude-3.7-sonnet",
                "effort": "medium",
                "no_dynamic": True,
                "task": "Audit via custom OpenRouter model",
            },
        )
        assert start.status_code == 200, start.text
        run_id = start.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)

        assert state["manifest"]["status"] == "done"
        assert len(captured_payloads) >= 1
        assert captured_payloads[0].get("model") == "anthropic/claude-3.7-sonnet"
        assert captured_payloads[0].get("reasoning_effort") == "medium", (
            "Custom OpenRouter model (info is None) must forward explicit reasoning_effort='medium'"
        )

    def test_cli_account_runner_propagates_effort_flags_across_claude_and_codex(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        captured_cmds: list[list[str]] = []

        class FakePopen:
            def __init__(self, cmd, cwd=None, env=None, stdin=None, stdout=None, stderr=None, text=True, bufsize=1):
                captured_cmds.append(list(cmd))
                if "--mcp-config" in cmd:
                    cfg = json.loads(Path(cmd[cmd.index("--mcp-config") + 1]).read_text(encoding="utf-8"))
                    args = cfg["mcpServers"]["t3agent"]["args"]
                    out_line = json.dumps({"type": "result", "is_error": False, "num_turns": 1, "usage": {"input_tokens": 100, "output_tokens": 20}}) + "\n"
                else:
                    raw_args_item = [x for x in cmd if x.startswith("mcp_servers.t3agent.args=")][0]
                    args = json.loads(raw_args_item.split("=", 1)[1])
                    out_line = json.dumps({"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 20}}) + "\n"

                run_dir = Path(args[args.index("--run-dir") + 1])
                run_id = args[args.index("--run-id") + 1]
                target = args[args.index("--target") + 1]
                prof = get_target(target)
                ctx = runs_mod.RunContext(target, "agent", policy=web_mod.resolve_policy(prof, "constrained"), run_id=run_id)
                ctx.dir = run_dir
                srv = HarnessMCPServer(ctx, prof, mode="agent", options={"no_dynamic": True})
                srv.coverage_advisor.enabled = False
                srv._handle_tool_call("submit_report", {"summary": "CLI ok", "verdict_recommendation": "PASS"})
                self.stdin = io.StringIO()
                self.stdout = io.StringIO(out_line)
                self.stderr = io.StringIO("")

            def wait(self, timeout=None):
                return 0

        monkeypatch.setattr(prov, "_check_cli_account", lambda c: (True, "mocked cli ok"))
        monkeypatch.setattr(cli_account.subprocess, "Popen", FakePopen)

        r1 = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "agent", "connection": "claude-account", "model": "sonnet", "effort": "xhigh", "no_dynamic": True},
        )
        assert r1.status_code == 200
        wait_for_run_terminal(client, r1.json()["run_id"])

        r2 = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "agent", "connection": "gpt-account", "model": "gpt-5.3-codex", "effort": "xhigh", "no_dynamic": True},
        )
        assert r2.status_code == 200
        wait_for_run_terminal(client, r2.json()["run_id"])

        assert len(captured_cmds) == 2
        claude_cmd, codex_cmd = captured_cmds
        assert "--effort" in claude_cmd and claude_cmd[claude_cmd.index("--effort") + 1] == "xhigh"
        assert any('model_reasoning_effort="xhigh"' in arg for arg in codex_cmd)

    def test_scan_post_propagates_model_and_effort_and_redirects(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        fake_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Scan form OK", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: fake_client)

        resp = client.post(
            "/scan",
            data={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-5-5",
                "effort": "xhigh",
                "policy": "constrained",
                "context_profile": "balanced",
                "task": "Scan via /scan form",
                "no_dynamic": "true",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        loc = resp.headers["location"]
        assert loc.startswith("/runs/")
        run_id = loc.split("/runs/")[-1]
        state = wait_for_run_terminal(client, run_id)

        assert state["manifest"]["status"] == "done"
        assert fake_client.calls[0].get("output_config") == {"effort": "xhigh"}

    def test_continue_route_switches_model_and_effort_immediately(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        client.post(
            "/api/llm/connect",
            json={"name": "oai-e2e", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"},
        )

        anth_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Turn 1 OK", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth_client)

        r1 = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-5-5",
                "effort": "low",
                "no_dynamic": True,
                "task": "Turn 1 baseline",
            },
        )
        assert r1.status_code == 200
        run1 = r1.json()["run_id"]
        wait_for_run_terminal(client, run1)
        assert anth_client.calls[0].get("output_config") == {"effort": "low"}

        oai_payloads: list[dict[str, Any]] = []

        def oai_handler(req: httpx.Request) -> httpx.Response:
            oai_payloads.append(json.loads(req.content.decode("utf-8")))
            body = _openai_sse(
                {
                    "id": "o1",
                    "model": "gpt-5",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_o1",
                                        "function": {
                                            "name": "submit_report",
                                            "arguments": json.dumps({"summary": "Turn 2 switched", "verdict_recommendation": "PASS"}),
                                        },
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                },
                {"id": "o1", "model": "gpt-5", "choices": [], "usage": {"prompt_tokens": 200, "completion_tokens": 40}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        real_httpx_client = httpx.Client
        monkeypatch.setattr(
            openai_compat.httpx,
            "Client",
            lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)),
        )

        r2 = client.post(
            f"/api/runs/{run1}/continue",
            json={
                "connection": "oai-e2e",
                "model": "gpt-5",
                "effort": "high",
                "task": "Turn 2 verify with GPT-5 high effort",
                "no_dynamic": True,
            },
        )
        assert r2.status_code == 200, r2.text
        run2 = r2.json()["run_id"]
        wait_for_run_terminal(client, run2)

        assert len(oai_payloads) >= 1
        assert oai_payloads[0]["model"] == "gpt-5"
        assert oai_payloads[0].get("reasoning_effort") == "high"


class TestTier1LiveScanExecutionAndCancellation:
    """Tier 1: Live scan SSE trajectory, cancellation API, remediation enrichment, and Inspector UI."""

    def test_cancel_running_scan_emits_cancelled_sse_and_stops_cleanly(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        entered = threading.Event()
        release = threading.Event()

        def blocking_script(n: int, kw: dict[str, Any]) -> BetaMessage:
            entered.set()
            release.wait(timeout=10.0)
            return _beta_msg([_beta_tu(n, "submit_report", {"summary": "Late", "verdict_recommendation": "PASS"})])

        monkeypatch.setattr(
            anthropic_backend,
            "build_client",
            lambda conn, fallback_middleware=None: FakeAnthropicClient(blocking_script),
        )

        start = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-5-5",
                "effort": "medium",
                "no_dynamic": True,
                "task": "Long audit to cancel",
            },
        )
        assert start.status_code == 200
        run_id = start.json()["run_id"]
        assert entered.wait(timeout=5.0), "Background agent thread did not reach LLM call"

        cancel = client.post(f"/api/runs/{run_id}/cancel", json={})
        assert cancel.status_code == 200, f"/cancel endpoint missing or failed: {cancel.status_code} {cancel.text}"
        cdata = cancel.json()
        assert cdata["ok"] is True
        assert cdata["run_id"] == run_id
        assert cdata["cancelled"] is True

        release.set()
        state = wait_for_run_terminal(client, run_id, timeout=10.0)
        assert state["manifest"]["status"] != "running"

        frames = consume_sse_events(client, run_id)
        stages = [f["data"].get("stage") for f in frames if isinstance(f["data"], dict)]
        assert "cancelled" in stages, f"Expected 'cancelled' SSE frame, got stages={stages}"
        assert frames[-1]["event"] == "done"

    def test_sse_stream_emits_user_prompt_step_finding_and_done(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        # 1. Pipeline SSE stream emits user_prompt, step, tool, and done
        start = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "pipeline",
                "effort": "high",
                "no_dynamic": True,
                "task": "Run deterministic static audit",
            },
        )
        assert start.status_code == 200
        run_id = start.json()["run_id"]

        frames = consume_sse_events(client, run_id)
        stages = [f["data"].get("stage") for f in frames if isinstance(f["data"], dict)]
        assert "user_prompt" in stages
        assert "step" in stages
        assert "done" in stages
        assert frames[-1]["event"] == "done" and frames[-1]["data"] == {}

        # 2. Agent SSE stream emits finding when record_finding is invoked
        def script(n: int, kw: dict[str, Any]) -> BetaMessage:
            if n == 1:
                return _beta_msg([_beta_tu(1, "run_static_scan", {"target_id": "productsim-flawed"})])
            if n == 2:
                ev_id = None
                for blk in kw["messages"][-1]["content"]:
                    if isinstance(blk, dict) and blk.get("type") == "tool_result":
                        m_ev = re.search(r'"evidence_id"\s*:\s*"([^"]+)"', str(blk["content"]))
                        if m_ev:
                            ev_id = m_ev.group(1)
                assert ev_id is not None
                return _beta_msg([
                    _beta_tu(2, "record_finding", {
                        "weakness": "weak_prng",
                        "title": "Weak PRNG in SSE test",
                        "description": "random module used",
                        "evidence_ids": [ev_id],
                        "file": "lab/productsim/flawed_impl.py",
                        "line": 10,
                        "confidence": "high",
                    })
                ])
            return _beta_msg([_beta_tu(3, "submit_report", {"summary": "Done", "verdict_recommendation": "FAIL"})])

        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: FakeAnthropicClient(script))
        a_start = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-5-5",
                "effort": "high",
                "no_dynamic": True,
                "task": "Record finding via SSE",
            },
        )
        assert a_start.status_code == 200
        a_frames = consume_sse_events(client, a_start.json()["run_id"])
        a_stages = [f["data"].get("stage") for f in a_frames if isinstance(f["data"], dict)]
        assert "finding" in a_stages
        assert a_frames[-1]["event"] == "done" and a_frames[-1]["data"] == {}

    def test_run_state_enriches_remediation_detail_and_steps(self, isolated_studio):
        client, _ = isolated_studio
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        assert start.status_code == 200
        run_id = start.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)

        assert "steps" in state and isinstance(state["steps"], dict), (
            "Contract #4 requires top-level 'steps' in /api/runs/{id}/state"
        )
        for req_step in ("scope", "inventory", "requirement_plan", "static", "dynamic", "evidence_fusion", "release_gate"):
            assert req_step in state["steps"], f"Missing step {req_step!r} in state['steps']"
        assert state["steps"]["static"] == "PASS"
        assert state["steps"]["evidence_fusion"] == "PASS"

        rems = knowledge.remediations()
        enriched_count = 0
        for f in state["findings"]:
            assert "remediation_detail" in f, "Contract #4 requires 'remediation_detail' on state findings"
            rid = (f.get("remediation") or {}).get("remediation_id")
            if rid and rid in rems:
                detail = f["remediation_detail"]
                assert isinstance(detail, dict)
                assert detail.get("title") == rems[rid].get("title")
                assert detail.get("fix") == rems[rid].get("fix")
                assert "retest" in detail and isinstance(detail["retest"], list)
                assert detail.get("retest") == rems[rid].get("retest")
                enriched_count += 1
        assert enriched_count > 0

    def test_run_html_and_js_provide_stepper_running_status_disclosure_summary_and_filters(self, isolated_studio):
        client, _ = isolated_studio
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = start.json()["run_id"]
        wait_for_run_terminal(client, run_id)

        html_text = client.get(f"/runs/{run_id}").text
        dom = parse_html(html_text)
        assert dom.by_id("evidence-drawer") is not None

        findings_panel = dom.find_all(attr="data-panel", attr_val="findings")
        assert findings_panel, "Findings inspector tab panel must exist"
        fp = findings_panel[0]

        # Must expose search + origin/grounding filters alongside severity filters
        search_inputs = dom.find_all(tag="input", root=fp)
        assert search_inputs, "Findings inspector panel must provide a live text search input"
        has_origin_or_grounding = (
            bool(dom.find_all(attr="data-origin-filter", root=fp))
            or bool(dom.find_all(attr="data-grounding-filter", root=fp))
            or len(dom.find_all(tag="select", root=fp)) >= 1
        )
        assert has_origin_or_grounding, "Findings inspector must expose origin/grounding filters"

        # Stepper & RunningStatus in run.html or studio.js
        js_text = client.get("/static/studio.js").text
        combined = html_text + "\n" + js_text
        assert "RunningStatus" in combined or "running-status" in combined or "elapsed" in combined.lower(), (
            "Redesigned live scan UI must include RunningStatus / elapsed timer"
        )
        assert "phase-stepper" in combined or "scan-stepper" in combined or "stepper" in combined.lower(), (
            "Redesigned live scan UI must include Scan Phase Stepper"
        )
        assert "disclosure" in combined.lower(), "Trajectory must use collapsible DisclosureRow pattern"
        assert ("IN" in js_text and "OUT" in js_text), "ToolRow expansion must render IN/OUT cards"
        assert "Show all" in js_text or "findings-summary" in combined.lower(), (
            "In-stream 4-row Findings Summary Card with 'Show all' toggle must exist"
        )

    def test_run_html_renders_actionable_remediation_steps(self, isolated_studio):
        client, _ = isolated_studio
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = start.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)

        # Grab an expected fix snippet from knowledge.remediations() for a finding on this run
        rems = knowledge.remediations()
        expected_fixes = []
        for f in state["findings"]:
            rid = (f.get("remediation") or {}).get("remediation_id")
            if rid and rid in rems and rems[rid].get("fix"):
                expected_fixes.append(rems[rid]["fix"].strip().splitlines()[0][:40])
        assert expected_fixes

        html_text = client.get(f"/runs/{run_id}").text
        assert any(snip in html_text for snip in expected_fixes), (
            "Rendered /runs/{id} Findings Inspector must include full remediation fix steps from knowledge.remediations()"
        )

    def test_studio_js_handles_finding_sse_and_incremental_state_refresh(self, isolated_studio):
        client, _ = isolated_studio
        js_text = client.get("/static/studio.js").text
        assert re.search(r"""["']finding["']""", js_text), "studio.js must have a dedicated handler for 'finding' SSE events"
        assert re.search(r"/api/runs/.*state", js_text), (
            "studio.js must perform incremental GET /api/runs/{id}/state refresh during live SSE scans"
        )


class TestTier1StandardsAndContinuity:
    """Tier 1: Zero emojis, capitalization, WCAG AA contrast, focus rings, JS syntax & continuity."""

    def test_zero_emojis_across_all_web_source_files(self):
        checked = 0
        for ext in ("*.py", "*.html", "*.js", "*.css"):
            for path in sorted(WEB_DIR.rglob(ext)):
                checked += 1
                text = path.read_text(encoding="utf-8")
                m = EMOJI_RE.search(text)
                assert not m, f"Emoji character {m.group(0)!r} found in {path.relative_to(REPO_ROOT)}"
        assert checked >= 10

    def test_initial_letter_capitalization_across_templates_and_options(self, isolated_studio):
        client, _ = isolated_studio
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = start.json()["run_id"]
        wait_for_run_terminal(client, run_id)

        violations: list[str] = []
        for route in ("/", "/scan", "/scan?target=productsim-flawed", "/lab", "/policy", f"/runs/{run_id}"):
            resp = client.get(route)
            assert resp.status_code == 200
            dom = parse_html(resp.text)

            # Check <option> labels (except target IDs / model IDs whose value == label)
            for opt in dom.find_all(tag="option"):
                val = opt["attrs"].get("value", "")
                label = dom.text_of(opt)
                if not label or label == val or label.startswith(val + " "):
                    continue
                first_alpha = next((ch for ch in label if ch.isalpha()), None)
                if first_alpha and first_alpha.islower():
                    violations.append(f"{route} <option value={val!r}> label {label!r} starts lowercase")

            # Check <button> text labels (excluding slash chips like /compact or single-token ids)
            for btn in dom.find_all(tag="button"):
                label = dom.text_of(btn)
                if not label or label.startswith(("/", "+", "⌘")) or "chip" in btn["classes"]:
                    continue
                if btn["attrs"].get("data-open-model-picker") is not None:
                    continue
                if btn["attrs"].get("data-evidence-seq") is not None:
                    continue
                first_alpha = next((ch for ch in label if ch.isalpha()), None)
                if first_alpha and first_alpha.islower():
                    violations.append(f"{route} <button> label {label!r} starts lowercase")

        assert not violations, "Capitalization violations found:\n" + "\n".join(violations)

    def test_wcag_aa_contrast_in_both_dark_and_light_themes(self, isolated_studio):
        client, _ = isolated_studio
        css_text = client.get("/static/studio.css").text
        themes = parse_css_theme_vars(css_text)

        surfaces = ("--bg", "--surface-1", "--surface-2", "--surface-3", "--composer-bg")
        for mode in ("dark", "light"):
            tv = themes[mode]
            fg_subtle = tv.get("--fg-subtle")
            assert fg_subtle, f"Missing --fg-subtle in {mode} theme"
            for surf_key in surfaces:
                surf = tv.get(surf_key)
                assert surf, f"Missing {surf_key} in {mode} theme"
                ratio = wcag_contrast_ratio(fg_subtle, surf)
                assert ratio >= 4.5, (
                    f"WCAG AA failure in {mode} theme: --fg-subtle ({fg_subtle}) on {surf_key} ({surf}) = {ratio:.2f}:1 < 4.5:1"
                )

            accent = tv.get("--accent")
            accent_fg = tv.get("--accent-fg", "#ffffff")
            assert accent, f"Missing --accent in {mode} theme"
            acc_ratio = wcag_contrast_ratio(accent_fg, accent)
            assert acc_ratio >= 4.5, (
                f"WCAG AA failure in {mode} theme: {accent_fg} on --accent ({accent}) = {acc_ratio:.2f}:1 < 4.5:1"
            )

    def test_focus_rings_and_ui_font_weights(self, isolated_studio):
        client, _ = isolated_studio
        css_text = client.get("/static/studio.css").text

        assert re.search(r":focus-visible\s*\{[^}]*2px", css_text, flags=re.DOTALL), (
            "studio.css must define 2px :focus-visible outline"
        )
        assert re.search(r"\.modal-search:focus-within\s*\{[^}]*2px", css_text, flags=re.DOTALL), (
            "studio.css must define 2px focus ring on .modal-search:focus-within"
        )
        assert re.search(r"\.composer-box:focus-within\s*\{[^}]*2px", css_text, flags=re.DOTALL), (
            "studio.css must define visible 2px focus ring on .composer-box:focus-within"
        )

        # Verify UI control/label font-weights are <= 500 (excluding pure h1/h2/h3 headings)
        heavy_ui: list[str] = []
        for m in re.finditer(r"([^{}]+)\{([^{}]+)\}", css_text, flags=re.DOTALL):
            sel = " ".join(m.group(1).split())
            body = m.group(2)
            if re.search(r"\bh[1-6]\b", sel) and not any(
                k in sel for k in (".btn", ".pill", ".badge", ".tab", ".nav", ".chip", ".tag", ".gate")
            ):
                continue
            for wm in re.finditer(r"font-weight\s*:\s*(\d+)", body):
                val = int(wm.group(1))
                if val > 500:
                    heavy_ui.append(f"{sel}: font-weight {val}")

        for p in sorted(TEMPLATES_DIR.glob("*.html")):
            txt = p.read_text(encoding="utf-8")
            for sm in re.finditer(r'style="([^"]*font-weight\s*:\s*(\d+)[^"]*)"', txt):
                if int(sm.group(2)) > 500:
                    heavy_ui.append(f"{p.name} inline style: {sm.group(1)}")

        assert not heavy_ui, "UI font-weight > 500 violations:\n" + "\n".join(heavy_ui)

    def test_studio_js_passes_node_es6_syntax_check(self):
        if not _node_available():
            pytest.skip("node binary not available")
        js_path = STATIC_DIR / "studio.js"
        res = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True)
        assert res.returncode == 0, f"node --check failed:\n{res.stderr}"

    def test_studio_continuity_routes_theme_toggle_and_context_controls(self, isolated_studio):
        client, _ = isolated_studio
        for path in ("/", "/scan", "/lab", "/policy", "/targets/productsim-flawed", "/api/workspaces"):
            r = client.get(path)
            assert r.status_code == 200, f"Continuity route {path} returned {r.status_code}"

        home = client.get("/")
        assert 'data-theme="light"' in home.text
        client.cookies.set("ca_theme", "dark")
        assert 'data-theme="dark"' in client.get("/").text
        client.cookies.clear()
        dom = parse_html(home.text)
        assert dom.by_id("theme-toggle") is not None
        ctx_sel = dom.by_id("composer-context")
        assert ctx_sel is not None
        ctx_vals = {o["attrs"].get("value") for o in dom.find_all(tag="option", root=ctx_sel)}
        assert {"balanced", "aggressive", "verbatim"}.issubset(ctx_vals)

        js = client.get("/static/studio.js").text
        assert "t3_theme" in js and "initTheme" in js


# ===================================================================== TIER 2: Boundary & Corner Cases
class TestTier2EffortBoundaries:
    """Tier 2: Effort clamping, 'off' handling, fixed models, custom OpenRouter models & errors."""

    def test_unsupported_xhigh_on_claude_opus_4_6_clamps_cleanly(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        res = client.post(
            "/api/llm/use",
            json={"connection": "anthropic", "model": "claude-opus-4-6", "effort": "xhigh"},
        )
        assert res.status_code == 200
        clamped = res.json()["default"]["effort"]
        assert clamped in ("max", "high"), f"Expected xhigh clamped to max/high on claude-opus-4-6, got {clamped!r}"

        fake_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Clamped", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: fake_client)

        r = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-4-6",
                "effort": "xhigh",
                "no_dynamic": True,
            },
        )
        assert r.status_code == 200
        wait_for_run_terminal(client, r.json()["run_id"])
        assert fake_client.calls[0]["output_config"]["effort"] in ("max", "high")

    def test_fixed_model_claude_haiku_4_5_omits_output_config_effort(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        fake_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Haiku", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: fake_client)

        r = client.post(
            "/api/runs/start",
            json={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-haiku-4-5",
                "effort": "high",
                "no_dynamic": True,
            },
        )
        assert r.status_code == 200
        wait_for_run_terminal(client, r.json()["run_id"])
        assert "output_config" not in fake_client.calls[0], (
            "Fixed model claude-haiku-4-5 (efforts=()) must not send output_config.effort"
        )

    def test_effort_off_disables_effort_rather_than_promoting_to_high(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-boundary")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-oai-boundary")

        clamped = cat.clamp_effort("claude-opus-5-5", "off")
        assert clamped in (None, "off"), f"clamp_effort(..., 'off') must disable effort, not return {clamped!r}"

        anth = anthropic_backend.AnthropicBackend(
            prov.Connection("a", "anthropic"),
            "claude-opus-5-5",
            effort="off",
            client=FakeAnthropicClient(lambda n, kw: _beta_msg([])),
        )
        req = anth.request("sys", [], [{"role": "user", "content": "hi"}])
        assert "output_config" not in req, f"effort='off' must omit output_config, got {req.get('output_config')}"

        oai = openai_compat.OpenAICompatBackend(
            prov.Connection("o", "openai"),
            "gpt-5",
            effort="off",
            http_client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))),
        )
        payload = oai.request_payload("sys", [], [{"role": "user", "content": "hi"}])
        assert "reasoning_effort" not in payload, (
            f"effort='off' must omit reasoning_effort, got {payload.get('reasoning_effort')}"
        )

    def test_custom_openrouter_model_medium_vs_off(self, monkeypatch):
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-boundary")
        conn = prov.Connection("or", "openrouter", {"api_key_env": "OPENROUTER_API_KEY"})
        dummy_http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200)))

        be_med = openai_compat.OpenAICompatBackend(conn, "mistralai/mistral-large-custom", effort="medium", http_client=dummy_http)
        assert be_med.info is None
        p_med = be_med.request_payload("sys", [], [{"role": "user", "content": "hi"}])
        assert p_med.get("reasoning_effort") == "medium"

        be_off = openai_compat.OpenAICompatBackend(conn, "mistralai/mistral-large-custom", effort="off", http_client=dummy_http)
        p_off = be_off.request_payload("sys", [], [{"role": "user", "content": "hi"}])
        assert "reasoning_effort" not in p_off

    def test_api_llm_use_unknown_connection_returns_404(self, isolated_studio):
        client, tmp_path = isolated_studio
        before = (tmp_path / "llm.yaml").read_text(encoding="utf-8")
        res = client.post("/api/llm/use", json={"connection": "does-not-exist", "model": "x", "effort": "high"})
        assert res.status_code == 404
        assert (tmp_path / "llm.yaml").read_text(encoding="utf-8") == before


class TestTier2CancellationAndStateBoundaries:
    """Tier 2: Cancellation edge cases, non-mutating remediation enrichment & invalid run inputs."""

    def test_cancel_accepts_empty_body_without_json(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        entered = threading.Event()
        release = threading.Event()

        def blocking(n: int, kw: dict[str, Any]) -> BetaMessage:
            entered.set()
            release.wait(timeout=10.0)
            return _beta_msg([_beta_tu(n, "submit_report", {"summary": "Late", "verdict_recommendation": "PASS"})])

        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: FakeAnthropicClient(blocking))
        r = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "agent", "connection": "anthropic", "no_dynamic": True},
        )
        run_id = r.json()["run_id"]
        assert entered.wait(timeout=5.0)

        cancel = client.post(f"/api/runs/{run_id}/cancel")
        assert cancel.status_code == 200, cancel.text
        assert cancel.json()["cancelled"] is True
        release.set()
        wait_for_run_terminal(client, run_id)

    def test_cancel_is_idempotent_on_already_finished_run(self, isolated_studio):
        client, _ = isolated_studio
        r = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = r.json()["run_id"]
        wait_for_run_terminal(client, run_id)

        c1 = client.post(f"/api/runs/{run_id}/cancel", json={})
        assert c1.status_code == 200
        assert c1.json() == {"ok": True, "run_id": run_id, "cancelled": False}

        c2 = client.post(f"/api/runs/{run_id}/cancel", json={})
        assert c2.status_code == 200
        assert c2.json() == {"ok": True, "run_id": run_id, "cancelled": False}

    def test_cancel_unknown_run_returns_404(self, isolated_studio):
        client, _ = isolated_studio
        c = client.post("/api/runs/R-UNKNOWN-999999/cancel", json={})
        assert c.status_code == 404

    def test_remediation_enrichment_does_not_mutate_findings_json_on_disk(self, isolated_studio):
        client, tmp_path = isolated_studio
        r = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = r.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)
        assert any("remediation_detail" in f and f["remediation_detail"] for f in state["findings"])

        on_disk = json.loads((tmp_path / "evidence" / run_id / "findings.json").read_text(encoding="utf-8"))
        assert len(on_disk) == len(state["findings"])
        for raw_f in on_disk:
            assert "remediation_detail" not in raw_f, (
                "GET /api/runs/{id}/state enrichment must NOT mutate findings.json on disk"
            )

    def test_runs_start_invalid_target_or_mode_returns_400_or_404(self, isolated_studio):
        client, _ = isolated_studio
        assert client.post("/api/runs/start", json={"target": ""}).status_code == 400
        assert client.post("/api/runs/start", json={"target": "nonexistent-target-xyz"}).status_code == 404
        assert client.post("/api/runs/start", json={"target": "productsim-flawed", "mode": "bogus"}).status_code == 400


class TestTier2UIFilteringAndSecurityBoundaries:
    """Tier 2: Cross-tab filter regression, secret non-leakage, workspace error codes & CSS rules."""

    def test_cross_tab_severity_filter_regression_does_not_hide_other_tabs(self, isolated_studio):
        if not _node_available():
            pytest.skip("node binary not available")
        client, _ = isolated_studio
        js_text = client.get("/static/studio.js").text

        # Execute real studio.js against a lightweight Node DOM harness simulating run.html's 4 tabs
        harness = r"""
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync(process.argv[1], "utf8");

function makeClassList(initial = []) {
  const s = new Set(initial);
  return {
    add: (...a) => a.forEach(x => s.add(x)),
    remove: (...a) => a.forEach(x => s.delete(x)),
    toggle: (x, force) => (force === undefined ? (s.has(x) ? (s.delete(x), false) : (s.add(x), true)) : (force ? (s.add(x), true) : (s.delete(x), false))),
    contains: (x) => s.has(x),
  };
}

function makeEl(tag, { id = "", classes = [], dataset = {}, attrs = {}, textContent = "" } = {}) {
  const listeners = {};
  const el = {
    tagName: tag.toUpperCase(),
    id,
    classList: makeClassList(classes),
    dataset: { ...dataset },
    style: {},
    hidden: false,
    textContent,
    innerHTML: "",
    value: "",
    children: [],
    parentElement: null,
    addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
    dispatchEvent(evObj) {
      evObj.target = evObj.target || el;
      evObj.preventDefault = evObj.preventDefault || (() => {});
      for (const fn of (listeners[evObj.type] || [])) fn(evObj);
      if (typeof el["on" + evObj.type] === "function") el["on" + evObj.type](evObj);
    },
    click() { el.dispatchEvent({ type: "click", target: el }); },
    setAttribute(k, v) { attrs[k] = String(v); if (k === "id") el.id = String(v); },
    getAttribute(k) { return attrs[k] ?? null; },
    closest(sel) {
      let cur = el;
      while (cur) {
        if (matches(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    },
    querySelector(sel) { return el.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => {
        for (const ch of n.children) {
          if (matches(ch, sel)) out.push(ch);
          walk(ch);
        }
      };
      walk(el);
      return out;
    },
    appendChild(ch) { ch.parentElement = el; el.children.push(ch); return ch; },
  };
  return el;
}

function matchesSingle(el, part) {
  if (part.startsWith("#")) return el.id === part.slice(1);
  if (part.startsWith(".")) return el.classList.contains(part.slice(1));
  const am = part.match(/^\[([a-zA-Z0-9_-]+)(?:=["']?([^"'\]]+)["']?)?\]$/);
  if (am) {
    const k = am[1], v = am[2];
    const dk = k.startsWith("data-") ? k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase()) : null;
    const actual = dk && dk in el.dataset ? el.dataset[dk] : el.getAttribute(k);
    if (actual === null || actual === undefined) return false;
    return v === undefined ? true : String(actual) === v;
  }
  return el.tagName.toLowerCase() === part.toLowerCase();
}

function matches(el, sel) {
  for (const branch of sel.split(",").map(s => s.trim()).filter(Boolean)) {
    const parts = branch.split(/\s+/);
    if (parts.length === 1) {
      if (matchesSingle(el, parts[0])) return true;
    } else if (parts.length === 2) {
      if (matchesSingle(el, parts[1])) {
        let p = el.parentElement;
        while (p) { if (matchesSingle(p, parts[0])) return true; p = p.parentElement; }
      }
    }
  }
  return false;
}

const docEl = makeEl("html", { dataset: { theme: "dark", sidebar: "expanded" } });
const body = makeEl("body");
const runRoot = makeEl("div", { id: "run-studio-root", dataset: { runId: "R-TEST", status: "done" } });
const chipAll = makeEl("button", { classes: ["chip", "active"], dataset: { sevFilter: "all" } });
const chipCrit = makeEl("button", { classes: ["chip"], dataset: { sevFilter: "critical" } });

const findingsPanel = makeEl("div", { classes: ["tab-panel", "active"], dataset: { panel: "findings" } });
const fCrit = makeEl("article", { classes: ["finding-card"], dataset: { sev: "critical" } });
const fLow = makeEl("article", { classes: ["finding-card"], dataset: { sev: "low" } });
findingsPanel.appendChild(chipAll);
findingsPanel.appendChild(chipCrit);
findingsPanel.appendChild(fCrit);
findingsPanel.appendChild(fLow);

const dynPanel = makeEl("div", { classes: ["tab-panel"], dataset: { panel: "dynamic" } });
const dynCard = makeEl("div", { classes: ["finding-card"] });
dynPanel.appendChild(dynCard);

const covPanel = makeEl("div", { classes: ["tab-panel"], dataset: { panel: "coverage" } });
const covCard = makeEl("div", { classes: ["finding-card"] });
covPanel.appendChild(covCard);

const evPanel = makeEl("div", { classes: ["tab-panel"], dataset: { panel: "evidence" } });
const evCard = makeEl("div", { classes: ["finding-card"] });
evPanel.appendChild(evCard);

runRoot.appendChild(findingsPanel);
runRoot.appendChild(dynPanel);
runRoot.appendChild(covPanel);
runRoot.appendChild(evPanel);
body.appendChild(runRoot);

const docListeners = {};
const document = {
  documentElement: docEl,
  body,
  querySelector: (s) => body.querySelector(s),
  querySelectorAll: (s) => body.querySelectorAll(s),
  addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
  createElement: (t) => makeEl(t),
};
const store = {};
const window = {
  location: { href: "http://localhost/runs/R-TEST" },
  addEventListener: () => {},
  matchMedia: () => ({ matches: false }),
};
const ctx = vm.createContext({
  window,
  document,
  console,
  setTimeout,
  clearTimeout,
  setInterval: () => 1,
  clearInterval: () => {},
  localStorage: { getItem: (k) => store[k] || null, setItem: (k, v) => { store[k] = String(v); } },
  sessionStorage: { getItem: () => null, setItem: () => {} },
  fetch: async () => ({ ok: true, json: async () => ({ default: { connection: "claude-account", model: "sonnet", effort: "high" }, connections: [], providers: [] }) }),
  EventSource: function () { return { addEventListener() {}, close() {} }; },
});
vm.runInContext(code, ctx);
for (const fn of (docListeners["DOMContentLoaded"] || [])) fn();
chipCrit.click();

const hidden = (el) => el.style.display === "none" || el.hidden === true || el.classList.contains("hidden");
console.log(JSON.stringify({
  fCritHidden: hidden(fCrit),
  fLowHidden: hidden(fLow),
  dynHidden: hidden(dynCard),
  covHidden: hidden(covCard),
  evHidden: hidden(evCard),
}));
"""
        proc = subprocess.run(
            ["node", "-e", harness, str(STATIC_DIR / "studio.js")],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert proc.returncode == 0, f"Node harness error:\n{proc.stderr}"
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        assert out["fCritHidden"] is False
        assert out["fLowHidden"] is True
        assert out["dynHidden"] is False, "Cross-tab regression: Dynamic tab .finding-card was hidden by Findings filter!"
        assert out["covHidden"] is False, "Cross-tab regression: SR/CR tab .finding-card was hidden by Findings filter!"
        assert out["evHidden"] is False, "Cross-tab regression: Context/Evidence tab .finding-card was hidden by Findings filter!"

    def test_secret_env_vars_never_leak_in_api_or_html(self, isolated_studio):
        client, _ = isolated_studio
        secrets = [
            "sk-ant-e2e-secret-do-not-leak",
            "sk-ds-e2e-secret-do-not-leak",
            "sk-oai-e2e-secret-do-not-leak",
            "gm-e2e-secret-do-not-leak",
            "sk-or-e2e-secret-do-not-leak",
        ]
        client.post(
            "/api/llm/connect",
            json={"name": "ds-sec", "provider": "deepseek", "model": "deepseek-reasoner", "api_key_env": "DEEPSEEK_API_KEY"},
        )
        for route in ("/api/llm/state", "/", "/scan", "/policy", "/lab"):
            txt = client.get(route).text
            for sec in secrets:
                assert sec not in txt, f"Secret leaked in {route}"

    def test_workspace_attach_and_delete_error_boundaries(self, isolated_studio, tmp_path):
        client, _ = isolated_studio
        assert client.post("/api/workspaces/attach", json={"path": ""}).status_code == 400
        assert client.post("/api/workspaces/attach", json={"path": str(tmp_path / "missing_dir")}).status_code == 404
        assert client.delete("/api/workspaces/productsim-flawed").status_code == 400
        assert client.delete("/api/workspaces/local-nonexistent-999").status_code == 404

    def test_unknown_run_routes_return_404(self, isolated_studio):
        client, _ = isolated_studio
        for path in (
            "/runs/R-NOPE-000",
            "/api/runs/R-NOPE-000/state",
            "/runs/R-NOPE-000/verify",
            "/api/runs/R-NOPE-000/sarif",
            "/api/runs/R-NOPE-000/evidence/E0001/json",
        ):
            assert client.get(path).status_code == 404, f"Expected 404 for {path}"

    def test_composer_capsule_radius_and_error_alert_present(self, isolated_studio):
        client, _ = isolated_studio
        css = client.get("/static/studio.css").text
        assert re.search(r"--radius-composer\s*:\s*28px", css) or re.search(
            r"\.composer-box\s*\{[^}]*border-radius\s*:\s*28px", css, flags=re.DOTALL
        ), "Redesigned composer capsule must use 28px border-radius"
        dom = parse_html(client.get("/").text)
        err = dom.by_id("composer-error")
        assert err is not None and err["attrs"].get("role") == "alert"


# ===================================================================== TIER 3: Cross-Feature Combinations
class TestTier3CrossFeatureCombinations:
    """Tier 3: Pairwise cross-feature integration across prompt bar, backend, SSE, and styling."""

    def test_multi_turn_workspace_model_effort_switching_routing(self, isolated_studio, temp_workspaces, monkeypatch):
        client, _ = isolated_studio
        a1 = client.post("/api/workspaces/attach", json={"path": str(temp_workspaces["alpha"]), "name": "alpha-ws"})
        a2 = client.post("/api/workspaces/attach", json={"path": str(temp_workspaces["beta"]), "name": "beta-ws"})
        assert a1.status_code == 200 and a2.status_code == 200
        tid_a = a1.json()["target_id"]
        tid_b = a2.json()["target_id"]

        client.post(
            "/api/llm/connect",
            json={"name": "oai-t3", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"},
        )

        # Turn 1 on ws_alpha with Anthropic effort=low
        anth_calls: list[dict[str, Any]] = []
        anth_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Alpha low", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth_client)

        t1 = client.post(
            "/api/runs/start",
            json={"target": tid_a, "mode": "agent", "connection": "anthropic", "model": "claude-opus-5-5", "effort": "low", "no_dynamic": True},
        )
        assert t1.status_code == 200
        run_a = t1.json()["run_id"]
        wait_for_run_terminal(client, run_a)
        anth_calls.extend(anth_client.calls)
        assert anth_calls[0]["output_config"] == {"effort": "low"}

        # Check /runs/{run_a} renders #composer-target with both workspaces & studio.js routes workspace change to /api/runs/start
        run_html = client.get(f"/runs/{run_a}").text
        dom = parse_html(run_html)
        target_sel = dom.by_id("composer-target")
        assert target_sel is not None
        opt_vals = {o["attrs"].get("value") for o in dom.find_all(tag="option", root=target_sel)}
        assert {tid_a, tid_b}.issubset(opt_vals)
        js = client.get("/static/studio.js").text
        assert "dataset.targetId" in js and "/api/runs/start" in js

        # Turn 2: same workspace continuation with OpenAI model + effort=high
        oai_payloads: list[dict[str, Any]] = []

        def oai_handler(req: httpx.Request) -> httpx.Response:
            oai_payloads.append(json.loads(req.content.decode("utf-8")))
            body = _openai_sse(
                {
                    "id": "t2",
                    "model": "gpt-5",
                    "choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c2", "function": {"name": "submit_report", "arguments": '{"summary":"Alpha gpt5","verdict_recommendation":"PASS"}'}}]}, "finish_reason": "tool_calls"}],
                },
                {"id": "t2", "model": "gpt-5", "choices": [], "usage": {"prompt_tokens": 150, "completion_tokens": 30}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        real_httpx_client = httpx.Client
        monkeypatch.setattr(
            openai_compat.httpx,
            "Client",
            lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)),
        )
        t2 = client.post(
            f"/api/runs/{run_a}/continue",
            json={"connection": "oai-t3", "model": "gpt-5", "effort": "high", "task": "Check MD5 usage", "no_dynamic": True},
        )
        assert t2.status_code == 200
        wait_for_run_terminal(client, t2.json()["run_id"])
        assert oai_payloads[0]["reasoning_effort"] == "high"

        # Turn 3: switch workspace to ws_beta via /api/runs/start with effort=xhigh
        anth_client2 = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Beta xhigh", "verdict_recommendation": "FAIL"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth_client2)
        t3 = client.post(
            "/api/runs/start",
            json={"target": tid_b, "mode": "agent", "connection": "anthropic", "model": "claude-opus-5-5", "effort": "xhigh", "no_dynamic": True, "task": "Inspect ECB cipher"},
        )
        assert t3.status_code == 200
        run_b = t3.json()["run_id"]
        st_b = wait_for_run_terminal(client, run_b)
        assert st_b["manifest"]["target_id"] == tid_b
        assert anth_client2.calls[0]["output_config"] == {"effort": "xhigh"}

    def test_scan_form_launch_with_model_effort_streams_sse_and_state(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        fake_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Scan SSE ok", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: fake_client)

        r = client.post(
            "/scan",
            data={
                "target": "productsim-flawed",
                "mode": "agent",
                "connection": "anthropic",
                "model": "claude-opus-4-6",
                "effort": "max",
                "task": "Scan via /scan max effort",
                "no_dynamic": "true",
            },
            follow_redirects=False,
        )
        assert r.status_code == 303
        run_id = r.headers["location"].split("/runs/")[-1]
        frames = consume_sse_events(client, run_id)
        ups = [f["data"] for f in frames if isinstance(f["data"], dict) and f["data"].get("stage") == "user_prompt"]
        assert ups and ups[0]["effort"] == "max" and ups[0]["model"] == "claude-opus-4-6"
        state = client.get(f"/api/runs/{run_id}/state").json()
        assert state["manifest"]["status"] == "done" and "steps" in state

    def test_live_cancel_pipeline_emits_cancelled_sse_and_clean_state(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        from t3agent.agent import pipeline as pipe_mod

        entered = threading.Event()
        release = threading.Event()
        real_fuse = pipe_mod.fuse

        def slow_fuse(ctx, raw, dyn):
            entered.set()
            release.wait(timeout=10.0)
            return real_fuse(ctx, raw, dyn)

        monkeypatch.setattr(pipe_mod, "fuse", slow_fuse)

        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = start.json()["run_id"]
        assert entered.wait(timeout=5.0)

        c = client.post(f"/api/runs/{run_id}/cancel", json={})
        assert c.status_code == 200 and c.json()["cancelled"] is True
        release.set()

        state = wait_for_run_terminal(client, run_id)
        assert state["manifest"]["status"] != "running"
        frames = consume_sse_events(client, run_id)
        assert any(isinstance(f["data"], dict) and f["data"].get("stage") == "cancelled" for f in frames)

    def test_context_optimization_combined_with_model_and_effort_override_on_continue(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        anth = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Turn 1", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth)

        r1 = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "agent", "connection": "anthropic", "model": "claude-opus-5-5", "effort": "low", "no_dynamic": True},
        )
        run1 = r1.json()["run_id"]
        wait_for_run_terminal(client, run1)

        anth2 = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "Compacted turn", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth2)

        r2 = client.post(
            f"/api/runs/{run1}/continue",
            json={
                "connection": "anthropic",
                "model": "claude-sonnet-5-5",
                "effort": "xhigh",
                "context_profile": "aggressive",
                "force_compact": True,
                "task": "Compact and escalate effort",
                "no_dynamic": True,
            },
        )
        assert r2.status_code == 200
        run2 = r2.json()["run_id"]
        st2 = wait_for_run_terminal(client, run2)
        assert st2["manifest"]["options"]["context_profile"] == "aggressive"
        assert anth2.calls[0]["model"] == "claude-sonnet-5-5"
        assert anth2.calls[0]["output_config"] == {"effort": "xhigh"}

    def test_visual_standards_sweep_across_all_rendered_pages(self, isolated_studio):
        client, _ = isolated_studio
        css_text = client.get("/static/studio.css").text
        themes = parse_css_theme_vars(css_text)
        assert wcag_contrast_ratio(themes["dark"]["--fg-subtle"], themes["dark"]["--surface-3"]) >= 4.5
        assert wcag_contrast_ratio(themes["light"]["--fg-subtle"], themes["light"]["--surface-3"]) >= 4.5
        assert re.search(r"\.modal-search:focus-within\s*\{[^}]*2px", css_text, flags=re.DOTALL)

        for route in ("/", "/scan", "/lab", "/policy", "/targets/productsim-flawed"):
            html_text = client.get(route).text
            assert not EMOJI_RE.search(html_text), f"Emoji found on rendered {route}"
            assert 'data-theme="light"' in html_text
            assert 'id="theme-toggle"' in html_text


# ===================================================================== TIER 4: Real-World Workflows
class TestTier4RealWorldWorkflows:
    """Tier 4: End-to-end real-world Studio workflows."""

    def test_e2e_local_workspace_attach_plan_pipeline_scan_and_artifacts(self, isolated_studio, temp_workspaces):
        client, _ = isolated_studio
        ws_alpha = temp_workspaces["alpha"]

        # 1. Attach workspace
        att = client.post(
            "/api/workspaces/attach",
            json={"path": str(ws_alpha), "name": "e2e-alpha", "environment": "staging"},
        )
        assert att.status_code == 200, att.text
        target_id = att.json()["target_id"]

        # 2. Dry-run plan
        plan = client.get(f"/api/targets/{target_id}/plan")
        assert plan.status_code == 200
        assert plan.json()["target_id"] == target_id

        # 3. Run real deterministic pipeline scan
        start = client.post(
            "/api/runs/start",
            json={
                "target": target_id,
                "mode": "pipeline",
                "policy": "constrained",
                "effort": "high",
                "no_dynamic": True,
                "task": "Full static audit of e2e-alpha",
            },
        )
        assert start.status_code == 200
        run_id = start.json()["run_id"]

        # 4. Stream SSE & verify state + artifacts
        frames = consume_sse_events(client, run_id)
        assert any(isinstance(f["data"], dict) and f["data"].get("stage") == "step" for f in frames)
        assert frames[-1]["event"] == "done"

        state = client.get(f"/api/runs/{run_id}/state").json()
        assert state["manifest"]["status"] == "done"
        assert state["steps"]["static"] == "PASS"
        assert len(state["findings"]) > 0
        assert all("remediation_detail" in f for f in state["findings"])

        assert client.get(f"/runs/{run_id}/verify").json()["ok"] is True
        sarif = client.get(f"/api/runs/{run_id}/sarif")
        assert sarif.status_code == 200 and sarif.json()["version"] == "2.1.0"
        rep = client.get(f"/reports/{run_id}.html")
        assert rep.status_code == 200 and run_id in rep.text

    def test_e2e_multi_turn_agent_across_two_workspaces_and_three_backend_families(
        self, isolated_studio, temp_workspaces, monkeypatch
    ):
        client, _ = isolated_studio
        tid_a = client.post("/api/workspaces/attach", json={"path": str(temp_workspaces["alpha"]), "name": "mt-alpha"}).json()["target_id"]
        tid_b = client.post("/api/workspaces/attach", json={"path": str(temp_workspaces["beta"]), "name": "mt-beta"}).json()["target_id"]
        client.post(
            "/api/llm/connect",
            json={"name": "oai-mt", "provider": "openai", "model": "gpt-5", "api_key_env": "OPENAI_API_KEY"},
        )

        # Turn 1: AnthropicBackend (xhigh)
        anth_client = FakeAnthropicClient(
            lambda n, kw: _beta_msg([_beta_tu(1, "submit_report", {"summary": "T1 Anth", "verdict_recommendation": "PASS"})])
        )
        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: anth_client)
        r1 = client.post(
            "/api/runs/start",
            json={"target": tid_a, "mode": "agent", "connection": "anthropic", "model": "claude-opus-5-5", "effort": "xhigh", "no_dynamic": True},
        )
        run1 = r1.json()["run_id"]
        wait_for_run_terminal(client, run1)
        assert anth_client.calls[0]["output_config"] == {"effort": "xhigh"}

        # Turn 2: OpenAICompatBackend (high) via /continue
        oai_payloads: list[dict[str, Any]] = []

        def oai_handler(req: httpx.Request) -> httpx.Response:
            oai_payloads.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=_openai_sse(
                    {"id": "mt2", "model": "gpt-5", "choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c_mt2", "function": {"name": "submit_report", "arguments": '{"summary":"T2 OAI","verdict_recommendation":"PASS"}'}}]}, "finish_reason": "tool_calls"}]},
                    {"id": "mt2", "model": "gpt-5", "choices": [], "usage": {"prompt_tokens": 120, "completion_tokens": 25}},
                ),
            )

        real_httpx_client = httpx.Client
        monkeypatch.setattr(
            openai_compat.httpx,
            "Client",
            lambda **kw: real_httpx_client(transport=httpx.MockTransport(oai_handler)),
        )
        r2 = client.post(
            f"/api/runs/{run1}/continue",
            json={"connection": "oai-mt", "model": "gpt-5", "effort": "high", "task": "Double check RNG", "no_dynamic": True},
        )
        run2 = r2.json()["run_id"]
        wait_for_run_terminal(client, run2)
        assert oai_payloads[0]["reasoning_effort"] == "high"

        # Turn 3: CliAccountRunner (claude-account, effort=medium) on workspace B
        cli_cmds: list[list[str]] = []

        class FakeCliPopen:
            def __init__(self, cmd, **kw):
                cli_cmds.append(list(cmd))
                cfg = json.loads(Path(cmd[cmd.index("--mcp-config") + 1]).read_text(encoding="utf-8"))
                args = cfg["mcpServers"]["t3agent"]["args"]
                run_dir = Path(args[args.index("--run-dir") + 1])
                rid = args[args.index("--run-id") + 1]
                tgt = args[args.index("--target") + 1]
                prof = get_target(tgt)
                ctx = runs_mod.RunContext(tgt, "agent", policy=web_mod.resolve_policy(prof, "constrained"), run_id=rid)
                ctx.dir = run_dir
                srv = HarnessMCPServer(ctx, prof, mode="agent", options={"no_dynamic": True})
                srv.coverage_advisor.enabled = False
                srv._handle_tool_call("submit_report", {"summary": "T3 CLI", "verdict_recommendation": "FAIL"})
                self.stdin = io.StringIO()
                self.stdout = io.StringIO(json.dumps({"type": "result", "is_error": False, "num_turns": 1, "usage": {"input_tokens": 90, "output_tokens": 15}}) + "\n")
                self.stderr = io.StringIO("")

            def wait(self, timeout=None):
                return 0

        monkeypatch.setattr(prov, "_check_cli_account", lambda c: (True, "mocked cli"))
        monkeypatch.setattr(cli_account.subprocess, "Popen", FakeCliPopen)
        r3 = client.post(
            "/api/runs/start",
            json={"target": tid_b, "mode": "agent", "connection": "claude-account", "model": "sonnet", "effort": "medium", "no_dynamic": True},
        )
        run3 = r3.json()["run_id"]
        st3 = wait_for_run_terminal(client, run3)
        assert st3["manifest"]["target_id"] == tid_b
        assert "--effort" in cli_cmds[0] and cli_cmds[0][cli_cmds[0].index("--effort") + 1] == "medium"

    def test_e2e_mid_scan_cancel_workflow(self, isolated_studio, monkeypatch):
        client, _ = isolated_studio
        entered = threading.Event()
        release = threading.Event()

        def slow_script(n: int, kw: dict[str, Any]) -> BetaMessage:
            entered.set()
            release.wait(timeout=10.0)
            return _beta_msg([_beta_tu(1, "submit_report", {"summary": "After", "verdict_recommendation": "PASS"})])

        monkeypatch.setattr(anthropic_backend, "build_client", lambda conn, fallback_middleware=None: FakeAnthropicClient(slow_script))
        start = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "agent", "connection": "anthropic", "model": "claude-opus-5-5", "effort": "high", "no_dynamic": True},
        )
        run_id = start.json()["run_id"]
        assert entered.wait(timeout=5.0)
        assert client.get(f"/api/runs/{run_id}/state").json()["manifest"]["status"] == "running"

        cancel = client.post(f"/api/runs/{run_id}/cancel", json={})
        assert cancel.status_code == 200 and cancel.json()["cancelled"] is True
        release.set()
        st = wait_for_run_terminal(client, run_id)
        assert st["manifest"]["status"] != "running"

    def test_e2e_findings_inspection_and_evidence_triage_workflow(self, isolated_studio):
        client, _ = isolated_studio
        r = client.post(
            "/api/runs/start",
            json={"target": "productsim-flawed", "mode": "pipeline", "no_dynamic": True},
        )
        run_id = r.json()["run_id"]
        state = wait_for_run_terminal(client, run_id)
        assert len(state["findings"]) > 0
        assert len(state["evidence"]) > 0

        seq = state["evidence"][0]["evidence_id"].split(":")[-1]
        ev_json = client.get(f"/api/runs/{run_id}/evidence/{seq}/json")
        assert ev_json.status_code == 200
        assert ev_json.json()["record"]["evidence_id"].endswith(seq)
        assert client.get(f"/runs/{run_id}/evidence/{seq}").status_code == 200

        rems = knowledge.remediations()
        enriched = [f for f in state["findings"] if f.get("remediation_detail")]
        assert enriched, "Findings must carry remediation_detail for Inspector triage"
        rid = enriched[0]["remediation"]["remediation_id"]
        assert enriched[0]["remediation_detail"]["fix"] == rems[rid]["fix"]

    @pytest.mark.skipif(
        importlib.util.find_spec("playwright") is None,
        reason="playwright not installed in .venv",
    )
    def test_e2e_real_browser_playwright_prompt_bar_and_inspector(self, isolated_studio):
        """Optional headless Chromium verification when playwright is installed."""
        import socket
        import uvicorn
        from playwright.sync_api import sync_playwright

        _, _ = isolated_studio
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        config = uvicorn.Config(web_mod.app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        try:
            deadline = time.monotonic() + 5.0
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.05)
            with sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{port}/")
                page.wait_for_selector("#composer-effort")
                page.wait_for_selector("#composer-target")
                page.click("#theme-toggle")
                assert page.get_attribute("html", "data-theme") == "dark"
                browser.close()
        finally:
            server.should_exit = True
            th.join(timeout=5)
