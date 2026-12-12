"""Operating modes, write gate, scoped client/crawl and confirmed-only exports."""
from __future__ import annotations

import httpx
import pytest

from t3agent.core.policy import AllowAll, build_constrained_policy, build_unconstrained_policy, resolve_policy
from t3agent.core.runs import RunContext
from t3agent.targets.client import ProductClient
from t3agent.targets.crawl import crawl
from t3agent.targets.profile import TargetProfile
from t3agent.targets.safety import check_write


def _profile(environment: str = "lab", engagement: dict | None = None, **svc) -> TargetProfile:
    return TargetProfile(id="modecheck", kind="service", environment=environment,
                         engagement=engagement,
                         service={"base_url": "https://mock.example", **svc})


def _ctx(tmp_path, monkeypatch, policy=None, options=None) -> RunContext:
    from t3agent.core import config

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    config.get_settings.cache_clear()
    return RunContext("modecheck", "agent", policy=policy or build_unconstrained_policy(),
                      options=options or {})


def test_read_only_blocks_state_changes_and_allows_reads(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch, options={"operation_mode": "read-only"})
    prof = _profile()
    assert check_write(ctx, prof, "GET", "/api/keys")[0]
    ok, reason = check_write(ctx, prof, "POST", "/api/keys")
    assert not ok and "read-only" in reason


def test_unconstrained_authorized_allows_writes_without_approval(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    prof = _profile(environment="production", authorized=True)
    ok, reason = check_write(ctx, prof, "DELETE", "/api/objects/1")
    assert ok and "unconstrained" in reason
    assert ctx.cache["write_count"] == 1


def test_bypass_policy_drops_guard_and_authorized_flag(tmp_path, monkeypatch):
    pol = resolve_policy(None, "bypass")
    assert pol.mode == "bypass" and isinstance(pol.guard, AllowAll)
    ctx = _ctx(tmp_path, monkeypatch, policy=pol)
    prof = TargetProfile(id="modecheck", kind="service", environment="production", authorized=False,
                         service={"base_url": "https://mock.example"})
    ok, reason = check_write(ctx, prof, "POST", "/api/keys")
    assert ok and "unconstrained" in reason
    assert ctx.cache["write_count"] == 1


def test_kill_switch_blocks_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("T3_KILL_SWITCH", "1")
    ctx = _ctx(tmp_path, monkeypatch)
    ok, reason = check_write(ctx, _profile(), "POST", "/api/keys")
    assert not ok and "kill switch" in reason


def test_safe_active_lab_requires_operator_flag_and_counts_budget(tmp_path, monkeypatch):
    policy = build_constrained_policy()
    ctx = _ctx(tmp_path, monkeypatch, policy=policy, options={"operation_mode": "safe-active"})
    prof = _profile()
    assert not check_write(ctx, prof, "POST", "/api/keys")[0]
    ctx.manifest.options["allow_state_change"] = True
    ok, _ = check_write(ctx, prof, "POST", "/api/keys")
    assert ok and ctx.cache["write_count"] == 1


def test_safe_active_staging_needs_enabled_write_policy(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch, policy=build_constrained_policy(),
               options={"operation_mode": "safe-active", "allow_state_change": True})
    assert not check_write(ctx, _profile("staging"), "POST", "/api/keys")[0]
    prof = _profile("staging", write_policy={"enabled": True,
                                             "allowed_operations": ["POST /api/keys"],
                                             "max_writes_per_run": 1})
    ok, _ = check_write(ctx, prof, "POST", "/api/keys")
    assert ok
    assert not check_write(ctx, prof, "POST", "/api/keys")[0]


def test_safe_active_production_is_rejected(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch, policy=build_constrained_policy(),
               options={"operation_mode": "safe-active", "allow_state_change": True})
    ok, reason = check_write(ctx, _profile("production"), "POST", "/api/keys")
    assert not ok and "production" in reason


def test_client_and_crawler_follow_engagement_scope_hosts():
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        if req.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  text="<a href='https://api.mock.example/health'>health</a>")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    prof = _profile(engagement={"scope_hosts": ["api.mock.example"]})
    with ProductClient(prof, transport=transport) as client:
        assert client.send("GET", "/").status_code == 200
        with pytest.raises(ValueError):
            client.send("GET", "https://evil.example/steal")
        assert client.send("GET", "https://api.mock.example/health").status_code == 200
    seen.clear()
    surface, stats = crawl(prof, max_pages=5, max_depth=1, transport=transport)
    assert any("api.mock.example/health" in url for url in seen)
    assert any(e.path == "/health" for e in surface.endpoints)
    assert stats["pages"] >= 1


def test_cross_host_request_drops_identity_credentials(monkeypatch):
    monkeypatch.setenv("MOCK_TOKEN", "secret")
    seen: dict[str, httpx.Headers] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen[str(req.url)] = req.headers
        return httpx.Response(200, json={})

    prof = _profile(engagement={"scope_hosts": ["api.mock.example"]},
                    auth={"type": "bearer", "token_env": "MOCK_TOKEN"})
    with ProductClient(prof, transport=httpx.MockTransport(handler)) as client:
        client.send("GET", "/api/me")
        client.send("GET", "https://api.mock.example/health")
    assert seen["https://mock.example/api/me"].get("authorization") == "Bearer secret"
    assert "authorization" not in seen["https://api.mock.example/health"]


def test_sarif_exports_confirmed_findings_only(monkeypatch):
    from t3agent.report import sarif as SR

    base = {"weakness": "weak_prng", "title": "t", "description": "", "severity": "high", "confidence": "high",
            "cwe": None, "detectors": [], "evidence_ids": [], "requirement_ids": [], "cves": [], "status": "open",
            "extra": {}, "location": {"file": "app.py", "line": 1}}
    findings = [
        {**base, "finding_id": "R1:F001", "verification": "confirmed"},
        {**base, "finding_id": "R1:F002", "verification": "candidate"},
    ]
    run = {"manifest": {"run_id": "R1", "target_id": "shop", "status": "done", "created_at": "a",
                        "finished_at": "b", "gate": {"verdict": "FAIL"}, "target_info": {}},
           "findings": findings}
    monkeypatch.setattr(SR, "load_run", lambda run_id: run)
    monkeypatch.setattr(SR, "_source_roots", lambda target: [])
    out = SR.build_sarif("R1")
    ids = [r["properties"]["t3_finding_id"] for r in out["runs"][0]["results"]]
    assert ids == ["R1:F001"]


def test_manual_session_cookies_are_imported(monkeypatch):
    from t3agent.targets.client import get_auth

    monkeypatch.setenv("T3_SESSION_COOKIES_ALICE", '{"session": "abc"}')
    prof = _profile(identities=[{"id": "alice", "role": "user",
                                 "auth": {"type": "none"}}])
    auth = get_auth(prof, identity_id="alice")
    assert auth is not None
    _, cookies, _ = auth.apply()
    assert cookies == {"session": "abc"}


def test_report_severity_counts_are_confirmed_only(tmp_path, monkeypatch):
    from t3agent.report import render as R

    base = {"weakness": "weak_prng", "title": "t", "description": "", "confidence": "high", "cwe": None,
            "detectors": [], "evidence_ids": [], "requirement_ids": [], "cves": [], "status": "open",
            "extra": {}, "location": {}}
    run = {
        "dir": str(tmp_path),
        "manifest": {"run_id": "R1", "target_id": "shop", "status": "done"},
        "findings": [
            {**base, "finding_id": "R1:F001", "severity": "high", "verification": "confirmed"},
            {**base, "finding_id": "R1:F002", "severity": "critical", "verification": "candidate"},
        ],
        "evidence": [],
    }
    monkeypatch.setattr(R, "load_run", lambda run_id, settings=None: run)
    monkeypatch.setattr(R.EvidenceStore, "verify", lambda self: {"ok": True})
    c = R._ctx("R1")
    assert c["sev"]["high"] == 1 and c["sev"]["critical"] == 0
    assert c["n_confirmed"] == 1 and c["n_candidates"] == 1


def test_cleanup_finalizer_processes_created_objects(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from t3agent.tools import recon as RC

    calls: list[dict] = []

    class FakeRegistry:
        def invoke(self, ctx, name, args, caller="", target_id=""):
            calls.append({"name": name, **args})
            return SimpleNamespace(ok=True, error=None, result={"cleaned": True})

    monkeypatch.setattr("t3agent.agent.registry.ToolRegistry", lambda: FakeRegistry())
    ctx = _ctx(tmp_path, monkeypatch)
    ctx.cache["created_objects"] = [{"target_id": "modecheck", "factory_id": "note",
                                     "object_id": "obj-1"}]
    out = RC.cleanup_created_objects(ctx)
    assert calls == [{"name": "cleanup_test_object", "target_id": "modecheck",
                      "factory_id": "note", "object_id": "obj-1"}]
    assert out == [{"object_id": "obj-1", "ok": True, "error": None, "result": {"cleaned": True}}]


