"""Surface model, bounded black-box crawl and recon tools (no network: httpx.MockTransport)."""
from __future__ import annotations

import json

import httpx
import pytest

from t3agent.agent.registry import ToolRegistry
from t3agent.core.policy import DenyByDefaultGuard, ToolCall
from t3agent.core.runs import RunContext
from t3agent.targets.crawl import crawl
from t3agent.targets.profile import TargetProfile, get_target
from t3agent.targets.surface import (
    Endpoint,
    extract_html,
    extract_js_endpoints,
    normalise_path,
    parse_openapi,
    parse_robots,
    parse_sitemap,
)

ROOT = """<!doctype html><html><head>
<script src="/app.js"></script>
</head><body>
<a href="/about">About</a>
<form action="/login" method="post"><input name="username"><input name="password" type="password"></form>
</body></html>"""

JS = """const a = fetch("/api/keys");
const b = "/api/v1/nonce";
const c = "/img/logo.png";
//# sourceMappingURL=app.js.map
"""


def _profile(**svc) -> TargetProfile:
    return TargetProfile(id="mocksvc", kind="service", environment="lab",
                         service={"base_url": "https://mock.example", **svc})


def test_normalise_path_ids_and_assets():
    assert normalise_path("/api/users/123") == "/api/users/{id}"
    assert normalise_path("/api/obj/0f8fad5b-d9cb-469f-a165-70867728950e") == "/api/obj/{id}"
    assert normalise_path("/api/key/abcdef0123456789") == "/api/key/{id}"
    assert normalise_path("/api/keys/") == "/api/keys/"
    assert normalise_path("//api//keys") == "/api/keys"
    assert normalise_path("") == "/"


def test_extract_html_forms_and_js_endpoints():
    parsed = extract_html(ROOT)
    assert "/about" in parsed["links"] and "/app.js" in parsed["scripts"]
    assert parsed["forms"][0]["method"] == "POST" and {p.name for p in parsed["forms"][0]["params"]} == {"username", "password"}

    found = extract_js_endpoints(JS, "https://mock.example")
    assert "https://mock.example/api/keys" in found["endpoints"]
    assert "https://mock.example/api/v1/nonce" in found["endpoints"]
    assert all("logo.png" not in u for u in found["endpoints"])
    assert found["source_maps"] == ["https://mock.example/app.js.map"]


def test_parse_openapi_and_documents():
    spec = {"openapi": "3.0.0", "paths": {"/api/keys/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}],
                                                                  "responses": {"200": {}}}},
                                          "/api/sign": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"payload": {"type": "string"}}}}}}}}}}
    eps = parse_openapi(spec, "https://mock.example")
    by_key = {(e.method, e.path): e for e in eps}
    assert ("GET", "/api/keys/{id}") in by_key
    assert by_key[("GET", "/api/keys/{id}")].params[0].location == "path"
    assert by_key[("POST", "/api/sign")].params[0].location == "json"
    assert "state-changing" in by_key[("POST", "/api/sign")].tags

    assert parse_robots("User-agent: *\nDisallow: /admin\nSitemap: https://mock.example/sitemap.xml\n") == {
        "sitemaps": ["https://mock.example/sitemap.xml"], "disallow": ["/admin"], "allow": []}
    assert parse_sitemap("<urlset><url><loc>https://mock.example/a</loc></url></urlset>") == ["https://mock.example/a"]


def _transport(seen: list[tuple[str, str]], root=ROOT, js=JS, blocked: bool = False):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, str(req.url)))
        path = req.url.path
        if blocked and path == "/":
            return httpx.Response(403, headers={"cf-mitigated": "challenge"}, text="Just a moment")
        if path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=root)
        if path == "/about":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<a href='/'>home</a>")
        if path == "/app.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text=js)
        if path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nDisallow: /admin\n")
        if path == "/sitemap.xml":
            return httpx.Response(200, headers={"content-type": "application/xml"}, text="<urlset><url><loc>https://mock.example/from-map</loc></url></urlset>")
        return httpx.Response(404, text="not found")

    return httpx.MockTransport(handler)


def test_crawl_is_bounded_read_only_and_builds_surface():
    seen: list[tuple[str, str]] = []
    surface, stats = crawl(_profile(), max_pages=20, max_depth=2, transport=_transport(seen))

    keys = {(e.method, e.path) for e in surface.endpoints}
    assert ("GET", "/") in keys
    assert ("GET", "/about") in keys
    assert any(u.endswith("/from-map") for m, u in seen)  # discovered from sitemap and fetched
    assert ("GET", "/api/keys") in keys  # discovered from JS, never submitted
    assert ("POST", "/login") in keys  # form listed, not submitted
    assert not [1 for m, p in seen if m == "POST"]  # discovery sends GET only
    assert stats["pages"] >= 2 and stats["js_files"] == 1
    assert surface.stats["endpoints"] == len(surface.endpoints)

    login = next(e for e in surface.endpoints if e.path == "/login")
    assert {(p.name, p.location) for p in login.params} == {("username", "body"), ("password", "body")}
    assert "state-changing" in login.tags


def test_crawl_follows_nothing_off_host_and_stops_on_challenge():
    seen: list[tuple[str, str]] = []
    surface, stats = crawl(_profile(), max_pages=5, transport=_transport(seen, blocked=True))
    assert any(b["kind"] == "cloudflare-challenge" for b in stats["blocked"])
    assert stats["stop_reason"] == "cloudflare-challenge"
    assert not [e for e in surface.endpoints if e.path == "/"]  # the challenged page produced no endpoint
    assert all(u.startswith("https://mock.example/") for m, u in seen)


def test_crawl_respects_max_pages():
    seen: list[tuple[str, str]] = []
    _, stats = crawl(_profile(), max_pages=1, max_depth=2, transport=_transport(seen))
    assert stats["pages"] == 1


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    from t3agent.core import config

    config.get_settings.cache_clear()
    yield RunContext("mocksvc", "agent")
    config.get_settings.cache_clear()


def test_registry_exposes_recon_and_serves_saved_surface(ctx):
    surface = {
        "target_id": "mocksvc", "base_url": "https://mock.example", "generated_at": "2026-12-11T00:00:00Z",
        "endpoints": [
            Endpoint(method="GET", path="/api/keys/{id}", tags=["crypto", "object-id"]).model_dump(mode="json"),
            Endpoint(method="POST", path="/api/sign", tags=["crypto", "state-changing"]).model_dump(mode="json"),
        ],
        "tech": {}, "documents": [], "stats": {},
    }
    (ctx.dir / "surface.json").write_text(json.dumps(surface), encoding="utf-8")
    reg = ToolRegistry()
    assert {"crawl_target", "get_surface", "read_endpoint"} <= set(reg.tools)

    out = reg.invoke(ctx, "get_surface", {"target_id": "mocksvc", "tag": "crypto"}, target_id="mocksvc")
    assert out.ok and out.result["returned"] == 2

    one = reg.invoke(ctx, "read_endpoint", {"target_id": "mocksvc", "method": "GET", "path": "/api/keys/42"}, target_id="mocksvc")
    assert one.ok and one.result["endpoint"]["path"] == "/api/keys/{id}"
    missing = reg.invoke(ctx, "read_endpoint", {"target_id": "mocksvc", "method": "GET", "path": "/nope"}, target_id="mocksvc")
    assert not missing.ok and "not found" in (missing.error or "")


def test_guard_enforces_engagement_window_for_live_tools(monkeypatch):
    from t3agent.targets.profile import Engagement

    prof = get_target("productsim-flawed").model_copy(deep=True)
    prof.engagement = Engagement(window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    monkeypatch.setattr("t3agent.targets.profile.get_target", lambda tid: prof)
    guard = DenyByDefaultGuard({})
    call = ToolCall(name="crawl_target", args={"target_id": prof.id}, target_id=prof.id)
    decision = guard.check(call)
    assert not decision.allow and "engagement window ended" in decision.reason
