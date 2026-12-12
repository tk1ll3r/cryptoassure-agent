"""Surface model, bounded black-box crawl and recon tools (no network: httpx.MockTransport)."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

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
        if path in ("/api/keys", "/api/v1/nonce"):
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"ok": True})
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


def test_url_in_scope_accepts_only_same_origin_or_declared_hosts():
    from t3agent.targets.surface import url_in_scope

    base = "https://app.example"
    assert url_in_scope(f"{base}/api/me", base)
    assert url_in_scope("https://api.example/api/me", base, scope_hosts=["api.example"], scope_paths=["/api/*"])
    assert not url_in_scope("https://api.example/other", base, scope_hosts=["api.example"], scope_paths=["/api/*"])
    assert not url_in_scope("https://evil.example/api/me", base, scope_hosts=["api.example"])
    assert not url_in_scope("http://169.254.169.254/latest/meta-data", base, scope_hosts=["169.254.169.254"])


def test_match_endpoint_path_maps_opaque_ids_to_template():
    from t3agent.targets.surface import match_endpoint_path

    candidates = ["/api/keys", "/api/keys/{key_id}", "/api/admin/keys/{key_id}/rotate"]
    assert match_endpoint_path("/api/keys/key-W7HszV0XNlC-LIVu", candidates) == "/api/keys/{key_id}"
    assert match_endpoint_path("/api/keys", candidates) == "/api/keys"
    assert match_endpoint_path("/api/admin/keys/key-abc/rotate", candidates) == "/api/admin/keys/{key_id}/rotate"
    assert match_endpoint_path("/api/keys/a/b", candidates) is None


def test_validate_role_boundary_requires_effect_and_cleanup_evidence(tmp_path, monkeypatch):
    from t3agent.agent.hypotheses import generate_hypotheses
    from t3agent.core import config
    from t3agent.targets.surface import Endpoint, IdentityNode, ObjectNode, SurfaceModel
    from t3agent.tools.recon import validate_role_boundary

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    config.get_settings.cache_clear()
    prof = get_target("deepfixture-flawed")
    ctx = RunContext(prof.id, "agent")
    object_id = "key-admin-fixture"
    rotate_url = f"http://127.0.0.1:8092/api/admin/keys/{object_id}/rotate"
    surface = SurfaceModel(
        target_id=prof.id, base_url=prof.service.base_url,
        endpoints=[Endpoint(method="POST", path="/api/admin/keys/{key_id}/rotate",
                            tags=["crypto", "auth", "admin", "object-id", "state-changing"])],
        identities=[IdentityNode(id="admin", role="admin"), IdentityNode(id="bob", role="user")],
        objects=[ObjectNode(id=object_id, object_type="key", owner_identity_id="admin", owner_observed=True,
                            endpoint_paths=["/api/admin/keys/{key_id}/rotate"])],
    )
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    queue = generate_hypotheses(surface, allow_state_change=True, is_lab=True)
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    hypothesis = next(h for h in queue.hypotheses if h.kind == "authz.role_boundary")

    def request(identity: str, method: str, url: str, body: dict, status: int = 200) -> str:
        result = {"request": {"method": method, "url": url}, "status": status, "body": json.dumps(body)}
        return ctx.evidence.add(kind="tool_call", tool="http_request", target_id=prof.id,
                                args={"identity_id": identity, "method": method, "url": url}, result=result).evidence_id

    admin = request("admin", "POST", rotate_url, {"id": object_id, "version": 2})
    probes = [request("bob", "POST", rotate_url, {"id": object_id, "version": n}) for n in (3, 4)]
    cleanup = request("admin", "POST", "http://127.0.0.1:8092/api/fixture/reset", {"reset": True})
    out = validate_role_boundary(ctx, prof.id, hypothesis.hypothesis_id, admin, probes, cleanup,
                                 object_path="id", effect_path="version")
    assert out["confirmed"] and out["finding_id"]
    finding = next(f for f in ctx.findings if f.finding_id == out["finding_id"])
    assert finding.weakness == "missing_admin_authorization"
    assert finding.extra["poc"]["cleanup"]["path"] == "/api/fixture/reset"
    config.get_settings.cache_clear()


def test_validate_cross_identity_confirms_idor_for_opaque_object_id(tmp_path, monkeypatch):
    from t3agent.agent.hypotheses import generate_hypotheses
    from t3agent.core import config
    from t3agent.targets.surface import Endpoint, IdentityNode, ObjectNode, SurfaceModel
    from t3agent.tools.recon import validate_cross_identity

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    config.get_settings.cache_clear()
    prof = get_target("deepfixture-flawed")
    ctx = RunContext(prof.id, "agent")
    url = "http://127.0.0.1:8092/api/keys/key-abc"
    surface = SurfaceModel(
        target_id=prof.id, base_url=prof.service.base_url,
        endpoints=[Endpoint(method="GET", path="/api/keys/{key_id}", tags=["crypto", "auth", "object-id"])],
        identities=[IdentityNode(id="alice", role="user"), IdentityNode(id="bob", role="user")],
        objects=[ObjectNode(id="key-abc", object_type="key", owner_identity_id="alice", owner_observed=True,
                            endpoint_paths=["/api/keys/{key_id}"])],
    )
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    queue = generate_hypotheses(surface, is_lab=True)
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    hypothesis = next(h for h in queue.hypotheses if h.kind == "authz.object_ownership")

    def request(identity: str, status: int, owner: str) -> str:
        result = {"request": {"method": "GET", "url": url}, "status": status,
                  "body": json.dumps({"id": "key-abc", "owner": owner})}
        return ctx.evidence.add(kind="tool_call", tool="http_request", target_id=prof.id,
                                args={"identity_id": identity, "method": "GET", "url": url}, result=result).evidence_id

    out = validate_cross_identity(
        ctx, prof.id, request("alice", 200, "alice"), [request("bob", 200, "alice"), request("bob", 200, "alice")],
        hypothesis_id=hypothesis.hypothesis_id, match_path="owner",
    )
    assert out["confirmed"] and out["finding_id"]
    finding = next(f for f in ctx.findings if f.finding_id == out["finding_id"])
    assert finding.weakness == "idor" and finding.extra["object_id"] == "key-abc"
    config.get_settings.cache_clear()


def test_validate_object_mutation_requires_effect_and_verified_cleanup(tmp_path, monkeypatch):
    from t3agent.agent.hypotheses import generate_hypotheses
    from t3agent.core import config
    from t3agent.targets.surface import Endpoint, IdentityNode, ObjectNode, SurfaceModel
    from t3agent.tools.recon import validate_object_mutation

    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    config.get_settings.cache_clear()
    prof = get_target("deepfixture-flawed")
    ctx = RunContext(prof.id, "agent")
    ctx.manifest.options["allow_state_change"] = True
    url = "http://127.0.0.1:8092/api/objects/obj-1"
    surface = SurfaceModel(
        target_id=prof.id, base_url=prof.service.base_url,
        endpoints=[
            Endpoint(method="GET", path="/api/objects/{id}", tags=["object-id"]),
            Endpoint(method="PUT", path="/api/objects/{id}", tags=["object-id", "state-changing"]),
        ],
        identities=[IdentityNode(id="alice", role="user"), IdentityNode(id="bob", role="user"),
                    IdentityNode(id="admin", role="admin")],
        objects=[ObjectNode(id="obj-1", object_type="object", owner_identity_id="alice", owner_observed=True,
                            ownership_confidence="observed", lifecycle="active")],
    )
    ctx.save_artifact("surface", surface.model_dump(mode="json"))
    queue = generate_hypotheses(surface, allow_state_change=True, is_lab=True)
    ctx.save_artifact("hypotheses", queue.model_dump(mode="json"))
    hypothesis = next(h for h in queue.hypotheses if h.kind == "authz.object_mutation")

    def request(identity: str, method: str, body: dict, status: int = 200, request_url: str = url) -> str:
        result = {"request": {"method": method, "url": request_url}, "status": status, "body": json.dumps(body)}
        return ctx.evidence.add(kind="tool_call", tool="http_request", target_id=prof.id,
                                args={"identity_id": identity, "method": method, "url": request_url},
                                result=result).evidence_id

    baseline = request("alice", "GET", {"id": "obj-1", "name": "old", "version": 1})
    probes = [request("bob", "PUT", {"id": "obj-1", "name": f"new-{i}", "version": i + 1}) for i in (1, 2)]
    # The cleanup evidence must point at the configured reset path.
    cleanup = request("admin", "POST", {"reset": True}, request_url=url.replace("/api/objects/obj-1", "/api/fixture/reset"))
    post = request("alice", "GET", {"id": "obj-1", "name": "old", "version": 1})

    out = validate_object_mutation(ctx, prof.id, hypothesis.hypothesis_id, baseline, probes, cleanup, post,
                                   effect_path="name", object_path="id")
    assert out["confirmed"] and out["finding_id"]
    finding = next(f for f in ctx.findings if f.finding_id == out["finding_id"])
    assert finding.weakness == "idor" and finding.extra["poc"]["cleanup"]["status"] == 200

    # A cleanup that does not restore the baseline must not confirm.
    bad_post = request("alice", "GET", {"id": "obj-1", "name": "still-changed", "version": 3})
    out2 = validate_object_mutation(ctx, prof.id, hypothesis.hypothesis_id, baseline, probes, cleanup, bad_post,
                                    effect_path="name", object_path="id")
    assert not out2["confirmed"]
    config.get_settings.cache_clear()


def test_crawl_does_not_probe_non_get_client_api_calls():
    root = """<!doctype html><html><head><script src="/assets/app.js"></script></head><body>app</body></html>"""
    js = ('fetch("/api/verify",{method:"POST",body:JSON.stringify({proof:p})});fetch("/api/state");'
          'fetch("/api/dual",{method:"POST",body:"{}"});fetch("/api/dual");')
    seen: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, str(req.url)))
        if req.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=root)
        if req.url.path == "/assets/app.js":
            return httpx.Response(200, headers={"content-type": "text/javascript"}, text=js)
        if req.url.path in ("/api/state", "/api/dual"):
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"ok": True})
        return httpx.Response(404, text="not found")

    surface, stats = crawl(_profile(), max_pages=3, max_depth=1, transport=httpx.MockTransport(handler))
    assert not any(urlsplit(url).path == "/api/verify" for _, url in seen)
    assert ("GET", "https://mock.example/api/dual") in seen
    assert any(c["method"] == "POST" and c["path"] == "/api/verify" for c in surface.js_intel["api_calls"])
    verify = next(e for e in surface.endpoints if (e.method, e.path) == ("POST", "/api/verify"))
    assert verify.source == ["js-client"] and verify.status is None
    assert ("body", "proof") in {(p.location, p.name) for p in verify.params}
    assert "state-changing" in verify.tags
    assert ("GET", "/api/state") in {(e.method, e.path) for e in surface.endpoints}
    assert stats["js_api_calls"] >= 2


def test_crawl_does_not_analyze_spa_shell_as_javascript():
    root = """<!doctype html><html><head><script src="/assets/app.js"></script></head><body>app</body></html>"""

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=root)
        if req.url.path == "/assets/app.js":
            return httpx.Response(200, headers={"content-type": "text/javascript"}, text='import "assets/ghost.js";')
        return httpx.Response(200, headers={"content-type": "text/html"}, text=root)

    surface, stats = crawl(_profile(), max_pages=2, max_depth=1, transport=httpx.MockTransport(handler))
    assert stats["js_files"] == 1
    assert [d["url"] for d in surface.documents if d.get("kind") == "js-asset"] == ["https://mock.example/assets/app.js"]


def test_crawl_respects_max_pages():
    seen: list[tuple[str, str]] = []
    _, stats = crawl(_profile(), max_pages=1, max_depth=2, transport=_transport(seen))
    assert stats["pages"] == 1


def test_crawl_follows_module_graph_and_rejects_spa_soft_404():
    root = """<!doctype html><html><head>
    <link rel="modulepreload" href="/assets/index.js">
    </head><body>app</body></html>"""
    index_js = """import("./crypto.js");fetch("/api/real");fetch("/api/nonce");fetch("/api/ghost");"""
    crypto_js = """const nonce = Math.random().toString(16);fetch("/api/real");"""

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=root)
        if path == "/assets/index.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text=index_js)
        if path == "/assets/crypto.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text=crypto_js)
        if path in ("/api/real", "/api/nonce"):
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"ok": True})
        # Every unknown probe and the ghost candidate return the SPA shell.
        return httpx.Response(200, headers={"content-type": "text/html"}, text=root)

    surface, stats = crawl(_profile(), max_pages=5, max_depth=1, transport=httpx.MockTransport(handler))
    keys = {(e.method, e.path) for e in surface.endpoints}
    assert ("GET", "/api/real") in keys
    assert ("GET", "/api/nonce") in keys
    assert ("GET", "/api/ghost") not in keys
    assert stats["js_files"] == 2
    assert stats["soft_404"] >= 1
    assert stats["candidate_confirmed"] == 2
    assert any(s["kind"] == "weak_rng" for s in surface.js_intel["signals"])
    js_docs = [d for d in surface.documents if d.get("kind") == "js-asset"]
    assert js_docs and all("excerpt" not in s for d in js_docs for s in d["analysis"]["signals"])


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
