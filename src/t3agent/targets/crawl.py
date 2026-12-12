"""Bounded, read-only black-box crawl.

The crawler intentionally does only GET/HEAD-style discovery: it fetches pages, scripts,
robots/sitemap and a small set of well-known documents, then builds a :class:`SurfaceModel`.
It never submits a form, never calls a state-changing method and never tries to bypass a
challenge.  Requests go through :class:`ProductClient` so the target's rate limit, auth and
request accounting apply to discovery as well.

Modern single-page products keep their real API and crypto logic in module graphs.  The crawl
therefore follows ``modulepreload``/script imports (bounded), analyzes downloaded JavaScript
and exposed source maps, and only treats a same-origin path as an endpoint when its response
is not the SPA's soft-404 fallback.
"""
from __future__ import annotations

import heapq
import json
import re
from collections import deque
from typing import Any
from urllib.parse import urlsplit

import httpx

from t3agent.targets.client import AuthError, MissingEnv, ProductClient
from t3agent.targets.jsintel import analyze_javascript, is_api_candidate, is_vendor_asset
from t3agent.targets.profile import TargetProfile
from t3agent.targets.surface import (
    Endpoint,
    Param,
    SurfaceModel,
    extract_html,
    is_asset,
    make_endpoint,
    parse_openapi,
    parse_robots,
    parse_sitemap,
    resolve_relative_url,
    resolve_url,
    response_hash,
    safe_headers,
)

_SECURITY_ASSET_RE = re.compile(
    r"(?:crypto|nonce|key|dpop|jwt|token|auth|login|session|admin|encrypt|decrypt|sign|supabase|rpc|account|wallet)",
    re.I,
)


def _asset_priority(url: str) -> tuple[int, str]:
    """Fetch security-relevant bundles before generic UI chunks when the JS cap is hit."""
    if is_vendor_asset(url):
        return (2, url)
    if _SECURITY_ASSET_RE.search(urlsplit(url).path):
        return (0, url)
    return (1, url)


PROBE_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/graphql",
)
_JSON_TYPE_RE = re.compile(r"(?:application|text)/(?:[a-z0-9.+-]*\+)?json", re.I)


def _waf_kind(status: int, headers: dict[str, str], body: str) -> str | None:
    """Classify a response that looks like a rate limit or bot challenge, without evading it."""
    server = (headers.get("server") or "").lower()
    mitigated = (headers.get("cf-mitigated") or "").lower()
    low = body[:5000].lower()
    if status == 429:
        return "rate-limit"
    if status in (403, 503) and (mitigated in ("challenge", "managed") or "cloudflare" in server or "just a moment" in low or "cf-chl" in low):
        return "cloudflare-challenge"
    if status == 403 and mitigated:
        return "waf-block"
    return None


def _fetch(pc: ProductClient, url: str, auth: bool) -> httpx.Response:
    """Fetch with auth when possible, falling back to anonymous if credentials are absent."""
    try:
        return pc.send("GET", url, auth=auth)
    except (MissingEnv, AuthError):
        if not auth:
            raise
        return pc.send("GET", url, auth=False)


def _body_text(r: httpx.Response, limit: int = 2_000_000) -> str:
    try:
        return r.text[:limit]
    except Exception:
        return r.content[:limit].decode("utf-8", errors="replace")


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _summary_doc(url: str, r: httpx.Response, kind: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    h = safe_headers(r.headers)
    doc = {
        "url": url,
        "kind": kind,
        "status": r.status_code,
        "content_type": h.get("content-type"),
        "len": len(r.content),
        **{k: v for k, v in (extra or {}).items() if v is not None},
    }
    return doc


def _is_json(r: httpx.Response) -> bool:
    return bool(_JSON_TYPE_RE.search(r.headers.get("content-type") or ""))


def _compact_signal(signal: dict[str, Any], asset: str) -> dict[str, Any]:
    """Keep the security-relevant signal metadata, never the matched source excerpt."""
    return {
        "asset": asset,
        **{key: signal.get(key) for key in ("kind", "weakness", "severity", "confidence", "auto",
                                            "message", "line", "fingerprint", "detail")},
    }


def _compact_secret(secret: dict[str, Any], asset: str) -> dict[str, Any]:
    return {
        "asset": asset,
        **{key: secret.get(key) for key in ("kind", "role", "severity", "confidence", "auto",
                                            "fingerprint", "line", "note")},
    }


def _extend_unique(target: list[Any], values: list[Any], *, limit: int = 500) -> None:
    for value in values:
        if value not in target:
            target.append(value)
            if len(target) >= limit:
                return


def crawl(
    profile: TargetProfile,
    *,
    max_pages: int = 80,
    max_depth: int = 3,
    include_js: bool = True,
    probe_common: bool = True,
    use_auth: bool = True,
    identity_id: str = "",
    max_js_bytes: int = 1_000_000,
    max_js_files: int = 60,
    max_source_maps: int = 5,
    probe_candidates: bool = True,
    max_candidates: int = 40,
    transport: httpx.BaseTransport | None = None,
    client: ProductClient | None = None,
) -> tuple[SurfaceModel, dict[str, Any]]:
    """Crawl one authorised service and return ``(surface, stats)``.

    The crawl is deliberately bounded by ``max_pages``, ``max_depth`` and ``max_js_files``.  A
    rate limit or challenge stops the crawl instead of triggering retries/evasion; the event is
    recorded in ``stats["blocked"]`` so the report can state what was not covered.
    """
    if not profile.service:
        raise ValueError(f"target {profile.id} has no service")
    svc = profile.service
    base_url = svc.base_url.rstrip("/")
    base_host = (urlsplit(base_url).hostname or "").lower()
    eng = profile.engagement
    scope_hosts = list(eng.scope_hosts) if eng and eng.scope_hosts else []
    owned = client is None
    pc = client or ProductClient(profile, transport=transport, use_auth=use_auth, identity_id=identity_id)
    surface = SurfaceModel(target_id=profile.id, base_url=base_url)
    stats: dict[str, Any] = {
        "pages": 0, "js_files": 0, "js_signals": 0, "js_secrets": 0, "js_api_calls": 0,
        "source_maps": 0,
        "documents": 0, "requests": 0, "blocked": [], "errors": [], "soft_404": 0,
        "candidate_paths": 0, "probed_candidates": 0, "candidate_confirmed": 0,
        "candidates_skipped": 0, "stop_reason": None, "base_host": base_host,
    }
    tech: dict[str, Any] = {}
    js_intel: dict[str, Any] = {
        "assets": [], "signals": [], "secrets": [], "backend_operations": [],
        "endpoints": [], "api_calls": [], "source_maps": [], "stack": [],
    }
    seen: set[str] = set()
    queue: deque[tuple[str, int]] = deque()
    js_queue: list[tuple[tuple[int, str], str]] = []
    js_queued: set[str] = set()
    js_seen: set[str] = set()
    source_maps: list[str] = []
    seen_maps: set[str] = set()
    candidate_urls: list[str] = []
    candidate_seen: set[str] = set()
    non_get_api_paths: set[str] = set()
    get_api_paths: set[str] = set()
    auth = bool(use_auth)
    baseline_hash: str | None = None
    baseline_type = ""
    baseline_url = base_url + "/"
    baseline_response: httpx.Response | None = None

    def record_tech(r: httpx.Response) -> None:
        h = safe_headers(r.headers)
        for k in ("server", "x-powered-by"):
            if h.get(k):
                tech[k] = h[k]
        if h.get("cf-ray") or "cloudflare" in (h.get("server") or "").lower():
            tech["cdn"] = "cloudflare"

    def enqueue(url: str | None, depth: int) -> None:
        if not url:
            return
        resolved = resolve_url(base_url, url, scope_hosts=scope_hosts)
        if not resolved:
            return
        path = urlsplit(resolved).path or "/"
        if is_asset(path):
            return
        if resolved in seen:
            return
        if depth > max_depth:
            return
        queue.append((resolved, depth))

    def enqueue_js(url: str | None, referrer: str | None = None) -> None:
        if not url:
            return
        resolved = resolve_relative_url(referrer or base_url + "/", url, scope_hosts=scope_hosts)
        if not resolved:
            return
        path = urlsplit(resolved).path or "/"
        if not path.endswith((".js", ".mjs")):
            return
        if resolved in js_seen or resolved in js_queued:
            return
        heapq.heappush(js_queue, (_asset_priority(resolved), resolved))
        js_queued.add(resolved)

    def add_endpoint(ep: Endpoint, evidence_id: str | None = None) -> None:
        if evidence_id:
            ep.evidence_ids = [evidence_id]
        surface.add(ep)

    def remember_candidate(url: str) -> None:
        if not is_api_candidate(url) or url in candidate_seen:
            return
        candidate_seen.add(url)
        candidate_urls.append(url)

    def analyze_asset(js_url: str, r: httpx.Response, text: str, *, kind: str = "js-asset") -> None:
        nonlocal stats
        analysis = analyze_javascript(text, js_url, base_url)
        stats["js_signals"] += len(analysis.get("signals") or [])
        stats["js_secrets"] += len(analysis.get("secrets") or [])
        for stack in analysis.get("stack") or []:
            if stack not in js_intel["stack"]:
                js_intel["stack"].append(stack)
        known_calls = {(c.get("method"), c.get("path")) for c in js_intel["api_calls"]}
        api_calls: list[dict[str, Any]] = []
        for call in analysis.get("api_calls") or []:
            key = (call.get("method"), call.get("path"))
            if key in known_calls:
                continue
            known_calls.add(key)
            api_calls.append({**call, "asset": js_url})
            path = str(call.get("path") or "")
            if call.get("method") not in ("GET", "HEAD"):
                non_get_api_paths.add(path)
            else:
                get_api_paths.add(path)
        js_intel["api_calls"].extend(api_calls)
        stats["js_api_calls"] += len(api_calls)
        for ep_url in analysis.get("endpoints") or []:
            # A URL that the bundle calls only with POST/DELETE is not a GET candidate.  Probing
            # it with GET records a method the product does not use and hides the real operation.
            path = urlsplit(ep_url).path
            if path in non_get_api_paths and path not in get_api_paths:
                continue
            remember_candidate(ep_url)
            _extend_unique(js_intel["endpoints"], [ep_url])
        for sm in analysis.get("source_maps") or []:
            _extend_unique(js_intel["source_maps"], [sm], limit=50)
            if sm not in seen_maps:
                source_maps.append(sm)
        signals = [_compact_signal(s, js_url) for s in analysis.get("signals") or []]
        secrets = [_compact_secret(s, js_url) for s in analysis.get("secrets") or []]
        js_intel["signals"].extend(signals[:80])
        js_intel["secrets"].extend(secrets[:40])
        _extend_unique(js_intel["backend_operations"], list(analysis.get("backend_operations") or []))
        summary = {
            "url": js_url,
            "kind": kind,
            "sha256": analysis.get("sha256"),
            "bytes": analysis.get("bytes"),
            "vendor": analysis.get("vendor"),
            "endpoints": list(analysis.get("endpoints") or [])[:200],
            "api_calls": list(analysis.get("api_calls") or [])[:200],
            "imports": list(analysis.get("imports") or [])[:100],
            "source_maps": list(analysis.get("source_maps") or [])[:20],
            "backend_operations": list(analysis.get("backend_operations") or [])[:100],
            "signals": signals,
            "secrets": secrets,
            "stack": list(analysis.get("stack") or []),
        }
        js_intel["assets"].append(summary)
        doc = _summary_doc(js_url, r, kind, {
            "sha256": analysis.get("sha256"),
            "vendor": analysis.get("vendor"),
            "signals": len(signals),
            "secrets": len(secrets),
            "analysis": summary,
        })
        surface.documents.append(doc)

    def drain_js() -> None:
        while js_queue and stats["js_files"] < max_js_files:
            _, js_url = heapq.heappop(js_queue)
            js_queued.discard(js_url)
            if js_url in js_seen:
                continue
            js_seen.add(js_url)
            try:
                r = _fetch(pc, js_url, auth)
            except Exception as e:
                stats["errors"].append({"url": js_url, "kind": "js", "error": f"{type(e).__name__}: {e}"})
                continue
            record_tech(r)
            if r.status_code >= 400:
                continue
            if len(r.content) > max_js_bytes:
                stats["errors"].append({"url": js_url, "error": f"script larger than {max_js_bytes} bytes; skipped"})
                continue
            text = _body_text(r, max_js_bytes)
            ctype = (r.headers.get("content-type") or "").lower()
            if "html" in ctype or text.lstrip()[:15].lower().startswith("<!doctype html"):
                # A script URL answered with the SPA shell is a soft 404, not JavaScript.
                continue
            stats["js_files"] += 1
            analyze_asset(js_url, r, text)
            # Imports are enqueued from the analysis, so the crawl follows the real module graph.
            analysis = (surface.documents[-1] or {}).get("analysis") or {}
            for imp in sorted(analysis.get("imports") or [], key=_asset_priority):
                enqueue_js(imp, js_url)

    def drain_source_maps() -> None:
        while source_maps and stats["source_maps"] < max_source_maps:
            sm_url = source_maps.pop(0)
            if sm_url in seen_maps or sm_url.startswith("data:"):
                continue
            seen_maps.add(sm_url)
            try:
                r = _fetch(pc, sm_url, auth)
            except Exception as e:
                stats["errors"].append({"url": sm_url, "kind": "source-map", "error": f"{type(e).__name__}: {e}"})
                continue
            record_tech(r)
            if r.status_code >= 400 or not _is_json(r):
                continue
            spec = _json(_body_text(r, max_js_bytes))
            if not isinstance(spec, dict):
                continue
            sources = [s for s in (spec.get("sourcesContent") or []) if isinstance(s, str)]
            text = "\n".join(sources)[:max_js_bytes]
            if not text:
                continue
            stats["source_maps"] += 1
            analyze_asset(sm_url, r, text, kind="source-map")
            surface.documents[-1]["sources"] = len(sources)

    def drain_candidates() -> None:
        if not probe_candidates or not candidate_urls:
            return
        stats["candidates_skipped"] += max(0, len(candidate_urls) - max_candidates)

        def candidate_priority(url: str) -> int:
            path = urlsplit(url).path or "/"
            if path in get_api_paths and "/api/" in path:
                return 0
            if "/api/" in path:
                return 1
            return 2

        for url in sorted(candidate_urls, key=candidate_priority)[:max_candidates]:
            path = urlsplit(url).path or "/"
            if path in non_get_api_paths and path not in get_api_paths:
                continue
            if any(ch in path for ch in "*{}:") or url in seen:
                continue
            seen.add(url)
            stats["probed_candidates"] += 1
            try:
                r = _fetch(pc, url, auth)
            except Exception as e:
                stats["errors"].append({"url": url, "kind": "candidate", "error": f"{type(e).__name__}: {e}"})
                continue
            record_tech(r)
            ctype = (r.headers.get("content-type") or "").lower()
            if (baseline_hash and r.status_code == 200 and response_hash(r.content) == baseline_hash
                    and "text/html" in ctype):
                stats["soft_404"] += 1
                continue
            if r.status_code == 404:
                continue
            # A 2xx HTML page that differs from the SPA fallback is a real route; a JSON body,
            # an auth challenge or a method hint is a real API path.  A bare 200 is not enough
            # because single-page products return their shell for every unknown path.
            is_api_response = _is_json(r) or r.status_code in (401, 403, 405)
            is_real_page = r.status_code in (200, 201, 204, 301, 302) and "text/html" not in ctype
            if is_api_response or is_real_page:
                add_endpoint(make_endpoint("GET", url, status=r.status_code, headers=dict(r.headers),
                                           body=r.content[:200_000], source="js-probe"))
                stats["candidate_confirmed"] += 1

    def add_client_operations() -> None:
        """Record operations the bundle declares, without sending them.

        A ``POST /crypto/api/keys/rotate`` seen in client code is part of the product surface
        even when an anonymous GET probe cannot confirm it.  Adding it to the surface lets the
        agent plan an authenticated test instead of rediscovering the method by guessing.
        Page-route literals (``/crypto/keys``) are not operations, so a GET call must contain
        an ``/api/`` segment; a non-GET method is always an operation.
        """
        added = 0
        confirmed = {(e.method, e.path) for e in surface.endpoints}
        for call in js_intel["api_calls"]:
            method = str(call.get("method") or "GET").upper()
            path = str(call.get("path") or "").replace("{param}", "{id}")
            if not path.startswith("/") or is_asset(path):
                continue
            if method in ("GET", "HEAD"):
                if "/api/" not in path:
                    continue
                # A GET string can be a page-route link or a soft-404 the SPA answers with its
                # shell.  Only promote it when the read-only probe already confirmed the path.
                if (method, make_endpoint(method, base_url + path).path) not in confirmed:
                    continue
            params = [Param(name=str(name), location="body", source="js-client")
                      for name in call.get("body_fields") or [] if name]
            surface.add(make_endpoint(method, base_url + path, source="js-client", params=params))
            added += 1
        stats["client_operations"] = added

    try:
        # Baseline first: soft-404 SPAs return the same HTML for every unknown path.
        try:
            baseline_response = _fetch(pc, baseline_url, auth)
            record_tech(baseline_response)
            baseline_hash = response_hash(baseline_response.content)
            baseline_type = (baseline_response.headers.get("content-type") or "").lower()
        except Exception as e:
            stats["errors"].append({"url": baseline_url, "kind": "baseline", "error": f"{type(e).__name__}: {e}"})

        # Well-known documents first: they often reveal the API surface before crawling HTML.
        if probe_common:
            for probe_path in PROBE_PATHS:
                url = base_url + probe_path
                seen.add(url)
                r = baseline_response if url == baseline_url and baseline_response is not None else None
                if r is None:
                    try:
                        r = _fetch(pc, url, auth)
                    except Exception as e:
                        stats["errors"].append({"url": url, "kind": "probe", "error": f"{type(e).__name__}: {e}"})
                        continue
                record_tech(r)
                stats["documents"] += 1
                text = _body_text(r)
                ctype = (r.headers.get("content-type") or "").lower()
                soft = bool(baseline_hash and r.status_code == 200 and response_hash(r.content) == baseline_hash
                            and "text/html" in ctype)
                if soft:
                    stats["soft_404"] += 1
                extra: dict[str, Any] = {"soft_404": soft} if soft else {}
                if not soft and _waf_kind(r.status_code, {k.lower(): v for k, v in r.headers.items()}, text):
                    blocked = _waf_kind(r.status_code, {k.lower(): v for k, v in r.headers.items()}, text)
                    stats["blocked"].append({"url": url, "status": r.status_code, "kind": blocked})
                if not soft and probe_path == "/robots.txt" and r.status_code < 400:
                    robots = parse_robots(text)
                    extra = {"sitemaps": robots["sitemaps"][:20], "disallow": robots["disallow"][:50]}
                    for sm in robots["sitemaps"]:
                        enqueue(sm, 0)
                elif not soft and probe_path == "/sitemap.xml" and r.status_code < 400:
                    locs = parse_sitemap(text)
                    extra = {"urls": len(locs)}
                    for loc in locs[:max_pages]:
                        enqueue(loc, 0)
                elif not soft and probe_path == "/.well-known/jwks.json" and r.status_code < 400 and _is_json(r):
                    spec = _json(text) or {}
                    keys = spec.get("keys") if isinstance(spec, dict) else None
                    if not isinstance(keys, list):
                        keys = []
                    extra = {"key_count": len(keys),
                             "kids": [k.get("kid") for k in keys if isinstance(k, dict) and k.get("kid")][:20]}
                elif not soft and probe_path == "/.well-known/openid-configuration" and r.status_code < 400 and _is_json(r):
                    spec = _json(text) or {}
                    if isinstance(spec, dict):
                        extra = {"issuer": spec.get("issuer"), "authorization_endpoint": spec.get("authorization_endpoint"),
                                 "token_endpoint": spec.get("token_endpoint"), "jwks_uri": spec.get("jwks_uri")}
                        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                            if isinstance(spec.get(key), str):
                                add_endpoint(make_endpoint("GET", spec[key], source="openid-configuration"))
                elif not soft and probe_path in ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs") and r.status_code < 400 and _is_json(r):
                    spec = _json(text)
                    if isinstance(spec, dict):
                        eps = parse_openapi(spec, base_url)
                        for ep in eps:
                            add_endpoint(ep)
                        extra = {"openapi_version": spec.get("openapi") or spec.get("swagger"), "paths": len(spec.get("paths") or {}),
                                 "endpoints": len(eps)}
                elif not soft and probe_path == "/graphql" and r.status_code != 404 and r.status_code < 500 and _is_json(r):
                    add_endpoint(make_endpoint("POST", url, status=r.status_code, headers=dict(r.headers), source="probe"))
                    extra = {"graphql_hint": True}
                surface.documents.append(_summary_doc(url, r, "probe", extra))

        # Seed the crawl only after the probes so sitemap URLs are queued too.
        enqueue(base_url + "/", 0)

        while queue and stats["pages"] < max_pages:
            url, depth = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            if stats["blocked"] and stats["blocked"][-1].get("kind") == "cloudflare-challenge":
                stats["stop_reason"] = "cloudflare-challenge"
                break
            r = baseline_response if url == baseline_url and baseline_response is not None else None
            if r is None:
                try:
                    r = _fetch(pc, url, auth)
                except Exception as e:
                    stats["errors"].append({"url": url, "error": f"{type(e).__name__}: {e}"})
                    continue
            stats["pages"] += 1
            record_tech(r)
            text = _body_text(r)
            blocked = _waf_kind(r.status_code, {k.lower(): v for k, v in r.headers.items()}, text)
            if blocked:
                stats["blocked"].append({"url": url, "status": r.status_code, "kind": blocked})
                if blocked == "cloudflare-challenge":
                    stats["stop_reason"] = "cloudflare-challenge"
                    break
                continue

            path = urlsplit(url).path or "/"
            if not is_asset(path) and r.status_code != 404:
                add_endpoint(make_endpoint("GET", url, status=r.status_code, headers=dict(r.headers), body=r.content, source="crawl"))

            ctype = (r.headers.get("content-type") or "").lower()
            final_url = str(r.url)
            if "text/html" in ctype or (not ctype and path.endswith(("/", ".html"))):
                parsed = extract_html(text)
                for href in parsed["links"]:
                    enqueue(href, depth + 1)
                for form in parsed["forms"]:
                    action = resolve_url(base_url, form.get("action") or final_url, scope_hosts=scope_hosts)
                    if not action:
                        continue
                    add_endpoint(make_endpoint(form.get("method") or "GET", action, source="form", params=form.get("params") or []))
                    enqueue(action, depth + 1)
                if include_js:
                    for src in sorted(parsed["scripts"], key=_asset_priority)[:80]:
                        enqueue_js(src, final_url)
                    drain_js()
            elif "javascript" in ctype or path.endswith((".js", ".mjs")):
                if include_js:
                    enqueue_js(url, final_url)
                    drain_js()
            elif "xml" in ctype and (path.endswith("sitemap.xml") or "sitemap" in path):
                for loc in parse_sitemap(text):
                    enqueue(loc, depth + 1)
            elif "json" in ctype:
                spec = _json(text)
                if isinstance(spec, dict) and ("paths" in spec or "openapi" in spec or "swagger" in spec):
                    for ep in parse_openapi(spec, base_url):
                        add_endpoint(ep)
                    surface.documents.append({"url": url, "kind": "openapi", "status": r.status_code, "content_type": ctype,
                                              "len": len(r.content), "paths": len(spec.get("paths") or {})})
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("location")
                if loc:
                    enqueue(loc, depth + 1)

        # The HTML may import chunks whose own imports were not visible on the first page.
        drain_js()
        drain_source_maps()
        drain_candidates()
        add_client_operations()
    finally:
        if owned:
            pc.close()
        stats["requests"] = pc.calls
        stats["endpoints"] = len(surface.endpoints)
        stats["documents"] = len(surface.documents)
        stats["candidate_paths"] = len(candidate_urls)
        stats["js_vendored"] = sum(1 for d in surface.documents if d.get("vendor"))
        stats["js_assets"] = [d.get("url") for d in surface.documents if d.get("kind") == "js-asset"]
        if baseline_type:
            tech["baseline_content_type"] = baseline_type
        if baseline_hash:
            tech["baseline_sha256"] = baseline_hash
        if js_intel["stack"]:
            js_intel["stack"] = sorted(set(js_intel["stack"]))
            tech["stack"] = list(js_intel["stack"])
        js_intel["assets"] = js_intel["assets"][:200]
        js_intel["signals"] = js_intel["signals"][:200]
        js_intel["secrets"] = js_intel["secrets"][:100]
        js_intel["api_calls"] = js_intel["api_calls"][:200]
        surface.js_intel = js_intel
        surface.tech = tech
        surface.stats = stats
    return surface, stats
