"""Bounded, read-only black-box crawl.

The crawler intentionally does only GET/HEAD-style discovery: it fetches pages, scripts,
robots/sitemap and a small set of well-known documents, then builds a :class:`SurfaceModel`.
It never submits a form, never calls a state-changing method and never tries to bypass a
challenge.  Requests go through :class:`ProductClient` so the target's rate limit, auth and
request accounting apply to discovery as well.
"""
from __future__ import annotations

import json
import re
from collections import deque
from typing import Any
from urllib.parse import urlsplit

import httpx

from t3agent.targets.client import AuthError, MissingEnv, ProductClient
from t3agent.targets.profile import TargetProfile
from t3agent.targets.surface import (
    Endpoint,
    Param,
    SurfaceModel,
    extract_html,
    extract_js_endpoints,
    is_asset,
    make_endpoint,
    normalise_path,
    parse_openapi,
    parse_robots,
    parse_sitemap,
    resolve_url,
    same_origin,
    safe_headers,
)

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


def _body_text(r: httpx.Response, limit: int = 600_000) -> str:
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


def crawl(
    profile: TargetProfile,
    *,
    max_pages: int = 80,
    max_depth: int = 3,
    include_js: bool = True,
    probe_common: bool = True,
    use_auth: bool = True,
    max_js_bytes: int = 1_000_000,
    transport: httpx.BaseTransport | None = None,
    client: ProductClient | None = None,
) -> tuple[SurfaceModel, dict[str, Any]]:
    """Crawl one authorised service and return ``(surface, stats)``.

    The crawl is deliberately bounded by ``max_pages`` and ``max_depth``.  A rate limit or
    challenge stops the crawl instead of triggering retries/evasion; the event is recorded in
    ``stats["blocked"]`` so the report can state what was not covered.
    """
    if not profile.service:
        raise ValueError(f"target {profile.id} has no service")
    svc = profile.service
    base_url = svc.base_url.rstrip("/")
    base_host = (urlsplit(base_url).hostname or "").lower()
    owned = client is None
    pc = client or ProductClient(profile, transport=transport, use_auth=use_auth)
    surface = SurfaceModel(target_id=profile.id, base_url=base_url)
    stats: dict[str, Any] = {"pages": 0, "js_files": 0, "documents": 0, "requests": 0, "blocked": [], "errors": [],
                             "stop_reason": None, "base_host": base_host}
    tech: dict[str, Any] = {}
    seen: set[str] = set()
    queue: deque[tuple[str, int]] = deque()
    auth = bool(use_auth)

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
        resolved = resolve_url(base_url, url)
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

    def add_endpoint(ep: Endpoint, evidence_id: str | None = None) -> None:
        if evidence_id:
            ep.evidence_ids = [evidence_id]
        surface.add(ep)

    def fetch_document(url: str, kind: str, *, auth_mode: bool = False) -> httpx.Response | None:
        try:
            r = _fetch(pc, url, auth_mode)
        except Exception as e:
            stats["errors"].append({"url": url, "kind": kind, "error": f"{type(e).__name__}: {e}"})
            return None
        record_tech(r)
        text = _body_text(r)
        blocked = _waf_kind(r.status_code, {k.lower(): v for k, v in r.headers.items()}, text)
        if blocked:
            stats["blocked"].append({"url": url, "status": r.status_code, "kind": blocked})
        return r

    try:
        # Well-known documents first: they often reveal the API surface before crawling HTML.
        if probe_common:
            for path in PROBE_PATHS:
                url = base_url + path
                seen.add(url)
                r = fetch_document(url, "probe")
                if r is None:
                    continue
                stats["documents"] += 1
                text = _body_text(r)
                h = {k.lower(): v for k, v in r.headers.items()}
                extra: dict[str, Any] = {}
                if path == "/robots.txt" and r.status_code < 400:
                    robots = parse_robots(text)
                    extra = {"sitemaps": robots["sitemaps"][:20], "disallow": robots["disallow"][:50]}
                    for sm in robots["sitemaps"]:
                        enqueue(sm, 0)
                elif path == "/sitemap.xml" and r.status_code < 400:
                    locs = parse_sitemap(text)
                    extra = {"urls": len(locs)}
                    for loc in locs[:max_pages]:
                        enqueue(loc, 0)
                elif path == "/.well-known/jwks.json" and r.status_code < 400:
                    spec = _json(text) or {}
                    keys = spec.get("keys") if isinstance(spec, dict) else None
                    extra = {"key_count": len(keys) if isinstance(keys, list) else None,
                             "kids": [k.get("kid") for k in keys if isinstance(k, dict) and k.get("kid")][:20]}
                elif path == "/.well-known/openid-configuration" and r.status_code < 400:
                    spec = _json(text) or {}
                    if isinstance(spec, dict):
                        extra = {"issuer": spec.get("issuer"), "authorization_endpoint": spec.get("authorization_endpoint"),
                                 "token_endpoint": spec.get("token_endpoint"), "jwks_uri": spec.get("jwks_uri")}
                        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                            if isinstance(spec.get(key), str):
                                add_endpoint(make_endpoint("GET", spec[key], source="openid-configuration"))
                elif path in ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs") and r.status_code < 400:
                    spec = _json(text)
                    if isinstance(spec, dict):
                        eps = parse_openapi(spec, base_url)
                        for ep in eps:
                            add_endpoint(ep)
                        extra = {"openapi_version": spec.get("openapi") or spec.get("swagger"), "paths": len(spec.get("paths") or {}),
                                 "endpoints": len(eps)}
                elif path == "/graphql" and r.status_code != 404 and r.status_code < 500:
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
                    action = resolve_url(base_url, form.get("action") or final_url)
                    if not action:
                        continue
                    add_endpoint(make_endpoint(form.get("method") or "GET", action, source="form", params=form.get("params") or []))
                    enqueue(action, depth + 1)
                if include_js:
                    for src in parsed["scripts"][:40]:
                        js_url = resolve_url(base_url, src)
                        if not js_url or js_url in seen:
                            continue
                        seen.add(js_url)
                        try:
                            jr = _fetch(pc, js_url, auth)
                        except Exception as e:
                            stats["errors"].append({"url": js_url, "error": f"{type(e).__name__}: {e}"})
                            continue
                        record_tech(jr)
                        if jr.status_code >= 400:
                            continue
                        if len(jr.content) > max_js_bytes:
                            stats["errors"].append({"url": js_url, "error": f"script larger than {max_js_bytes} bytes; skipped"})
                            continue
                        stats["js_files"] += 1
                        found = extract_js_endpoints(_body_text(jr, max_js_bytes), base_url)
                        for ep_url in found["endpoints"]:
                            add_endpoint(make_endpoint("GET", ep_url, source="js"))
                        for sm in found["source_maps"]:
                            surface.documents.append({"url": sm, "kind": "source-map", "status": None, "content_type": None, "len": None})
            elif "javascript" in ctype or path.endswith((".js", ".mjs")):
                stats["js_files"] += 1
                found = extract_js_endpoints(text, base_url)
                for ep_url in found["endpoints"]:
                    add_endpoint(make_endpoint("GET", ep_url, source="js"))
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
    finally:
        if owned:
            pc.close()
        stats["requests"] = pc.calls
        stats["endpoints"] = len(surface.endpoints)
        stats["documents"] = len(surface.documents)
        surface.tech = tech
        surface.stats = stats
    return surface, stats
