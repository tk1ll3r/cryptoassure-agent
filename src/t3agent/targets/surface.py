"""Black-box surface model: the endpoints, parameters and auth hints an agent can observe
without reading the target source.  The model is deliberately serialisable: every run stores
it as ``surface.json`` next to the evidence so later test packs can plan work from it.

Normalisation is conservative: object identifiers are replaced by ``{id}`` for deduplication,
but the original path is kept on the endpoint so a test can still reconstruct a real request.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, Field

ParamLocation = Literal["query", "path", "header", "cookie", "body", "json"]
AuthHint = Literal["none", "required", "unknown"]

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_ASSET_RE = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf|zip|gz|tgz|tar|rar|7z)(?:$|[?#])", re.I)


class Param(BaseModel):
    """One input the endpoint accepts.  Values are examples only and are never secret material."""

    name: str
    location: ParamLocation = "query"
    type: str | None = None
    example: str | None = None
    source: str = "crawl"


class Endpoint(BaseModel):
    """One method + path pair.  ``path`` is normalised (IDs become ``{id}``); ``url`` keeps the
    observed absolute URL when one exists."""

    method: str = "GET"
    path: str
    url: str | None = None
    params: list[Param] = Field(default_factory=list)
    auth_hint: AuthHint = "unknown"
    status: int | None = None
    content_type: str | None = None
    response_sha256: str | None = None
    response_len: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    source: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)

    def key(self) -> tuple[str, str]:
        return self.method.upper(), self.path

    def merge(self, other: "Endpoint") -> None:
        """Merge a second observation of the same method+path without losing provenance."""
        seen = {(p.location, p.name) for p in self.params}
        for p in other.params:
            if (p.location, p.name) not in seen:
                self.params.append(p)
                seen.add((p.location, p.name))
        self.tags = sorted(set(self.tags) | set(other.tags))
        self.source = sorted(set(self.source) | set(other.source))
        self.evidence_ids = list(dict.fromkeys(self.evidence_ids + other.evidence_ids))
        if self.url is None:
            self.url = other.url
        if self.status is None:
            self.status = other.status
        if self.content_type is None:
            self.content_type = other.content_type
        if self.response_sha256 is None:
            self.response_sha256 = other.response_sha256
        if self.response_len is None:
            self.response_len = other.response_len
        if not self.response_headers:
            self.response_headers = dict(other.response_headers)
        if self.auth_hint == "unknown":
            self.auth_hint = other.auth_hint


class IdentityNode(BaseModel):
    """A named test principal; it contains no credential material."""

    id: str
    role: str = "unknown"
    source: str = "profile"
    evidence_ids: list[str] = Field(default_factory=list)


class ObjectNode(BaseModel):
    """An observed object reference and the principal that created or owns it, when known."""

    id: str
    object_type: str = "object"
    owner_identity_id: str | None = None
    owner_observed: bool = False
    tenant_id: str | None = None
    parent_id: str | None = None
    lifecycle: Literal["active", "deleted", "unknown"] = "unknown"
    ownership_confidence: Literal["observed", "inferred", "unknown"] = "unknown"
    created_by_evidence: list[str] = Field(default_factory=list)
    cleanup_endpoint: str | None = None
    endpoint_paths: list[str] = Field(default_factory=list)
    source: str = "workflow"
    evidence_ids: list[str] = Field(default_factory=list)


class WorkflowStep(BaseModel):
    sequence: int
    method: str
    path: str
    status: int | None = None
    identity_id: str | None = None
    object_ids: list[str] = Field(default_factory=list)
    request_fingerprint: str | None = None
    response_fingerprint: str | None = None
    state_before: str | None = None
    state_after: str | None = None


class Workflow(BaseModel):
    id: str
    label: str = "recorded workflow"
    identity_id: str | None = None
    role: str = "unknown"
    source: str = "playwright-har"
    steps: list[WorkflowStep] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class CoverageCell(BaseModel):
    endpoint: str
    pack: str = "general"
    identity_id: str | None = None
    object_id: str | None = None
    state: str | None = None
    status: Literal["untested", "tested", "blocked", "skipped"] = "untested"
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)


class SurfaceModel(BaseModel):
    target_id: str
    base_url: str
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    endpoints: list[Endpoint] = Field(default_factory=list)
    identities: list[IdentityNode] = Field(default_factory=list)
    objects: list[ObjectNode] = Field(default_factory=list)
    workflows: list[Workflow] = Field(default_factory=list)
    coverage: list[CoverageCell] = Field(default_factory=list)
    tech: dict[str, Any] = Field(default_factory=dict)
    documents: list[dict[str, Any]] = Field(default_factory=list)
    js_intel: dict[str, Any] = Field(default_factory=dict)
    stats: dict[str, Any] = Field(default_factory=dict)

    def add(self, endpoint: Endpoint) -> None:
        """Insert or merge by method+path.  Linear scan is fine for the sizes we crawl."""
        for current in self.endpoints:
            if current.key() == endpoint.key():
                current.merge(endpoint)
                return
        self.endpoints.append(endpoint)

    def add_workflow(self, workflow: Workflow) -> None:
        """Merge repeated HAR imports by workflow id while preserving sequence order."""
        for current in self.workflows:
            if current.id == workflow.id:
                current.steps = workflow.steps
                current.evidence_ids = list(dict.fromkeys(current.evidence_ids + workflow.evidence_ids))
                return
        self.workflows.append(workflow)

    def add_coverage(self, cell: CoverageCell) -> None:
        """Replace the latest observation for the same endpoint × identity × pack × object × state."""
        key = (cell.endpoint, cell.identity_id, cell.pack, cell.object_id, cell.state)
        for i, current in enumerate(self.coverage):
            if (current.endpoint, current.identity_id, current.pack, current.object_id, current.state) == key:
                self.coverage[i] = cell
                return
        self.coverage.append(cell)

    def by_tag(self, tag: str, limit: int = 200) -> list[Endpoint]:
        tag = tag.lower()
        return [e for e in self.endpoints if tag in {t.lower() for t in e.tags}][:limit]

    def compact(self, limit: int = 200) -> list[dict[str, Any]]:
        return [
            {
                "method": e.method,
                "path": e.path,
                "params": [{"name": p.name, "location": p.location, "type": p.type} for p in e.params],
                "auth_hint": e.auth_hint,
                "status": e.status,
                "tags": e.tags,
                "source": e.source,
            }
            for e in self.endpoints[:limit]
        ]


# ------------------------------------------------------------------ URL/path normalisation
def normalise_path(path: str) -> str:
    """Replace object identifiers with ``{id}`` while keeping a leading slash and a trailing
    slash (when the original had one).  Query strings and fragments are dropped."""
    if not path:
        return "/"
    path = path.split("#", 1)[0].split("?", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    out: list[str] = []
    for segment in path.split("/"):
        if not segment:
            continue
        if _UUID_RE.match(segment) or _HEX_RE.match(segment) or segment.isdigit():
            out.append("{id}")
        else:
            out.append(segment)
    normalised = "/" + "/".join(out)
    if path.endswith("/") and normalised != "/":
        normalised += "/"
    return normalised


def match_endpoint_path(path: str, candidates: list[str]) -> str | None:
    """Map a concrete request path to the observed endpoint template it addresses.

    ``normalise_path`` only replaces UUID/hex/numeric identifiers, so opaque IDs such as
    ``key-SJvdb...`` stay literal.  A validator that compares a concrete URL against a
    templated hypothesis endpoint must therefore match segments structurally, preferring an
    exact path and then the template with the fewest placeholders.
    """
    wanted = normalise_path(path)
    segments = [s for s in wanted.split("/") if s]
    best: tuple[int, str] | None = None
    for candidate in candidates:
        if candidate == wanted:
            return candidate
        template = [s for s in candidate.split("/") if s]
        if len(template) != len(segments):
            continue
        if not all(t.startswith("{") and t.endswith("}") or t == s for t, s in zip(template, segments)):
            continue
        placeholders = sum(1 for t in template if t.startswith("{") and t.endswith("}"))
        if best is None or placeholders < best[0]:
            best = (placeholders, candidate)
    return best[1] if best else None


def same_origin(url: str, base_url: str) -> bool:
    a, b = urlsplit(url), urlsplit(base_url)
    if a.scheme not in ("http", "https") or b.scheme not in ("http", "https"):
        return False
    a_port = a.port or (443 if a.scheme == "https" else 80)
    b_port = b.port or (443 if b.scheme == "https" else 80)
    return a.scheme == b.scheme and bool(a.hostname) and a.hostname.lower() == (b.hostname or "").lower() and a_port == b_port


_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.azure.com", "100.100.100.200", "fd00:ec2::254"}


def _metadata_host(host: str) -> bool:
    h = (host or "").strip("[]").lower()
    if not h or h in _METADATA_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_link_local
    except ValueError:
        return False


def url_in_scope(url: str, base_url: str, *, scope_hosts: list[str] | None = None,
                 scope_paths: list[str] | None = None) -> bool:
    """True when a request URL is same-origin or explicitly listed in the engagement scope.

    ``scope_hosts`` is an allowlist, never a wildcard for arbitrary Internet hosts. Paths are
    checked against ``scope_paths`` when the profile declares them. The policy guard remains the
    final authority; this helper keeps tool-level checks consistent with it.
    """
    a, b = urlsplit(url), urlsplit(base_url)
    if a.scheme not in ("http", "https") or not a.hostname:
        return False
    host = a.hostname.lower()
    if _metadata_host(host):
        return False
    same = same_origin(url, base_url)
    if not same:
        patterns = [str(p).lower() for p in (scope_hosts or []) if str(p).strip()]
        if not any(fnmatch.fnmatch(host, p) or fnmatch.fnmatch(f"{host}:{a.port or ''}", p) for p in patterns):
            return False
    if scope_paths:
        path = a.path or "/"
        if not any(fnmatch.fnmatch(path, str(p)) for p in scope_paths):
            return False
    return True


def resolve_relative_url(base_url: str, href: str, scope_hosts: list[str] | None = None) -> str | None:
    """Resolve an href exactly against the given document/asset URL.

    Unlike :func:`resolve_url`, this does not append a trailing slash to the base, so
    ``./chunk.js`` imported by ``/assets/app.js`` resolves to ``/assets/chunk.js``.
    """
    if not href:
        return None
    href = href.strip()
    if href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    url = urljoin(base_url, href)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if not same_origin(url, base_url):
        host = parts.hostname.lower()
        patterns = [str(p).lower() for p in (scope_hosts or []) if str(p).strip()]
        if not any(fnmatch.fnmatch(host, p) or fnmatch.fnmatch(f"{host}:{parts.port or ''}", p) for p in patterns):
            return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def resolve_url(base_url: str, href: str, scope_hosts: list[str] | None = None) -> str | None:
    """Resolve an href against a site base URL, keeping http(s) URLs on an in-scope host."""
    return resolve_relative_url(base_url.rstrip("/") + "/", href, scope_hosts=scope_hosts)


def path_and_query_params(url: str) -> tuple[str, list[Param]]:
    parts = urlsplit(url)
    params = [Param(name=k, location="query", example=(v[:80] if v else None), source="url") for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return normalise_path(parts.path or "/"), params


def is_asset(path: str) -> bool:
    return bool(_ASSET_RE.search(path))


# ------------------------------------------------------------------ classification
_CRYPTO_RE = re.compile(r"(?:^|[/_.-])(crypto|encrypt|decrypt|sign|verify|keys?|jwks?|jwk|nonce|iv|aead|kms|rotate|mac|hash)(?:$|[/_.-])", re.I)
_AUTH_RE = re.compile(r"(?:^|[/_.-])(auth|login|logout|oauth|token|session|dpop|password|otp|mfa)(?:$|[/_.-])", re.I)
_ADMIN_RE = re.compile(r"(?:^|[/_.-])(admin|internal|manage|debug|config)(?:$|[/_.-])", re.I)
_UPLOAD_RE = re.compile(r"(?:^|[/_.-])(upload|import|file|attachment)(?:$|[/_.-])", re.I)
_GRAPHQL_RE = re.compile(r"(?:^|[/_.-])graphql(?:$|[/_.-])", re.I)


def classify_tags(method: str, path: str, params: list[Param]) -> list[str]:
    text = path + "/" + "/".join(p.name for p in params)
    tags: list[str] = []
    if _CRYPTO_RE.search(text):
        tags.append("crypto")
    if _AUTH_RE.search(text):
        tags.append("auth")
    if _ADMIN_RE.search(text):
        tags.append("admin")
    if _UPLOAD_RE.search(text):
        tags.append("upload")
    if _GRAPHQL_RE.search(text):
        tags.append("graphql")
    if "{id}" in path or any(p.name.lower() in {"id", "uuid", "key_id", "keyid", "user_id", "userid", "object_id"} for p in params):
        tags.append("object-id")
    if method.upper() not in ("GET", "HEAD", "OPTIONS"):
        tags.append("state-changing")
    return tags


def auth_hint_from_response(status: int | None, headers: dict[str, str]) -> AuthHint:
    if status in (401, 403):
        return "required"
    if status is not None and 200 <= status < 300 and not headers.get("www-authenticate"):
        return "none"
    return "unknown"


def safe_headers(headers: Any) -> dict[str, str]:
    """Keep response headers useful for test planning, without cookies or auth material."""
    keep = ("server", "content-type", "x-powered-by", "www-authenticate", "location", "cf-mitigated", "cf-ray",
            "x-frame-options", "content-security-policy", "strict-transport-security", "access-control-allow-origin",
            "access-control-allow-credentials", "vary")
    out: dict[str, str] = {}
    for k, v in dict(headers).items():
        if k.lower() in keep:
            value = str(v)
            if k.lower() == "location":
                value = urlsplit(value).path or "/"  # omit redirect query values and URL credentials
            out[k.lower()] = value[:500]
    return out


def response_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def make_endpoint(method: str, url: str, *, status: int | None = None, headers: dict[str, str] | None = None,
                  body: bytes = b"", source: str = "crawl", params: list[Param] | None = None) -> Endpoint:
    path, query_params = path_and_query_params(url)
    all_params = list(query_params)
    seen = {(p.location, p.name) for p in all_params}
    for p in params or []:
        if (p.location, p.name) not in seen:
            all_params.append(p)
            seen.add((p.location, p.name))
    h = safe_headers(headers or {})
    return Endpoint(
        method=method.upper(),
        path=path,
        url=url,
        params=all_params,
        auth_hint=auth_hint_from_response(status, h),
        status=status,
        content_type=h.get("content-type"),
        response_sha256=response_hash(body) if body else None,
        response_len=len(body) if body else None,
        response_headers=h,
        tags=classify_tags(method, path, all_params),
        source=[source],
    )


# ------------------------------------------------------------------ HTML / JS / OpenAPI extraction
class _HtmlParser:
    """Tiny stdlib HTML parser for the links, forms and scripts a black-box crawl needs."""

    def __init__(self) -> None:
        from html.parser import HTMLParser

        outer = self

        class Parser(HTMLParser):
            def __init__(self) -> None:
                super().__init__(convert_charrefs=True)
                self.links: list[str] = []
                self.scripts: list[str] = []
                self.forms: list[dict[str, Any]] = []
                self._form: dict[str, Any] | None = None

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                a = {k.lower(): (v or "") for k, v in attrs}
                tag = tag.lower()
                if tag in ("a", "area") and a.get("href"):
                    self.links.append(a["href"])
                if tag == "link" and a.get("href"):
                    rel = set(a.get("rel", "").lower().split())
                    if "modulepreload" in rel or ("preload" in rel and a.get("as", "").lower() == "script"):
                        self.scripts.append(a["href"])
                    else:
                        self.links.append(a["href"])
                if tag == "script" and a.get("src"):
                    self.scripts.append(a["src"])
                if tag == "form":
                    self._form = {"action": a.get("action") or "", "method": (a.get("method") or "GET").upper(), "params": []}
                    self.forms.append(self._form)
                if tag in ("input", "select", "textarea") and self._form is not None:
                    name = a.get("name")
                    if name:
                        self._form["params"].append(Param(name=name, type=a.get("type"), location="query" if self._form["method"] == "GET" else "body", source="form"))

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() == "form":
                    self._form = None

        self._parser = Parser()

    def feed(self, html: str) -> "_HtmlParser":
        self._parser.feed(html)
        return self

    @property
    def links(self) -> list[str]:
        return self._parser.links

    @property
    def scripts(self) -> list[str]:
        return self._parser.scripts

    @property
    def forms(self) -> list[dict[str, Any]]:
        return self._parser.forms


def extract_html(html: str) -> dict[str, Any]:
    p = _HtmlParser().feed(html)
    return {"links": p.links, "scripts": p.scripts, "forms": p.forms}


_JS_PATTERNS = [
    re.compile(r"""fetch\(\s*["'`]([^"'`\\\s]+)["'`]"""),
    re.compile(r"""axios\.(?:get|post|put|patch|delete)\(\s*["'`]([^"'`\\\s]+)["'`]"""),
    re.compile(r"""(?:url|path|endpoint|href)\s*:\s*["'`]([^"'`\\\s]+)["'`]"""),
    re.compile(r"""["'`](/(?:api|v\d+|auth|crypto|keys?|nonce|jwks?|token|session|admin|graphql|oauth|dpop)[^"'`\s]*)["'`]"""),
]
_SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")


def extract_js_endpoints(js: str, base_url: str, limit: int = 300) -> dict[str, Any]:
    found: list[str] = []
    for rx in _JS_PATTERNS:
        for m in rx.finditer(js):
            raw = m.group(1).strip()
            url = resolve_url(base_url, raw)
            if not url:
                continue
            path = urlsplit(url).path or "/"
            if is_asset(path):
                continue
            if url not in found:
                found.append(url)
            if len(found) >= limit:
                break
        if len(found) >= limit:
            break
    maps = []
    for m in _SOURCE_MAP_RE.finditer(js):
        url = resolve_url(base_url, m.group(1).strip())
        if url and url not in maps:
            maps.append(url)
    return {"endpoints": found, "source_maps": maps[:20], "truncated": len(found) >= limit}


def parse_openapi(spec: dict[str, Any], base_url: str) -> list[Endpoint]:
    """Convert an OpenAPI/Swagger document into endpoints.  Only structural data is kept."""
    if not isinstance(spec, dict):
        return []
    out: list[Endpoint] = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return []
    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in ("get", "post", "put", "patch", "delete", "head", "options"):
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params: list[Param] = []
            for p in list(shared) + list(op.get("parameters") or []):
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                loc = p.get("in") or "query"
                location: ParamLocation = "path" if loc == "path" else "header" if loc == "header" else "cookie" if loc == "cookie" else "body" if loc == "body" else "query"
                params.append(Param(name=str(p["name"]), location=location, type=((p.get("schema") or {}).get("type") if isinstance(p.get("schema"), dict) else None), source="openapi"))
            body = op.get("requestBody") or {}
            if method in ("post", "put", "patch", "delete") and isinstance(body, dict):
                content = body.get("content") or {}
                schema = (content.get("application/json") or {}).get("schema") if isinstance(content, dict) else None
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    for name, prop in schema["properties"].items():
                        params.append(Param(name=str(name), location="json", type=(prop or {}).get("type") if isinstance(prop, dict) else None, source="openapi"))
            url = base_url.rstrip("/") + (raw_path if raw_path.startswith("/") else "/" + raw_path)
            out.append(make_endpoint(method, url, source="openapi", params=params))
    return out


def parse_sitemap(xml_text: str) -> list[str]:
    try:
        from xml.etree import ElementTree as ET

        root = ET.fromstring(xml_text)
    except Exception:
        return []
    return [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text and el.text.strip()]


def parse_robots(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"sitemaps": [], "disallow": [], "allow": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key, val = key.strip().lower(), val.strip()
        if key == "sitemap" and val:
            out["sitemaps"].append(val)
        elif key == "disallow" and val:
            out["disallow"].append(val)
        elif key == "allow" and val:
            out["allow"].append(val)
    return out
