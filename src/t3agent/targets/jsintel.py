"""Black-box JavaScript intelligence for live web products.

Modern products ship their authorization, token, DPoP and cryptography logic in browser
bundles.  A crawl that only follows anchors misses those bundles and therefore misses the
surface the product actually uses.  This module turns downloaded JavaScript (and exposed
source maps) into evidence-backed endpoints, backend operation names and crypto/key/nonce
signals without executing the code and without storing credentials.

The analysis is intentionally conservative: a signal is not a finding until a pattern is
specific enough to identify the security-relevant data flow.  Everything else is returned as
a hypothesis input for the agent to verify in context.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

from t3agent.core.policy import _AWS_KEY_RE, _GH_TOKEN_RE, _JWT_RE, _PEM_RE, _SK_TOKEN_RE
from t3agent.targets.surface import extract_js_endpoints, is_asset, resolve_relative_url, resolve_url

# Vendored framework/runtime bundles produce noise (for example a fallback RNG inside a
# client library).  They are still crawled and reported as assets, but app-specific
# crypto findings are not claimed from them unless the pattern is an unambiguous secret.
_VENDOR_RE = re.compile(
    r"(?:^|/)(?:react|react-dom|lucide|supabase|rolldown|tslib|jsx-runtime|preload-helper|"
    r"inFlight|useQuery|useMutation|useInfiniteQuery|i18n|chunk-[A-Z0-9]+)[^/]*\.(?:js|mjs)$",
    re.I,
)
_API_PREFIX_RE = re.compile(
    r"/(?:api|v\d+|auth|login|logout|oauth|token|session|crypto|keys?|nonce|jwks?|jwt|admin|"
    r"graphql|dpop|functions|storage|rest|rpc|user|account|upload|files?|payments?|billing|"
    r"internal|debug|config|health|metrics)(?:/|$)",
    re.I,
)
_API_STRING_RE = re.compile(
    r"""["'`](/(?:api|v\d+|auth|login|logout|oauth|token|session|crypto|keys?|nonce|jwks?|jwt|"""
    r"""admin|graphql|dpop|functions|storage|rest|rpc|user|account|upload|files?|payments?|"""
    r"""billing|internal|debug|config|health|metrics)[^"'`\s]*)["'`]""",
    re.I,
)
_IMPORT_RE = re.compile(r"""(?:from\s*|import\s*\(\s*)["']([^"']+?\.(?:js|mjs))["']""")
_VITE_ASSET_RE = re.compile(r"""["']((?:\.{0,2}/)?assets/[A-Za-z0-9_./-]+\.(?:js|mjs))["']""")
_SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")
_METHOD_VALUE_RE = re.compile(r"""\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""", re.I)
_CALL_OPTIONS_RE = re.compile(r"""\s*,\s*(\{[\s\S]{0,400}?\})""")
_AXIOS_CALL_RE = re.compile(
    r"""axios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]+)["'`]""",
    re.I,
)
_CALL_TEMPLATE_RE = re.compile(r"\$\{[^}]+\}")
_BODY_OBJECT_RE = re.compile(r"\bbody\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^{}]{0,400})\}")
_BODY_KEY_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*:")
_RPC_RE = re.compile(r"""\.rpc\(\s*["']([A-Za-z0-9_]+)["']""")
_FROM_RE = re.compile(r"""\.from\(\s*["']([A-Za-z0-9_]+)["']""")
_FUNCTIONS_RE = re.compile(r"""/functions/v1/([A-Za-z0-9_-]+)""")
_STORAGE_RE = re.compile(r"""/storage/v1/(?:object|upload|sign)/([A-Za-z0-9_./-]+)""")

_WEAK_RNG_RE = re.compile(
    r"(?P<field>nonce|iv|salt|jti|otp|token|key|secret)\s*[:=]\s*[^;\n]{0,120}Math\.random\s*\(",
    re.I,
)
_WEAK_RNG_REV_RE = re.compile(
    r"Math\.random\s*\([^;\n]{0,120}?(?P<field>nonce|iv|salt|jti|otp|token|key|secret)\s*[:=]",
    re.I,
)
_TIMESTAMP_RE = re.compile(
    r"(?P<field>nonce|iv|salt|jti|otp|token|key|secret)\s*[:=]\s*[^;\n]{0,120}"
    r"(?:Date\.now\s*\(|new Date\(\)\.getTime\s*\(|performance\.now\s*\()",
    re.I,
)
_STATIC_IV_RE = re.compile(r"\b(?:iv|nonce)\s*[:=]\s*[\"'`]([A-Za-z0-9+/=_-]{8,})[\"'`]", re.I)
_HARDCODED_KEY_RE = re.compile(
    r"\b(?:aes|hmac|jwt|encryption|signing|private)?[_ ]?(?:key|secret)\s*[:=]\s*"
    r"[\"'`]([A-Za-z0-9+/=_-]{24,})[\"'`]",
    re.I,
)
_ECB_RE = re.compile(r"(?:aes[-_/]?(?:128|192|256)[-_/]?ecb|AES/ECB|createCipheriv\([^)]*[\"']aes-[^\"']*-ecb)", re.I)
_JWT_NOVERIFY_RE = re.compile(
    r"(?:verify\s*:\s*false|ignoreExpiration\s*:\s*true|verify_signature\s*[:=]\s*false|"
    r"algorithms\s*:\s*\[[^\]]*[\"']none[\"'])",
    re.I,
)
_JWT_DECODE_RE = re.compile(r"\bjwt\.decode\s*\(", re.I)
_TOKEN_STORAGE_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.setItem\([^)]{0,180}(?:token|jwt|session|secret|key)",
    re.I,
)
_DPOP_EXPORT_RE = re.compile(r"extractable\s*:\s*true", re.I)
_DPOP_CONTEXT_RE = re.compile(r"generateKey|ECDSA|RSA|DSA|dpop|proof", re.I)
_CONSOLE_SECRET_RE = re.compile(
    r"console\.(?:log|debug|info|warn)\([^)]{0,200}(?:token|key|secret|password|nonce|jwt)",
    re.I,
)

_CRYPTO_CONTEXT_RE = re.compile(r"encrypt|decrypt|cipher|gcm|aes|subtle|seal|hmac|jwt|sign|verify", re.I)
_SECRET_CONTEXT_RE = re.compile(r"aes|gcm|encrypt|decrypt|hmac|jwt|sign|verify|crypto", re.I)
_PLACEHOLDER_RE = re.compile(r"example|placeholder|changeme|your[-_]?|xxx|dummy|test[-_]?key|public", re.I)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _near(text: str, start: int, end: int, pattern: re.Pattern[str], radius: int = 160) -> bool:
    lo, hi = max(0, start - radius), min(len(text), end + radius)
    return bool(pattern.search(text[lo:hi]))


def is_vendor_asset(url: str) -> bool:
    return bool(_VENDOR_RE.search(urlsplit(url).path or url))


def is_api_candidate(url: str) -> bool:
    path = urlsplit(url).path or "/"
    if any(ch in path for ch in "*{}:") or is_asset(path):
        return False
    return bool(_API_PREFIX_RE.search(path))


def _decode_jwt(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        value = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except Exception:
        return None
    return value if isinstance(value, dict) else None


def _secret_kind(match: str) -> str:
    if _PEM_RE.search(match):
        return "private_key"
    if _JWT_RE.fullmatch(match):
        return "jwt"
    if _AWS_KEY_RE.fullmatch(match):
        return "aws_key"
    if _GH_TOKEN_RE.fullmatch(match):
        return "github_token"
    if _SK_TOKEN_RE.fullmatch(match):
        return "api_key"
    return "credential"


def _collect_secrets(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rx in (_PEM_RE, _JWT_RE, _AWS_KEY_RE, _GH_TOKEN_RE, _SK_TOKEN_RE):
        for m in rx.finditer(text):
            raw = m.group(0)
            fp = _fingerprint(raw)
            if fp in seen:
                continue
            seen.add(fp)
            kind = _secret_kind(raw)
            severity, auto, note = "high", True, "credential material is present in a browser asset"
            role = ""
            if kind == "jwt":
                payload = _decode_jwt(raw) or {}
                role = str(payload.get("role") or payload.get("user_role") or "")
                if role == "service_role":
                    severity, auto, note = "critical", True, "a service-role JWT is shipped to the browser"
                elif role in {"anon", "authenticated"}:
                    severity, auto, note = "info", False, f"a public Supabase {role} JWT is shipped to the browser"
                else:
                    severity, auto, note = "high", True, "a JWT is hard-coded in a browser asset"
            elif kind == "private_key":
                severity, auto, note = "critical", True, "a private key block is shipped to the browser"
            out.append({
                "kind": kind,
                "role": role or None,
                "severity": severity,
                "confidence": "high",
                "auto": auto,
                "fingerprint": fp,
                "line": _line(text, m.start()),
                "note": note,
            })
    return out


def _signal(kind: str, weakness: str, severity: str, confidence: str, message: str,
            text: str, start: int, end: int, *, auto: bool = False,
            detail: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "kind": kind,
        "weakness": weakness,
        "severity": severity,
        "confidence": confidence,
        "auto": auto,
        "message": message,
        "line": _line(text, start),
        "fingerprint": _fingerprint(text[max(0, start - 80):end + 80]),
        "detail": detail or {},
    }


def _resolve_vite_asset(url: str, spec: str) -> str | None:
    """Resolve a Vite ``__vite__mapDeps`` entry.

    Those entries are written relative to the site root (``assets/chunk.js``), even when the
    importing chunk lives in ``/assets/crypto/``.  Resolving them against the chunk would
    invent a nested ``/assets/crypto/assets/...`` path that an SPA answers with its shell.
    Genuinely relative specifiers keep normal URL resolution.
    """
    if spec.startswith(("/", "./", "../")):
        return resolve_relative_url(url, spec)
    parts = urlsplit(url)
    return resolve_relative_url(f"{parts.scheme}://{parts.netloc}/", spec)


def _same_origin(url: str, base_url: str) -> bool:
    a, b = urlsplit(url), urlsplit(base_url)
    return (a.scheme == b.scheme and bool(a.hostname)
            and a.hostname.lower() == (b.hostname or "").lower()
            and (a.port or (443 if a.scheme == "https" else 80))
            == (b.port or (443 if b.scheme == "https" else 80)))


def _body_fields(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        if value and value not in out:
            out.append(value)
    return out[:30]


def _extract_api_calls(text: str, base_url: str, limit: int = 200) -> list[dict[str, Any]]:
    """Map client call sites to method + path pairs without executing the bundle.

    A URL literal alone hides whether a deep operation is a read or a state change.  When the
    literal is followed by an option object, the method there is the one the product actually
    sends; ``axios.<verb>`` carries the method in the call itself.  Template expressions are
    normalised to ``{param}`` and never become probeable URLs.
    """
    calls: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(method: str, raw: str, body_fields: list[str] | None = None) -> None:
        method = method.upper()
        if raw.startswith(("http://", "https://")):
            if not _same_origin(raw, base_url):
                return
            parts = urlsplit(raw)
            path = parts.path + (f"?{parts.query}" if parts.query else "")
        elif raw.startswith("/"):
            path = raw
        else:
            return
        fields = _body_fields(body_fields or [])
        template = bool(_CALL_TEMPLATE_RE.search(path))
        normalised = _CALL_TEMPLATE_RE.sub("{param}", path)
        key = (method, normalised)
        if key in seen:
            for call in calls:
                if (call["method"], call["path"]) == key:
                    call["body_fields"] = _body_fields(call["body_fields"] + fields)
                    break
            return
        seen.add(key)
        calls.append({
            "method": method,
            "path": normalised,
            "url": None if template else resolve_url(base_url, raw),
            "template": template,
            "body_fields": fields,
        })

    axios_url_spans = [(m.start(2), m.end(2)) for m in _AXIOS_CALL_RE.finditer(text)]
    for m in _AXIOS_CALL_RE.finditer(text):
        add(m.group(1), m.group(2))
    for m in _API_STRING_RE.finditer(text):
        start = m.start(1)
        if any(a <= start < b for a, b in axios_url_spans):
            continue
        method = "GET"
        body_fields: list[str] = []
        options = _CALL_OPTIONS_RE.match(text, m.end(0))
        if options:
            match = _METHOD_VALUE_RE.search(options.group(1))
            if match:
                method = match.group(1)
            body = _BODY_OBJECT_RE.search(options.group(1))
            if body:
                body_fields = _BODY_KEY_RE.findall(body.group(1))
        add(method, m.group(1), body_fields)
    return calls[:limit]


def analyze_javascript(text: str, url: str, base_url: str, *, vendor: bool | None = None,
                       max_signals: int = 80, max_secrets: int = 40) -> dict[str, Any]:
    """Analyze one downloaded script and return endpoints, imports and security signals."""
    if vendor is None:
        vendor = is_vendor_asset(url)
    found = extract_js_endpoints(text, base_url)
    endpoints: list[str] = []
    for candidate in list(found.get("endpoints") or []):
        if is_api_candidate(candidate) and candidate not in endpoints:
            endpoints.append(candidate)
    for m in _API_STRING_RE.finditer(text):
        candidate = resolve_url(base_url, m.group(1))
        if candidate and is_api_candidate(candidate) and candidate not in endpoints:
            endpoints.append(candidate)

    api_calls = _extract_api_calls(text, base_url)

    imports: list[str] = []

    def add_import(candidate: str | None) -> None:
        if candidate and urlsplit(candidate).path.endswith((".js", ".mjs")) and candidate not in imports:
            imports.append(candidate)

    for match in _IMPORT_RE.finditer(text):
        add_import(resolve_relative_url(url, match.group(1)))
    for match in _VITE_ASSET_RE.finditer(text):
        add_import(_resolve_vite_asset(url, match.group(1)))

    source_maps: list[str] = []
    for m in _SOURCE_MAP_RE.finditer(text):
        candidate = resolve_relative_url(url, m.group(1))
        if candidate and candidate not in source_maps:
            source_maps.append(candidate)

    backend: list[dict[str, str]] = []
    for kind, rx in (("rpc", _RPC_RE), ("table", _FROM_RE), ("function", _FUNCTIONS_RE), ("storage", _STORAGE_RE)):
        for m in rx.finditer(text):
            item = {"kind": kind, "name": m.group(1)[:120]}
            if item not in backend:
                backend.append(item)

    signals: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], dict[str, Any]] = {}

    def add(sig: dict[str, Any]) -> None:
        if sig["kind"] == "timestamp_seed":
            # Minified bundles can contain several nearby clock expressions for the same
            # generic field. Keep one review lead per field and report its occurrence count.
            key = (sig["kind"], str((sig.get("detail") or {}).get("field") or "").lower())
        else:
            key = (sig["kind"], sig["fingerprint"])
        previous = seen.get(key)
        if previous is not None:
            if sig["kind"] == "timestamp_seed":
                detail = previous.setdefault("detail", {})
                detail["occurrences"] = int(detail.get("occurrences") or 1) + 1
            return
        if len(signals) >= max_signals:
            return
        seen[key] = sig
        signals.append(sig)

    # Application-level weak randomness.  Vendor files are skipped: their fallback RNG is
    # not evidence about this product's key/nonce handling.
    if not vendor:
        for rx in (_WEAK_RNG_RE, _WEAK_RNG_REV_RE):
            for m in rx.finditer(text):
                add(_signal("weak_rng", "weak_prng", "high", "high",
                            f"Math.random() feeds the security field '{m.group('field')}'",
                            text, m.start(), m.end(), auto=True, detail={"field": m.group("field")}))
        for m in _TIMESTAMP_RE.finditer(text):
            add(_signal("timestamp_seed", "timestamp_seed", "medium", "low",
                        f"clock expression is near assignment to '{m.group('field')}'; verify the data flow",
                        text, m.start(), m.end(), auto=False, detail={"field": m.group("field")}))
        for m in _STATIC_IV_RE.finditer(text):
            key = m.group(1)
            if _PLACEHOLDER_RE.search(text[max(0, m.start() - 80):m.end() + 80]):
                continue
            if _near(text, m.start(), m.end(), _CRYPTO_CONTEXT_RE):
                add(_signal("static_iv", "static_iv", "high", "high",
                            f"literal value assigned to '{m.group(0).split('=')[0].strip()}' in a crypto context",
                            text, m.start(), m.end(), auto=True, detail={"literal_len": len(key)}))
        for m in _HARDCODED_KEY_RE.finditer(text):
            value = m.group(1)
            if _PLACEHOLDER_RE.search(value) or not _near(text, m.start(), m.end(), _SECRET_CONTEXT_RE):
                continue
            add(_signal("hardcoded_key", "hardcoded_key", "critical", "medium",
                        "key/secret literal is used in a cryptographic context",
                        text, m.start(), m.end(), auto=True, detail={"literal_len": len(value)}))
        for m in _ECB_RE.finditer(text):
            add(_signal("ecb_mode", "ecb_mode", "high", "high",
                        "ECB mode is used for encryption", text, m.start(), m.end(), auto=True))
        for m in _JWT_NOVERIFY_RE.finditer(text):
            add(_signal("jwt_no_verify", "jwt_no_verify", "critical", "high",
                        "JWT verification/expiry is explicitly disabled", text, m.start(), m.end(), auto=True))
        for m in _JWT_DECODE_RE.finditer(text):
            add(_signal("jwt_decode", "jwt_no_verify", "medium", "low",
                        "token decode call needs review (decode without a verified signature)",
                        text, m.start(), m.end(), auto=False))
        for m in _TOKEN_STORAGE_RE.finditer(text):
            add(_signal("token_storage", "secret_in_source", "medium", "medium",
                        "token/key material is written to browser storage", text, m.start(), m.end(), auto=False))
        for m in _DPOP_EXPORT_RE.finditer(text):
            if _near(text, m.start(), m.end(), _DPOP_CONTEXT_RE):
                add(_signal("dpop_exportable", "hardcoded_key", "medium", "medium",
                            "generated signing key is marked extractable", text, m.start(), m.end(), auto=False))
        for m in _CONSOLE_SECRET_RE.finditer(text):
            add(_signal("console_secret", "key_in_logs", "low", "low",
                        "console output mentions token/key material", text, m.start(), m.end(), auto=False))

    secrets = _collect_secrets(text)[:max_secrets]
    for secret in secrets:
        if secret["auto"]:
            weakness = "private_key_file" if secret["kind"] == "private_key" else "secret_in_source"
            signals.append({
                "kind": secret["kind"],
                "weakness": weakness,
                "severity": secret["severity"],
                "confidence": secret["confidence"],
                "auto": True,
                "message": secret["note"],
                "line": secret["line"],
                "fingerprint": secret["fingerprint"],
                "detail": {"secret_kind": secret["kind"], "jwt_role": secret["role"]},
            })

    stack = sorted({
        name for name, rx in (
            ("supabase", re.compile(r"\bsupabase\b", re.I)),
            ("react", re.compile(r"\breact\b", re.I)),
            ("firebase", re.compile(r"\bfirebase\b", re.I)),
            ("nextjs", re.compile(r"\bnext\b", re.I)),
            ("dpop", re.compile(r"\bdpop\b", re.I)),
            ("jwt", re.compile(r"\bjwt\b", re.I)),
            ("webcrypto", re.compile(r"crypto\.subtle", re.I)),
        ) if rx.search(text)
    })
    return {
        "url": url,
        "vendor": vendor,
        "sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
        "bytes": len(text.encode("utf-8", errors="replace")),
        "endpoints": endpoints[:200],
        "api_calls": api_calls,
        "imports": imports[:200],
        "source_maps": source_maps[:20],
        "backend_operations": backend[:200],
        "signals": signals,
        "secrets": [{k: v for k, v in s.items()} for s in secrets],
        "stack": stack,
    }
