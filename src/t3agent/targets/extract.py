"""Pull a value out of an HTTP response (JSON path, header, cookie, regex, JWT claim) and turn it
into bytes, so that samplers and the JWT oracle work on products with arbitrary API shapes."""
from __future__ import annotations

import base64
import binascii
import json
import math
import re
from typing import Any

import httpx

from t3agent.targets.profile import Extract

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def dig(obj: Any, path: str | None) -> Any:
    if not path:
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            i = int(part)
            cur = cur[i] if -len(cur) <= i < len(cur) else None
        else:
            return None
    return cur


def response_json(r: httpx.Response) -> Any:
    try:
        return r.json()
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
        return None


def special_field(r: httpx.Response, data: Any, spec: str) -> Any:
    """`$status`, `$header.Name`, `$cookie.name`, `$text`, or a dotted JSON path."""
    if spec == "$status":
        return r.status_code
    if spec == "$text":
        return r.text
    if spec.startswith("$header."):
        return r.headers.get(spec[8:])
    if spec.startswith("$cookie."):
        return r.cookies.get(spec[8:])
    return dig(data, spec) if isinstance(data, (dict, list)) else None


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_claims(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        return json.loads(_b64u_dec(parts[1]))
    except (binascii.Error, ValueError, json.JSONDecodeError):
        return None


def raw_value(r: httpx.Response, ex: Extract) -> str | None:
    """The extracted value as text (before decoding)."""
    v: Any
    if ex.source == "json":
        v = dig(response_json(r), ex.path)
    elif ex.source == "header":
        v = r.headers.get(ex.name or "")
    elif ex.source == "cookie":
        v = r.cookies.get(ex.name or "")
        if v is None:  # some servers set the cookie on a redirect we did not follow
            for h in r.headers.get_list("set-cookie"):
                m = re.match(rf"\s*{re.escape(ex.name or '')}=([^;]*)", h)
                if m:
                    v = m.group(1)
                    break
    elif ex.source == "status":
        v = str(r.status_code)
    elif ex.source == "jwt_claim":
        holder = r.headers.get(ex.name) if ex.name and ex.name in r.headers else (r.cookies.get(ex.name) if ex.name else None)
        tok = holder or dig(response_json(r), "access_token") or ""
        claims = jwt_claims(str(tok)) or {}
        v = claims.get(ex.path or "jti")
    else:  # regex / text over the body
        v = r.text
    if v is None:
        return None
    v = v if isinstance(v, str) else (json.dumps(v) if isinstance(v, (dict, list)) else str(v))
    if ex.regex:
        m = re.search(ex.regex, v)
        if not m:
            return None
        v = m.group(1) if m.groups() else m.group(0)
    if ex.strip_prefix and v.startswith(ex.strip_prefix):
        v = v[len(ex.strip_prefix):]
    return v


def decode(text: str, how: str = "auto") -> tuple[bytes | None, str]:
    """Decode a textual value. Returns (bytes or None, encoding used)."""
    t = text.strip()
    if how == "auto" and t.isdigit():  # numeric codes: keep as text (charset entropy)
        return None, "text"
    try:
        if how == "hex" or (how == "auto" and len(t) % 2 == 0 and len(t) >= 8 and HEX_RE.match(t)):
            return bytes.fromhex(t), "hex"
        if how == "b64url" or (how == "auto" and B64URL_RE.match(t) and len(t) >= 8):
            return _b64u_dec(t.rstrip("=")), "b64url"
        if how == "b64" or (how == "auto" and B64_RE.match(t) and len(t) >= 8):
            return base64.b64decode(t + "=" * (-len(t) % 4)), "b64"
    except (binascii.Error, ValueError):
        if how != "auto":
            return None, how
    return None, "text"


def extract(r: httpx.Response, ex: Extract) -> dict[str, Any] | None:
    """{'text': str, 'bytes': bytes|None, 'encoding': str} or None when the value is absent."""
    t = raw_value(r, ex)
    if t is None:
        return None
    b, enc = decode(t, ex.decode) if ex.decode != "text" else (None, "text")
    if b is not None and ex.slice:
        lo, hi = (ex.slice + [None])[:2]
        b = b[lo:hi]
    return {"text": t, "bytes": b, "encoding": enc}


def charset_bits(texts: list[str]) -> float:
    """Upper bound on the entropy of textual tokens: length x log2(alphabet size)."""
    if not texts:
        return 0.0
    chars = set("".join(texts))
    if chars <= set("0123456789"):
        alpha = 10
    elif chars <= set("0123456789abcdef") or chars <= set("0123456789ABCDEF"):
        alpha = 16
    elif chars <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="):
        alpha = 32
    elif chars <= set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"):
        alpha = 62
    elif chars <= set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_+/="):
        alpha = 64
    else:
        alpha = max(len(chars), 2)
    return min(len(t) for t in texts) * math.log2(alpha)
