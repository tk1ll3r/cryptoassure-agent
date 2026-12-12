"""HTTP client for one target: credentials from environment variables, login / OAuth2 flows,
re-login on 401, optional rate limit, Retry-After on 429/503, TLS verification and request
accounting. Every dynamic test and sampler talks to a product through this class.

Requests must stay inside the engagement's authorized hosts and the service base host; a
cross-host request drops the identity's credentials. Credentials are read from the environment
at request time and are never written into profiles.
"""
from __future__ import annotations

import base64
import datetime as dt
import email.utils
import json
import os
import re
import ssl
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from t3agent.targets.extract import extract, response_json
from t3agent.targets.profile import ApiOp, TargetProfile
from t3agent.targets.surface import url_in_scope

_TOKEN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\{([a-zA-Z0-9_]+)\}")
ENV_FIELDS = ("token_env", "username_env", "password_env", "client_id_env", "client_secret_env",
              "expired_token_env", "weak_hs_secret_env")


class MissingEnv(KeyError):
    def __str__(self) -> str:
        return f"environment variable {self.args[0]} is not set (credentials are read from the environment)"


class AuthError(RuntimeError):
    pass


def env(name: str) -> str:
    v = os.environ.get(name)
    if v is None:
        raise MissingEnv(name)
    return v


def render(tpl: Any, params: dict[str, Any]) -> Any:
    """One pass over a template: ${ENV} -> environment value, {name} -> parameter.

    A string that is exactly "{name}" keeps the parameter's native type; None drops the field.
    Substituted values are never re-scanned, so secrets containing braces stay intact.
    """
    if isinstance(tpl, dict):
        out = {}
        for k, v in tpl.items():
            r = render(v, params)
            if r is not None:
                out[k] = r
        return out
    if isinstance(tpl, list):
        return [render(v, params) for v in tpl]
    if not isinstance(tpl, str):
        return tpl
    m = _TOKEN.fullmatch(tpl)
    if m:
        return env(m.group(1)) if m.group(1) else params.get(m.group(2))

    def rep(mm: re.Match) -> str:
        if mm.group(1):
            return env(mm.group(1))
        v = params.get(mm.group(2))
        return "" if v is None else str(v)

    return _TOKEN.sub(rep, tpl)


def env_refs(profile: TargetProfile) -> list[str]:
    """Names of every environment variable a profile needs (never their values)."""
    names: set[str] = set()

    def walk(o: Any, key: str = "") -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k)
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif isinstance(o, str):
            if key in ENV_FIELDS:
                names.add(o)
            for m in _TOKEN.finditer(o):
                if m.group(1):
                    names.add(m.group(1))

    walk(profile.model_dump())
    return sorted(names)


def std_params(i: int = 0) -> dict[str, Any]:
    return {"rand": os.urandom(8).hex(), "i": i, "ts": int(time.time())}


# ------------------------------------------------------------------ shared per-target state
class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / rps
        self.lock = threading.Lock()
        self.next = 0.0

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + self.interval
        if t > now:
            time.sleep(t - now)

    def slow_down(self) -> None:
        """Reduce the shared request rate after a server throttle response."""
        with self.lock:
            self.interval = max(self.interval * 2, 0.5)
            self.next = max(self.next, time.monotonic() + self.interval)


def _retry_after_seconds(value: str, fallback: float) -> float:
    raw = (value or "").strip()
    if raw.replace(".", "", 1).isdigit():
        return max(0.0, float(raw))
    if raw:
        try:
            when = email.utils.parsedate_to_datetime(raw)
            if when.tzinfo is None:
                when = when.replace(tzinfo=dt.timezone.utc)
            return max(0.0, (when - dt.datetime.now(dt.timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            pass
    return max(0.0, fallback)


_LOCK = threading.Lock()
_LIMITERS: dict[str, RateLimiter] = {}
_STATS: dict[str, dict[str, Any]] = {}
_AUTH: dict[str, "AuthManager"] = {}


def _count(target_id: str, status: int | None) -> None:
    with _LOCK:
        st = _STATS.setdefault(target_id, {"requests": 0, "by_status": {}, "transport_errors": 0})
        st["requests"] += 1
        if status is None:
            st["transport_errors"] += 1
        else:
            st["by_status"][str(status)] = st["by_status"].get(str(status), 0) + 1


def request_stats(target_id: str) -> dict[str, Any]:
    with _LOCK:
        st = _STATS.get(target_id) or {"requests": 0, "by_status": {}, "transport_errors": 0}
        return {"requests": st["requests"], "by_status": dict(st["by_status"]), "transport_errors": st["transport_errors"]}


def reset_state(target_id: str | None = None) -> None:
    with _LOCK:
        if target_id is None:
            _LIMITERS.clear()
            _STATS.clear()
            _AUTH.clear()
            return
        _LIMITERS.pop(target_id, None)
        _STATS.pop(target_id, None)
        for key in [key for key in _AUTH if key == target_id or key.startswith(f"{target_id}:")]:
            _AUTH.pop(key, None)


def _ssl_verify(profile: TargetProfile) -> bool | ssl.SSLContext:
    svc = profile.service
    verify = svc.verify_tls if svc.verify_tls is not None else not profile.is_lab
    if not (svc.ca_bundle or svc.client_cert):
        return verify
    ctx = ssl.create_default_context(cafile=str(profile.resolve(svc.ca_bundle)) if svc.ca_bundle else None)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if svc.client_cert:
        ctx.load_cert_chain(str(profile.resolve(svc.client_cert)), str(profile.resolve(svc.client_key)) if svc.client_key else None)
    return ctx


def _proxy() -> str | None:
    """One fixed egress proxy from ``T3_HTTP_PROXY``; rotation is deliberately not implemented.

    When unset, httpx keeps its normal ``HTTP_PROXY``/``HTTPS_PROXY`` environment behaviour.
    """
    value = os.environ.get("T3_HTTP_PROXY", "").strip()
    return value or None


def _session_cookies(identity_id: str) -> dict[str, str]:
    """Cookies exported by the operator after a manual login/CAPTCHA handoff.

    ``T3_SESSION_COOKIES_<IDENTITY>`` holds a JSON object of cookie name -> value.  This is a
    one-time import, not a CAPTCHA solver: the operator completes the challenge in their own
    browser and pastes the resulting session cookies.
    """
    suffix = re.sub(r"[^A-Za-z0-9]+", "_", identity_id or "default").strip("_").upper()
    raw = os.environ.get(f"T3_SESSION_COOKIES_{suffix}", "")
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


class AuthManager:
    """Credentials for one target, shared by every client and thread of a run."""

    def __init__(self, profile: TargetProfile, transport: httpx.BaseTransport | None = None, *, identity_id: str = ""):
        self.profile = profile
        if identity_id:
            identity = next((i for i in profile.service.identities if i.id == identity_id), None)
            if identity is None:
                raise ValueError(f"identity '{identity_id}' is not configured for target '{profile.id}'")
            self.spec = identity.auth
        else:
            self.spec = profile.service.auth
        self.transport = transport
        self.lock = threading.Lock()
        self.token: str | None = None
        self.cookies: dict[str, str] = _session_cookies(identity_id)
        self.logins = 0
        self.last_login: dict[str, Any] = {}

    @property
    def interactive(self) -> bool:
        return self.spec.type in ("login", "oauth2_client_credentials")

    def _client(self) -> httpx.Client:
        svc = self.profile.service
        return httpx.Client(base_url=svc.base_url.rstrip("/"), headers=render(svc.headers, {}), timeout=svc.timeout_s, verify=_ssl_verify(self.profile), transport=self.transport, proxy=_proxy())

    def login(self) -> dict[str, Any]:
        with self.lock:
            sp = self.spec
            with self._client() as c:
                if sp.type == "login" and sp.login:
                    op = sp.login
                    params = std_params()
                    body = render(op.body, params) if op.body is not None else None
                    form = render(op.form, params) if op.form is not None else None
                    r = c.request(op.method, render(op.path, params), json=body if form is None else None, data=form, params=render(op.query, params) or None, headers=render(op.headers, params))
                    _count(self.profile.id, r.status_code)
                    if not 200 <= r.status_code < 400:
                        raise AuthError(f"login failed: HTTP {r.status_code}")
                    ex = extract(r, op.token) if op.token else None
                    tok = ex["text"] if ex else None
                    if op.token and not tok:
                        raise AuthError("login response carried no token at the configured location")
                    self.token = tok
                    self.cookies = {k: v for k, v in c.cookies.items()}
                elif sp.type == "oauth2_client_credentials" and sp.oauth2:
                    o = sp.oauth2
                    form = {"grant_type": "client_credentials", "client_id": env(o.client_id_env), "client_secret": env(o.client_secret_env)}
                    if o.scope:
                        form["scope"] = o.scope
                    if o.audience:
                        form["audience"] = o.audience
                    r = c.post(o.token_url, data=form)
                    _count(self.profile.id, r.status_code)
                    if r.status_code != 200:
                        raise AuthError(f"token endpoint returned HTTP {r.status_code}")
                    self.token = (response_json(r) or {}).get("access_token")
                    if not self.token:
                        raise AuthError("token endpoint response has no access_token")
            self.logins += 1
            self.last_login = {"at": time.time(), "token": bool(self.token), "cookies": sorted(self.cookies)}
            return self.last_login

    def invalidate(self) -> None:
        with self.lock:
            self.token = None
            self.cookies = {}

    def ensure(self) -> None:
        if self.interactive and not self.token and not self.cookies:
            self.login()

    def current_token(self) -> str | None:
        self.ensure()
        return self.token

    def apply(self) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        """(headers, cookies, query) for one authenticated request."""
        sp = self.spec
        if sp.type == "headers":
            return render(sp.headers, {}), dict(self.cookies), {}
        if sp.type == "bearer":
            return {"Authorization": f"Bearer {env(sp.token_env)}"}, dict(self.cookies), {}
        if sp.type == "basic":
            cred = base64.b64encode(f"{env(sp.username_env)}:{env(sp.password_env)}".encode()).decode()
            return {"Authorization": f"Basic {cred}"}, dict(self.cookies), {}
        if not self.interactive:
            return {}, dict(self.cookies), {}
        self.ensure()
        h, ck, q = {}, dict(self.cookies), {}
        use = sp.login.use_as if sp.login else None
        if self.token:
            if use is None or use.header:
                h[(use.header if use else "Authorization")] = (use.format if use else "Bearer {token}").replace("{token}", self.token)
            if use and use.cookie:
                ck[use.cookie] = self.token
            if use and use.query:
                q[use.query] = self.token
        return h, ck, q


def get_auth(profile: TargetProfile, transport: httpx.BaseTransport | None = None, *, identity_id: str = "") -> AuthManager | None:
    if not profile.service:
        return None
    if identity_id:
        identity = next((i for i in profile.service.identities if i.id == identity_id), None)
        if identity is None:
            raise ValueError(f"identity '{identity_id}' is not configured for target '{profile.id}'")
        sp = identity.auth
    else:
        sp = profile.service.auth
    if not sp or sp.type == "none":
        return AuthManager(profile, transport, identity_id=identity_id) if _session_cookies(identity_id) else None
    with _LOCK:
        auth_key = f"{profile.id}:{identity_id or 'default'}"
        a = _AUTH.get(auth_key)
        if a is None:
            a = _AUTH[auth_key] = AuthManager(profile, transport, identity_id=identity_id)
        return a


class ProductClient:
    def __init__(self, profile: TargetProfile, *, fresh: bool = False, timeout: float | None = None, transport: httpx.BaseTransport | None = None, use_auth: bool = True, identity_id: str = "", enforce_scope: bool = True):
        if not profile.service:
            raise ValueError(f"target {profile.id} has no service")
        self.profile = profile
        self.svc = profile.service
        self.identity_id = identity_id
        self.enforce_scope = enforce_scope
        self.base_url = self.svc.base_url.rstrip("/")
        headers = render(self.svc.headers, {})
        limits = httpx.Limits()
        if fresh:
            headers["Connection"] = "close"
            limits = httpx.Limits(max_keepalive_connections=0)
        self.client = httpx.Client(base_url=self.base_url, headers=headers, timeout=timeout or self.svc.timeout_s, verify=_ssl_verify(profile), transport=transport, limits=limits, proxy=_proxy())
        self.auth = get_auth(profile, transport, identity_id=identity_id) if use_auth else None
        self.limiter = None
        if self.svc.rate_limit_rps:
            with _LOCK:
                self.limiter = _LIMITERS.setdefault(profile.id, RateLimiter(self.svc.rate_limit_rps))
        self.calls = 0

    def close(self) -> None:
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _absolute_url(self, url: str) -> str:
        return urljoin(self.base_url + "/", url)

    def _scope_ok(self, url: str) -> bool:
        eng = self.profile.engagement
        return url_in_scope(self._absolute_url(url), self.base_url,
                            scope_hosts=eng.scope_hosts if eng else None)

    def send(self, method: str, url: str, *, json: Any = None, data: Any = None, params: dict | None = None, headers: dict | None = None, auth: bool = True) -> httpx.Response:
        absolute = self._absolute_url(url)
        if self.enforce_scope and not self._scope_ok(url):
            raise ValueError(f"request to '{absolute}' is outside the authorized service scope")
        cross_host = (urlsplit(absolute).hostname or "").lower() != (urlsplit(self.base_url).hostname or "").lower()
        relogged, retries = False, 0
        while True:
            h, q = {}, dict(params or {})
            if auth and self.auth and not cross_host:
                ah, ac, aq = self.auth.apply()
                h.update(ah)
                q.update(aq)
                if ac:
                    self.client.cookies.update(ac)
            h.update(headers or {})
            if self.limiter:
                self.limiter.wait()
            try:
                r = self.client.request(method.upper(), url, json=json, data=data, params=q or None, headers=h)
            except httpx.HTTPError:
                _count(self.profile.id, None)
                raise
            _count(self.profile.id, r.status_code)
            self.calls += 1
            if auth and self.auth and self.auth.interactive and not relogged and r.status_code in self.auth.spec.relogin_on:
                relogged = True
                self.auth.invalidate()
                self.client.cookies.clear()
                continue
            if r.status_code in (429, 503) and retries < self.svc.retry_429:
                ra = r.headers.get("Retry-After", "")
                delay = _retry_after_seconds(ra, 2.0 ** retries)
                with _LOCK:
                    self.limiter = _LIMITERS.setdefault(
                        self.profile.id, self.limiter or RateLimiter(self.svc.rate_limit_rps or 1.0)
                    )
                self.limiter.slow_down()
                time.sleep(delay)
                retries += 1
                continue
            return r

    def call_op(self, op: ApiOp, params: dict[str, Any] | None = None, *, auth: bool | None = None, headers: dict[str, str] | None = None) -> tuple[httpx.Response, Any]:
        p = {**std_params(), **(params or {})}
        body = render(op.body, p) if op.body is not None else None
        form = render(op.form, p) if op.form is not None else None
        hdrs = {**(render(op.headers, p) if op.headers else {}), **(headers or {})}
        is_get = op.method.upper() in ("GET", "HEAD", "DELETE")
        r = self.send(op.method, render(op.path, p), json=None if (is_get or form is not None) else body, data=form, params=render(op.query, p) if op.query else None, headers=hdrs, auth=op.auth if auth is None else auth)
        return r, response_json(r)

    def health(self) -> dict[str, Any]:
        path = self.svc.health_path or "/"
        try:
            r = self.send("GET", path, auth=False)
            return {"ok": r.status_code < 500 and (r.status_code == 200 or not self.svc.health_path), "status": r.status_code, "path": path}
        except httpx.HTTPError as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}", "path": path}
