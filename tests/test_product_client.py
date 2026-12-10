"""ProductClient / AuthManager / extract against an in-process mock product (httpx.MockTransport)."""
from __future__ import annotations

import base64
import json

import httpx
import pytest

from t3agent.targets import client as C
from t3agent.targets.extract import decode, extract
from t3agent.targets.profile import Extract, TargetProfile


def _profile(**svc):
    return TargetProfile(id="mockprod", kind="service", environment="staging", service={"base_url": "https://mock.example", **svc})


@pytest.fixture(autouse=True)
def _clean():
    C.reset_state()
    yield
    C.reset_state()


class Product:
    """Login issues tokens t1, t2, ...; /api/me accepts only the newest; /slow answers 429 once."""

    def __init__(self):
        self.n, self.seen, self.slow = 0, [], 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.seen.append((req.method, req.url.path, dict(req.headers), req.content))
        if req.url.path == "/api/login":
            body = json.loads(req.content)
            if body != {"username": "alice", "password": "s3cret"}:
                return httpx.Response(401)
            self.n += 1
            return httpx.Response(200, json={"access_token": f"t{self.n}"}, headers={"set-cookie": "sid=abc; Path=/"})
        if req.url.path == "/api/me":
            ok = req.headers.get("authorization") == f"Bearer t{self.n}"
            return httpx.Response(200 if ok else 401, json={"sub": "alice"})
        if req.url.path == "/slow":
            self.slow += 1
            return httpx.Response(429, headers={"Retry-After": "0"}) if self.slow == 1 else httpx.Response(200, text="ok")
        return httpx.Response(404)


AUTH = {"login": {"method": "POST", "path": "/api/login", "body": {"username": "${T3T_USER}", "password": "${T3T_PASS}"}, "token": {"from": "json", "path": "access_token"}}}


def test_login_from_env_and_relogin_on_401(monkeypatch):
    monkeypatch.setenv("T3T_USER", "alice")
    monkeypatch.setenv("T3T_PASS", "s3cret")
    prod = Product()
    tr = httpx.MockTransport(prod)
    prof = _profile(auth=AUTH)
    with C.ProductClient(prof, transport=tr) as pc:
        assert pc.send("GET", "/api/me").status_code == 200
        prod.n += 1  # server rotates: the cached token is now stale
        assert pc.send("GET", "/api/me").status_code == 200  # one re-login, then success
    assert [p for _, p, _, _ in prod.seen].count("/api/login") == 2
    assert C.request_stats("mockprod")["requests"] == len(prod.seen)
    assert "T3T_PASS" in C.env_refs(prof) and "s3cret" not in json.dumps(prof.model_dump())


def test_missing_env_is_an_error(monkeypatch):
    monkeypatch.delenv("T3T_USER", raising=False)
    with pytest.raises(C.MissingEnv):
        C.render({"u": "${T3T_USER}"}, {})


def test_render_single_pass_and_types(monkeypatch):
    monkeypatch.setenv("T3T_X", "{rand}")
    out = C.render({"a": "${T3T_X}", "b": "{n}", "c": "x-{n}", "d": "{none}"}, {"n": 5, "rand": "R", "none": None})
    assert out == {"a": "{rand}", "b": 5, "c": "x-5"}  # env values are not re-scanned, full placeholders keep type, None drops the field


def test_retry_after_429():
    prod = Product()
    with C.ProductClient(_profile(), transport=httpx.MockTransport(prod)) as pc:
        assert pc.send("GET", "/slow", auth=False).status_code == 200
    assert prod.slow == 2 and C.request_stats("mockprod")["by_status"] == {"429": 1, "200": 1}


def _resp(**kw):
    return httpx.Response(200, request=httpx.Request("GET", "https://x"), **kw)


def test_extract_sources_and_decoding():
    r = _resp(json={"data": "enc:v1:" + base64.urlsafe_b64encode(bytes(range(28))).rstrip(b"=").decode(), "otp": "123456", "h": "0a0b0c0d"},
              headers={"set-cookie": "sid=deadbeefcafebabe; Path=/", "x-req": "id-42"})
    e = extract(r, Extract(**{"from": "json", "path": "data", "strip_prefix": "enc:v1:", "decode": "b64url", "slice": [0, 12]}))
    assert e["bytes"] == bytes(range(12)) and e["encoding"] == "b64url"
    assert extract(r, Extract(**{"from": "cookie", "name": "sid"}))["bytes"] == bytes.fromhex("deadbeefcafebabe")
    assert extract(r, Extract(**{"from": "header", "name": "x-req", "regex": r"id-(\d+)"}))["text"] == "42"
    otp = extract(r, Extract(**{"from": "json", "path": "otp"}))
    assert otp["bytes"] is None and otp["encoding"] == "text"  # numeric codes keep charset entropy
    assert extract(r, Extract(**{"from": "json", "path": "missing"})) is None
    assert decode("0a0b0c0d") == (bytes.fromhex("0a0b0c0d"), "hex")


def test_extract_jwt_claim():
    def b(x):
        return base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    tok = f"{b({'alg': 'ES256'})}.{b({'jti': 'abcd1234abcd1234', 'sub': 'a'})}.sig"
    r = _resp(json={"access_token": tok})
    e = extract(r, Extract(**{"from": "jwt_claim", "path": "jti", "name": "access_token", "decode": "hex"}))
    assert e["bytes"] == bytes.fromhex("abcd1234abcd1234")
