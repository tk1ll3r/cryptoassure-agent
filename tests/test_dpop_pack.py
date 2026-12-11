"""DPoP protocol helpers and test pack against an in-process resource server (httpx.MockTransport)."""
from __future__ import annotations

import base64
import hashlib
import json
import time

import httpx
import jwt
import pytest

from t3agent.targets.dpop import DPoPKey, b64url, jwk_thumbprint
from t3agent.targets.profile import TargetProfile
from t3agent.tools.dynamic.dpop import DPOP_ORDER
from t3agent.tools.dynamic.suite import run_one
from t3agent.tools.dynamic.suite import TestEnv as DynEnv


def _b64url_json(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def test_dpop_key_and_proof_shape():
    key = DPoPKey.generate()
    jwk = key.jwk()
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256"
    assert jwk_thumbprint(jwk) == key.thumbprint()
    assert DPoPKey.from_jwk({**jwk, "d": b64url(key.private_key.private_numbers().private_value.to_bytes(32, "big"))}).thumbprint() == key.thumbprint()

    token = "access-token-123"
    proof = key.proof("get", "https://mock.example/api", access_token=token, nonce="n-1")
    header, claims, _ = proof.split(".")
    assert _b64url_json(header)["typ"] == "dpop+jwt" and _b64url_json(header)["jwk"] == jwk
    c = _b64url_json(claims)
    assert c["htm"] == "GET" and c["htu"] == "https://mock.example/api" and c["nonce"] == "n-1"
    assert c["ath"] == b64url(hashlib.sha256(token.encode()).digest())
    verified = jwt.decode(proof, jwt.PyJWK(jwk).key, algorithms=["ES256"], options={"verify_aud": False})
    assert verified["jti"] == c["jti"]

    none = key.proof("GET", "https://mock.example/api", alg="none")
    assert none.endswith(".") and _b64url_json(none.split(".")[0])["alg"] == "none"


def _profile() -> TargetProfile:
    return TargetProfile(
        id="dpopmock", kind="service", environment="lab",
        service={
            "base_url": "https://mock.example",
            "dpop": {
                "protected": {"method": "GET", "path": "/api/protected"},
                "token_url": "https://mock.example/token",
                "client_id_env": "DPOP_CLIENT_ID",
                "client_secret_env": "DPOP_CLIENT_SECRET",
            },
        },
    )


def _server(accept_all: bool = False):
    issued: dict[str, str] = {}
    seen_jti: set[str] = set()
    expected_htu = "https://mock.example/api/protected"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/token":
            proof = req.headers.get("DPoP")
            if not proof:
                return httpx.Response(400, json={"error": "invalid_dpop_proof"})
            try:
                hdr = jwt.get_unverified_header(proof)
                jkt = jwk_thumbprint(hdr["jwk"])
                token = f"tok-{len(issued)}-{jkt}"
                issued[token] = jkt
                return httpx.Response(200, json={"access_token": token, "token_type": "DPoP"})
            except Exception:
                return httpx.Response(400, json={"error": "invalid_dpop_proof"})

        if req.url.path == "/api/protected":
            if accept_all:
                return httpx.Response(200, json={"ok": True})
            auth = req.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ")
            if token not in issued or req.headers.get("DPoP") is None:
                return httpx.Response(401, json={"error": "invalid_token"})
            proof = req.headers["DPoP"]
            try:
                hdr = jwt.get_unverified_header(proof)
                if hdr.get("typ") != "dpop+jwt" or hdr.get("alg") != "ES256":
                    return httpx.Response(401, json={"error": "invalid_dpop_proof"})
                key = jwt.PyJWK(hdr["jwk"]).key
                claims = jwt.decode(proof, key, algorithms=["ES256"], options={"verify_aud": False})
            except Exception:
                return httpx.Response(401, json={"error": "invalid_dpop_proof"})
            if claims.get("htm") != req.method or claims.get("htu") != expected_htu:
                return httpx.Response(401, json={"error": "htm_htu_mismatch"})
            if claims.get("ath") != b64url(hashlib.sha256(token.encode()).digest()):
                return httpx.Response(401, json={"error": "ath_mismatch"})
            if not claims.get("jti") or abs(int(time.time()) - int(claims.get("iat", 0))) > 300:
                return httpx.Response(401, json={"error": "stale_or_replayed"})
            if claims["jti"] in seen_jti:
                return httpx.Response(401, json={"error": "replay"})
            seen_jti.add(claims["jti"])
            if jwk_thumbprint(hdr["jwk"]) != issued[token]:
                return httpx.Response(401, json={"error": "token_binding"})
            return httpx.Response(200, json={"ok": True})

        return httpx.Response(404)

    return httpx.MockTransport(handler)


def _transport(monkeypatch, accept_all: bool) -> httpx.MockTransport:
    monkeypatch.setenv("DPOP_CLIENT_ID", "client")
    monkeypatch.setenv("DPOP_CLIENT_SECRET", "secret")
    return _server(accept_all)


def test_pack_passes_on_a_correct_resource_server(monkeypatch):
    from t3agent.targets.adapter import CryptoApiClient

    prof = _profile()
    env = DynEnv(prof)
    transport = _transport(monkeypatch, False)
    env.client = lambda fresh=False: CryptoApiClient(prof, transport=transport)
    results = {tid: run_one(env, tid) for tid in DPOP_ORDER}
    assert results["DT-DPOP-VALID"].status == "PASS"
    bad = {tid: r.summary for tid, r in results.items() if r.status != "PASS"}
    assert not bad, bad


def test_pack_detects_a_server_that_accepts_every_proof(monkeypatch):
    from t3agent.targets.adapter import CryptoApiClient

    prof = _profile()
    env = DynEnv(prof)
    transport = _transport(monkeypatch, True)
    env.client = lambda fresh=False: CryptoApiClient(prof, transport=transport)
    results = {tid: run_one(env, tid) for tid in DPOP_ORDER}
    assert results["DT-DPOP-VALID"].status == "PASS"
    failed = {r.issues[0]["weakness"] for tid, r in results.items() if r.status == "FAIL" and r.issues}
    assert {"dpop_no_proof", "dpop_replay", "dpop_htm_mismatch", "dpop_htu_mismatch", "dpop_iat_skew",
            "dpop_jti_missing", "dpop_alg_none", "dpop_typ_confusion", "dpop_jwk_mismatch", "dpop_token_binding"} <= failed


def test_pack_skips_without_a_token_source(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    prof = _profile()
    prof.service.dpop.token_url = None
    env = DynEnv(prof)
    r = run_one(env, "DT-DPOP-VALID")
    assert r.status == "SKIP" and "token source" in r.summary
