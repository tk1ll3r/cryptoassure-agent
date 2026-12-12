"""Purpose-built insecure/secure API fixture for stateful discovery benchmarks.

Start two isolated processes with T3_DEEP_FIXTURE_MODE=flawed|secure. The fixture is intended
for localhost only and uses disposable in-memory data.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Cookie, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MODE = os.environ.get("T3_DEEP_FIXTURE_MODE", "flawed").lower()
if MODE not in {"flawed", "secure"}:
    raise RuntimeError("T3_DEEP_FIXTURE_MODE must be 'flawed' or 'secure'")
FLAWED = MODE == "flawed"
JWT_SECRET = b"deepfixture-weak-secret" if FLAWED else secrets.token_bytes(32)
USERS = {
    "alice": (os.environ.get("DEEPFIXTURE_A_PASS", "alice-test-password"), "user"),
    "bob": (os.environ.get("DEEPFIXTURE_B_PASS", "bob-test-password"), "user"),
    "admin": (os.environ.get("DEEPFIXTURE_ADMIN_PASS", "admin-test-password"), "admin"),
}
CLIENTS = {
    os.environ.get("DEEPFIXTURE_CLIENT_ID", "deepfixture-client"):
        (os.environ.get("DEEPFIXTURE_CLIENT_SECRET", "local-client-secret"), "alice")
}
KEYS: dict[str, dict] = {
    "key-alice-1": {"id": "key-alice-1", "owner": "alice", "key": secrets.token_bytes(32), "version": 1}
}
NONCE_COUNTER = 0
USED_JTIS: set[str] = set()
QUOTA: dict[str, int] = {}
QUOTA_LOCK = asyncio.Lock()
app = FastAPI(title="t3 deep-discovery fixture", version="1.0")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except Exception:
        raise HTTPException(400, "invalid base64 field")


def _token(subject: str, role: str, *, cnf: dict | None = None) -> str:
    claims = {"sub": subject, "role": role, "iat": int(time.time()),
              "exp": datetime.now(timezone.utc) + timedelta(minutes=10)}
    if cnf:
        claims["cnf"] = cnf
    return jwt.encode(claims, JWT_SECRET, algorithm="HS256")


def _principal(authorization: str | None, session: str | None = None) -> dict:
    if not authorization and session:
        authorization = f"Bearer {session}"
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "bearer token required")
    try:
        return jwt.decode(authorization.split(None, 1)[1], JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid bearer token")


def _jwk_public(jwk: dict) -> tuple[ec.EllipticCurvePublicKey, str]:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise HTTPException(401, "unsupported DPoP key")
    try:
        def number(name: str) -> int:
            raw = str(jwk[name])
            return int.from_bytes(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)), "big")
        public = ec.EllipticCurvePublicNumbers(number("x"), number("y"), ec.SECP256R1()).public_key()
        thumb = base64.urlsafe_b64encode(hashlib.sha256(
            json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, sort_keys=True, separators=(",", ":")).encode()
        ).digest()).rstrip(b"=").decode()
        return public, thumb
    except Exception:
        raise HTTPException(401, "invalid DPoP public key")


def _verify_dpop(proof: str | None, request: Request, token: str | None = None, *, consume_jti: bool = True) -> tuple[dict, str]:
    if not proof:
        raise HTTPException(401, "DPoP proof required")
    try:
        header = jwt.get_unverified_header(proof)
        jwk = header["jwk"]
        public, thumb = _jwk_public(jwk)
        claims = jwt.decode(proof, public, algorithms=["ES256"], options={"verify_aud": False})
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "invalid DPoP proof")
    if header.get("typ") != "dpop+jwt":
        raise HTTPException(401, "invalid DPoP typ")
    if claims.get("htm") != request.method.upper() or claims.get("htu") != str(request.url).split("?", 1)[0]:
        raise HTTPException(401, "DPoP request binding mismatch")
    if abs(int(time.time()) - int(claims.get("iat", 0))) > 300 or not claims.get("jti"):
        raise HTTPException(401, "stale DPoP proof")
    if token:
        expected = base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).rstrip(b"=").decode()
        if claims.get("ath") != expected:
            raise HTTPException(401, "DPoP access-token hash mismatch")
    jti = str(claims["jti"])
    if not FLAWED and consume_jti:
        if jti in USED_JTIS:
            raise HTTPException(401, "DPoP proof replay")
        USED_JTIS.add(jti)
    return claims, thumb


def _can_access(key: dict, principal: dict) -> bool:
    return FLAWED or key["owner"] == principal.get("sub") or principal.get("role") == "admin"


@app.middleware("http")
async def fixture_cors(request: Request, call_next):
    host = (request.url.hostname or "").lower()
    try:
        local_client = bool(request.client and ipaddress.ip_address(request.client.host).is_loopback)
    except ValueError:
        local_client = False
    if host not in {"localhost", "127.0.0.1", "::1"} or not local_client:
        return JSONResponse({"detail": "loopback-only fixture"}, status_code=403)
    origin = request.headers.get("origin")
    if request.method == "OPTIONS":
        response = JSONResponse({}, status_code=204)
    else:
        response = await call_next(request)
    if origin:
        if FLAWED:
            response.headers["access-control-allow-origin"] = origin
            response.headers["access-control-allow-credentials"] = "true"
        elif origin in {"http://localhost:3000", "http://127.0.0.1:3000"}:
            response.headers["access-control-allow-origin"] = origin
            response.headers["access-control-allow-credentials"] = "true"
        response.headers["vary"] = "Origin"
        response.headers["access-control-allow-methods"] = "GET, POST, OPTIONS"
        response.headers["access-control-allow-headers"] = "Authorization, Content-Type, DPoP"
    return response


@app.get("/healthz")
async def health():
    return {"ok": True, "mode": MODE}


@app.post("/api/login")
async def login(request: Request, response: Response):
    body = await request.json()
    user = str(body.get("username") or "")
    password, role = USERS.get(user, ("", ""))
    if not password or body.get("password") != password:
        raise HTTPException(401, "invalid credentials")
    token = _token(user, role)
    response.set_cookie("session", token, httponly=True, secure=True, samesite="none", max_age=600)
    return {"access_token": token, "token_type": "Bearer", "expires_in": 600}


@app.get("/api/me")
async def me(authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    return _principal(authorization, session)


@app.get("/api/admin/whoami")
async def admin_whoami(authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    if principal.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    return {"subject": principal["sub"], "role": principal["role"]}


@app.post("/api/keys")
async def create_key(authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    key_id = "key-" + secrets.token_urlsafe(12)
    KEYS[key_id] = {"id": key_id, "owner": principal["sub"], "key": secrets.token_bytes(32), "version": 1}
    return {"id": key_id, "owner": principal["sub"], "version": 1}


@app.get("/api/keys/{key_id}")
async def get_key(key_id: str, authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    key = KEYS.get(key_id)
    if not key:
        raise HTTPException(404, "key not found")
    if not _can_access(key, principal):
        raise HTTPException(404, "key not found")
    return {"id": key_id, "owner": key["owner"], "version": key["version"], "algorithm": "AES-256-GCM"}


@app.post("/api/crypto/encrypt")
async def encrypt(request: Request, authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    global NONCE_COUNTER
    principal = _principal(authorization, session)
    body = await request.json()
    key_id = str(body.get("key_id") or "key-alice-1")
    key = KEYS.get(key_id)
    if not key or not _can_access(key, principal):
        raise HTTPException(404, "key not found")
    plaintext = _b64d(str(body.get("plaintext_b64") or ""))
    aad_raw = body.get("aad_b64")
    aad = _b64d(str(aad_raw)) if aad_raw else key_id.encode()
    if FLAWED:
        # A fixed nonce makes repeated encryption under this key deterministic and leaks GCM's
        # XOR relation; local fixture only.
        nonce = b"\x00" * 12
    else:
        nonce = secrets.token_bytes(12)
    encrypted = AESGCM(key["key"]).encrypt(nonce, plaintext, aad)
    return {"key_id": key_id, "nonce": _b64e(nonce), "ciphertext": _b64e(encrypted)}


@app.post("/api/crypto/decrypt")
async def decrypt(request: Request, authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    body = await request.json()
    key_id = str(body.get("key_id") or "key-alice-1")
    key = KEYS.get(key_id)
    if not key or not _can_access(key, principal):
        raise HTTPException(404, "key not found")
    aad_raw = body.get("aad_b64")
    aad = _b64d(str(aad_raw)) if aad_raw else key_id.encode()
    try:
        plaintext = AESGCM(key["key"]).decrypt(
            _b64d(str(body.get("nonce_b64") or "")),
            _b64d(str(body.get("ciphertext_b64") or "")),
            aad,
        )
    except Exception:
        raise HTTPException(400, "ciphertext authentication failed")
    return {"plaintext_b64": _b64e(plaintext), "key_id": key_id}


@app.post("/api/admin/keys/{key_id}/rotate")
async def rotate_key(key_id: str, authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    key = KEYS.get(key_id)
    if not key:
        raise HTTPException(404, "key not found")
    if not FLAWED and principal.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    key["key"] = secrets.token_bytes(32)
    key["version"] += 1
    return {"id": key_id, "version": key["version"]}


@app.post("/oauth/token")
async def oauth_token(request: Request):
    form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
    client_id = (form.get("client_id") or [""])[0]
    client_secret = (form.get("client_secret") or [""])[0]
    configured = CLIENTS.get(client_id)
    if not configured or not secrets.compare_digest(client_secret, configured[0]):
        raise HTTPException(401, "invalid client credentials")
    proof = request.headers.get("dpop")
    _, thumb = _verify_dpop(proof, request, consume_jti=False)
    return {"access_token": _token(configured[1], "user", cnf={"jkt": thumb}),
            "token_type": "DPoP", "expires_in": 300}


@app.get("/api/dpop/resource")
async def dpop_resource(request: Request, authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    token = authorization.split(None, 1)[1]
    proof, thumb = _verify_dpop(request.headers.get("dpop"), request, token)
    if (principal.get("cnf") or {}).get("jkt") != thumb:
        raise HTTPException(401, "DPoP key does not match token binding")
    return {"subject": principal["sub"], "scope": "fixture:read", "jti": proof["jti"]}


@app.post("/api/quota/consume")
async def consume_quota(authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    principal = _principal(authorization, session)
    user = str(principal["sub"])
    if FLAWED:
        current = QUOTA.get(user, 0)
        await asyncio.sleep(0.02)
        if current >= 1:
            raise HTTPException(429, "quota exhausted")
        QUOTA[user] = current + 1
    else:
        async with QUOTA_LOCK:
            current = QUOTA.get(user, 0)
            if current >= 1:
                raise HTTPException(429, "quota exhausted")
            QUOTA[user] = current + 1
    return {"consumed": QUOTA[user], "limit": 1}


@app.post("/api/fixture/reset")
async def reset_fixture(authorization: str | None = Header(default=None), session: str | None = Cookie(default=None)):
    global NONCE_COUNTER
    principal = _principal(authorization, session)
    if principal.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    KEYS.clear()
    KEYS["key-alice-1"] = {"id": "key-alice-1", "owner": "alice", "key": secrets.token_bytes(32), "version": 1}
    QUOTA.clear()
    USED_JTIS.clear()
    NONCE_COUNTER = 0
    return {"reset": True, "mode": MODE}
