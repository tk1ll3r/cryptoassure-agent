"""CryptoVault REST API (lab target for NT219 Topic 03)."""
from __future__ import annotations

import base64
import os

import jwt
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from . import config, crypto_core, keyring, logutil, session, tokens

app = FastAPI(title="CryptoVault (lab target)", version="1.0")
logutil.setup()


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str | None) -> bytes | None:
    if s is None or s == "":
        return None
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise HTTPException(400, "invalid base64")


def _key_error(e: Exception):
    if isinstance(e, keyring.KeyNotFound):
        raise HTTPException(404, f"unknown key {e}")
    raise HTTPException(409, str(e))


class EncryptReq(BaseModel):
    plaintext_b64: str
    aad_b64: str | None = None
    key_id: str | None = None


class DecryptReq(BaseModel):
    nonce_b64: str
    ciphertext_b64: str
    aad_b64: str | None = None
    key_id: str | None = None


class FieldReq(BaseModel):
    value_b64: str
    context: str = "default"


class FieldDecReq(BaseModel):
    token_b64: str
    context: str = "default"


class SignReq(BaseModel):
    message_b64: str


class VerifyReq(BaseModel):
    message_b64: str
    signature_b64: str


class TokenReq(BaseModel):
    sub: str
    scope: str = "read"
    ttl: int | None = None


class TokenVerifyReq(BaseModel):
    token: str


@app.get("/healthz")
def healthz():
    return {"ok": True, "instance": config.INSTANCE, "pid": os.getpid()}


@app.post("/v1/encrypt")
def encrypt(req: EncryptReq):
    try:
        key_id, key = keyring.data_key(req.key_id)
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    pt = b64d(req.plaintext_b64) or b""
    aad = b64d(req.aad_b64)
    nonce = crypto_core.new_nonce(key_id)
    ct = crypto_core.aead_encrypt(key, nonce, pt, aad)
    logutil.audit_encrypt(key_id, nonce, len(pt))
    return {"key_id": key_id, "alg": "AES-256-GCM", "nonce_b64": b64e(nonce), "ciphertext_b64": b64e(ct)}


@app.post("/v1/decrypt")
def decrypt(req: DecryptReq):
    try:
        key_id, key = keyring.data_key(req.key_id)
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    try:
        pt = crypto_core.aead_decrypt(key, b64d(req.nonce_b64) or b"", b64d(req.ciphertext_b64) or b"", b64d(req.aad_b64))
    except (InvalidTag, ValueError):
        raise HTTPException(400, "authentication failed")
    return {"key_id": key_id, "plaintext_b64": b64e(pt)}


@app.post("/v1/fields/encrypt")
def field_encrypt(req: FieldReq):
    try:
        key = keyring.field_key()
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    token = crypto_core.field_encrypt(key, b64d(req.value_b64) or b"", req.context.encode())
    return {"token_b64": b64e(token)}


@app.post("/v1/fields/decrypt")
def field_decrypt(req: FieldDecReq):
    try:
        key = keyring.field_key()
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    try:
        value = crypto_core.field_decrypt(key, b64d(req.token_b64) or b"", req.context.encode())
    except (InvalidTag, ValueError):
        raise HTTPException(400, "authentication failed")
    return {"value_b64": b64e(value)}


@app.post("/v1/sign")
def sign(req: SignReq):
    try:
        pem = keyring.signing_key_pem()
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    sig = crypto_core.sign_message(pem, b64d(req.message_b64) or b"")
    return {"key_id": config.SIGN_KEY_ID, "alg": "ECDSA-P256-SHA256", "signature_b64": b64e(sig)}


@app.post("/v1/verify")
def verify(req: VerifyReq):
    try:
        pub = keyring.public_pem(config.SIGN_KEY_ID)
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    ok = crypto_core.verify_signature(pub, b64d(req.message_b64) or b"", b64d(req.signature_b64) or b"")
    return {"valid": ok}


@app.post("/v1/token/issue")
def token_issue(req: TokenReq):
    try:
        pem = keyring.jwt_private_pem()
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    return {"token": tokens.issue(pem, req.sub, req.scope, req.ttl)}


@app.post("/v1/token/verify")
def token_verify(req: TokenVerifyReq):
    try:
        pub = keyring.public_pem(config.JWT_KEY_ID)
    except (keyring.KeyNotFound, keyring.KeyNotUsable) as e:
        _key_error(e)
    try:
        claims = tokens.verify(pub, req.token)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid token: {type(e).__name__}")
    return {"valid": True, "claims": claims}


@app.get("/v1/session-id")
def session_id():
    return {"session_id": session.new_session_id()}


@app.get("/v1/csrf-token")
def csrf_token():
    return {"csrf_token": session.new_csrf_token()}


@app.get("/v1/keys/{key_id}")
def key_info(key_id: str):
    try:
        d = keyring.describe(key_id)
    except keyring.KeyNotFound as e:
        _key_error(e)
    d.pop("material_hex", None)
    d.pop("private_pem", None)
    return d


@app.post("/v1/keys/{key_id}/rotate")
def key_rotate(key_id: str):
    try:
        d = keyring.rotate(key_id)
    except keyring.KeyNotFound as e:
        _key_error(e)
    d.pop("material_hex", None)
    d.pop("private_pem", None)
    return d
