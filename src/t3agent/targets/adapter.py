"""Generic client for any product described by a target profile.

The dynamic test suite only talks to products through this adapter, so a new authorized
product needs a profile (endpoint templates + response field paths), not new test code.

* `crypto_api` operations (encrypt/decrypt/sign/...) for products that expose crypto functions;
* `jwt` oracle for products that only issue tokens: a valid token comes from the login flow and
  "verify" means calling a protected request and reading its status code;
* every request goes through targets/client.ProductClient (auth, rate limit, accounting).
"""
from __future__ import annotations

import base64
import json
from typing import Any

from t3agent.targets.client import ProductClient
from t3agent.targets.extract import special_field
from t3agent.targets.profile import ApiOp, TargetProfile

BINARY_FIELDS = {"nonce", "ciphertext", "plaintext", "signature", "tag", "value", "token_bytes"}
CRYPTO_OPS = ("encrypt", "decrypt", "field_encrypt", "field_decrypt", "sign", "verify", "token_issue", "token_verify", "session", "key_info", "key_rotate")


class ApiNotSupported(Exception):
    pass


def b64e(b: bytes | None) -> str | None:
    return None if b is None else base64.b64encode(b).decode()


def capabilities(profile: TargetProfile) -> set[str]:
    """What the dynamic tests can do against this target (used for SKIP decisions and --plan)."""
    caps: set[str] = set()
    svc = profile.service
    if not svc:
        return caps
    caps.add("service")
    api = svc.crypto_api
    if api:
        caps |= {op for op in CRYPTO_OPS if getattr(api, op, None) is not None}
        if api.kat_module and profile.source:
            caps.add("kat")
        if api.key_info is not None:
            caps.add("public_key")
    jwt = svc.jwt
    if jwt and jwt.protected is not None:
        caps.add("token_verify")
        if svc.auth and svc.auth.type in ("login", "oauth2_client_credentials"):
            caps.add("token_issue")
        if jwt.jwks_url:
            caps.add("public_key")
        if jwt.expired_token_env:
            caps.add("expired_token")
    if api and api.token_issue is not None:
        caps.add("expired_token")  # the lab issuer accepts a ttl
    if svc.dpop and svc.dpop.protected is not None:
        caps.add("dpop")
    if svc.business_logic:
        caps.add("business_logic")
    if svc.cors_probe:
        caps.add("cors")
    if svc.samplers:
        caps.add("samplers")
    if svc.log_files or svc.log_command:
        caps.add("logs")
    if svc.lifecycle and (svc.lifecycle.managed or svc.lifecycle.restart):
        caps.add("restart")
    return caps


class CryptoApiClient:
    def __init__(self, profile: TargetProfile, *, fresh_connections: bool = False, timeout: float | None = None, transport=None, identity_id: str = ""):
        if not profile.service:
            raise ApiNotSupported(f"target {profile.id} has no service")
        self.profile = profile
        self.api = profile.service.crypto_api
        self.jwt = profile.service.jwt
        self.base_url = profile.service.base_url.rstrip("/")
        self.pc = ProductClient(profile, fresh=fresh_connections, timeout=timeout, transport=transport, identity_id=identity_id)
        self.fresh = fresh_connections

    @property
    def calls(self) -> int:
        return self.pc.calls

    def close(self) -> None:
        self.pc.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # ------------------------------------------------------------ low level
    def op(self, name: str) -> ApiOp:
        op = getattr(self.api, name, None) if self.api else None
        if op is None:
            raise ApiNotSupported(f"{self.profile.id}: operation '{name}' not mapped")
        return op

    def supports(self, name: str) -> bool:
        return name in capabilities(self.profile)

    def call(self, name: str, **params: Any) -> dict[str, Any]:
        op = self.op(name)
        r, data = self.pc.call_op(op, params)
        out: dict[str, Any] = {"status": r.status_code, "ok": 200 <= r.status_code < 300, "raw": data if data is not None else {"_text": r.text[:2000]}}
        for logical, spec in op.response.items():
            v = special_field(r, data, spec)
            if v is not None and logical in BINARY_FIELDS and isinstance(v, str):
                try:
                    v = bytes.fromhex(v) if op.encoding == "hex" else base64.b64decode(v)
                except ValueError:
                    pass
            out[logical] = v
        return out

    # ------------------------------------------------------------ typed helpers
    def encrypt(self, plaintext: bytes, aad: bytes | None = None, key_id: str | None = None) -> dict[str, Any]:
        return self.call("encrypt", plaintext_b64=b64e(plaintext), aad_b64=b64e(aad), key_id=key_id)

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes | None = None, key_id: str | None = None) -> dict[str, Any]:
        return self.call("decrypt", nonce_b64=b64e(nonce), ciphertext_b64=b64e(ciphertext), aad_b64=b64e(aad), key_id=key_id)

    def field_encrypt(self, value: bytes, context: str = "default") -> dict[str, Any]:
        return self.call("field_encrypt", value_b64=b64e(value), context=context)

    def field_decrypt(self, token: bytes, context: str = "default") -> dict[str, Any]:
        return self.call("field_decrypt", token_b64=b64e(token), context=context)

    def sign(self, message: bytes) -> dict[str, Any]:
        return self.call("sign", message_b64=b64e(message))

    def verify(self, message: bytes, signature: bytes) -> dict[str, Any]:
        return self.call("verify", message_b64=b64e(message), signature_b64=b64e(signature))

    def token_issue(self, sub: str, scope: str = "read", ttl: int | None = None) -> dict[str, Any]:
        if self.api and self.api.token_issue is not None:
            return self.call("token_issue", sub=sub, scope=scope, ttl=ttl)
        if ttl is not None:
            return {"ok": False, "status": 0, "reason": "the product issues tokens through its login flow only (no ttl parameter)"}
        if not self.pc.auth:
            raise ApiNotSupported(f"{self.profile.id}: no token issuer and no login flow")
        self.pc.auth.invalidate()  # a fresh token for every test
        tok = self.pc.auth.current_token()
        return {"ok": bool(tok), "status": 200 if tok else 0, "token": tok}

    def token_verify(self, token: str) -> dict[str, Any]:
        if self.api and self.api.token_verify is not None:
            return self.call("token_verify", token=token)
        if not self.jwt or self.jwt.protected is None:
            raise ApiNotSupported(f"{self.profile.id}: no token verifier / protected request")
        use = self.jwt.token_in
        headers: dict[str, str] = {}
        if use.header:
            headers[use.header] = use.format.replace("{token}", token)
        if use.cookie:
            headers["Cookie"] = f"{use.cookie}={token}"
        r, _ = self.pc.call_op(self.jwt.protected, {"token": token}, auth=False, headers=headers)
        valid = r.status_code in self.jwt.valid_if_status
        return {"ok": valid, "valid": valid, "status": r.status_code}

    def unauthenticated_status(self) -> int | None:
        """Status of the protected request without any token (sanity check of the JWT oracle)."""
        if not self.jwt or self.jwt.protected is None:
            return None
        r, _ = self.pc.call_op(self.jwt.protected, {}, auth=False)
        return r.status_code

    def session(self) -> dict[str, Any]:
        return self.call("session")

    def key_info(self, key_id: str) -> dict[str, Any]:
        return self.call("key_info", key_id=key_id)

    def key_rotate(self, key_id: str) -> dict[str, Any]:
        return self.call("key_rotate", key_id=key_id)

    def public_key_pem(self, kid: str | None) -> str | None:
        """Public verification key of a token: key_info operation (lab) or the JWKS endpoint."""
        if self.api and self.api.key_info is not None and kid:
            ki = self.key_info(kid)
            pem = (ki.get("raw") or {}).get("public_pem") if ki.get("ok") else None
            if pem:
                return pem
        if self.jwt and self.jwt.jwks_url:
            r = self.pc.send("GET", self.jwt.jwks_url, auth=False)
            if r.status_code != 200:
                return None
            keys = (r.json() or {}).get("keys", [])
            k = next((k for k in keys if kid and k.get("kid") == kid), keys[0] if len(keys) == 1 else None)
            if not k:
                return None
            from cryptography.hazmat.primitives import serialization
            from jwt import PyJWK

            key = PyJWK(k).key
            pub = key.public_key() if hasattr(key, "private_bytes") else key
            return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        return None


def jwt_parts(token: str | None) -> tuple[dict[str, Any], dict[str, Any], str] | None:
    if not token or token.count(".") != 2:
        return None
    h, p, s = token.split(".")
    try:
        pad = lambda x: x + "=" * (-len(x) % 4)
        return json.loads(base64.urlsafe_b64decode(pad(h))), json.loads(base64.urlsafe_b64decode(pad(p))), s
    except (ValueError, json.JSONDecodeError):
        return None
