"""DPoP (RFC 9449) primitives: proof-of-possession keys and proof construction.

These helpers are protocol-level and target-independent; the decisions (which mutation to try,
what a rejection means) live in the dynamic test pack.  A proof is a JWS with header
``typ=dpop+jwt``, the public key in ``jwk`` and claims ``htm``/``htu``/``iat``/``jti`` (plus
``ath``/``nonce`` when required).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint (the value a token's ``cnf.jkt`` must match)."""
    canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True).encode()
    return b64url(hashlib.sha256(canonical).digest())


@dataclass
class DPoPKey:
    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> "DPoPKey":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_jwk(cls, jwk: dict[str, Any]) -> "DPoPKey":
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or not jwk.get("d"):
            raise ValueError("expected a private P-256 JWK with 'd'")
        raw = base64.urlsafe_b64decode(str(jwk["d"]) + "=" * (-len(str(jwk["d"])) % 4))
        return cls(ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1()))

    def jwk(self) -> dict[str, Any]:
        n = self.private_key.public_key().public_numbers()

        def fixed(v: int) -> str:
            return b64url(v.to_bytes(32, "big"))

        return {"kty": "EC", "crv": "P-256", "x": fixed(n.x), "y": fixed(n.y)}

    def thumbprint(self) -> str:
        return jwk_thumbprint(self.jwk())

    def public_pem(self) -> bytes:
        return self.private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def proof(
        self,
        htm: str,
        htu: str,
        *,
        access_token: str | None = None,
        nonce: str | None = None,
        iat: int | None = None,
        jti: str | None = None,
        alg: str = "ES256",
        typ: str = "dpop+jwt",
        jwk: dict[str, Any] | None = None,
        sign_key: Any | None = None,
        extra_claims: dict[str, Any] | None = None,
        omit: tuple[str, ...] = (),
    ) -> str:
        header = {"typ": typ, "alg": alg, "jwk": jwk or self.jwk()}
        claims: dict[str, Any] = {
            "htm": htm.upper(),
            "htu": htu,
            "iat": int(iat if iat is not None else time.time()),
            "jti": jti or secrets.token_urlsafe(16),
        }
        if access_token:
            claims["ath"] = b64url(hashlib.sha256(access_token.encode()).digest())
        if nonce:
            claims["nonce"] = nonce
        if extra_claims:
            claims.update(extra_claims)
        for name in omit:
            claims.pop(name, None)
        if alg == "none":
            return f"{b64url(json.dumps(header, separators=(',', ':')).encode())}.{b64url(json.dumps(claims, separators=(',', ':')).encode())}."
        return jwt.encode(claims, sign_key if sign_key is not None else self.private_key, algorithm=alg, headers=header)
