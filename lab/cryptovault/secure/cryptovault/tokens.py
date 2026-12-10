"""JWT issuing / verification (ES256)."""
from __future__ import annotations

import secrets
import time

import jwt

from . import config


def issue(private_pem: bytes, sub: str, scope: str, ttl: int | None = None) -> str:
    now = int(time.time())
    claims = {
        "iss": config.TOKEN_ISSUER,
        "aud": config.TOKEN_AUDIENCE,
        "sub": sub,
        "scope": scope,
        "iat": now,
        "exp": now + (config.TOKEN_TTL_S if ttl is None else int(ttl)),
        "jti": secrets.token_hex(16),
    }
    return jwt.encode(claims, private_pem, algorithm="ES256", headers={"kid": config.JWT_KEY_ID})


def verify(public_pem: bytes, token: str) -> dict:
    return jwt.decode(
        token,
        public_pem,
        algorithms=["ES256"],
        audience=config.TOKEN_AUDIENCE,
        issuer=config.TOKEN_ISSUER,
    )
