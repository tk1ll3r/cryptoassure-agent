"""productsim security primitives - reference implementation."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_session_id() -> str:
    return secrets.token_urlsafe(32)


def new_csrf_token(session_id: str) -> str:
    return secrets.token_urlsafe(32)


def new_reset_token() -> str:
    return secrets.token_urlsafe(32)


def new_api_key() -> str:
    return "psk_" + secrets.token_hex(32)


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or os.urandom(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def check_password(password: str, salt: bytes, digest: bytes) -> bool:
    return hmac.compare_digest(hash_password(password, salt)[1], digest)


class NotesCipher:
    def __init__(self, key: bytes):
        self.aead = AESGCM(key)

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        return self.aead.decrypt(blob[:12], blob[12:], aad)


def verify_access_token(token: str, public_key, audience: str, issuer: str) -> dict:
    return jwt.decode(token, public_key, algorithms=["ES256"], audience=audience, issuer=issuer)


def reset_log_line(user: str, token: str) -> str:
    return f"password reset requested user={user}"
