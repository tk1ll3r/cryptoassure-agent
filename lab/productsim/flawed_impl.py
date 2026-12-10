"""productsim security primitives - deliberately flawed (lab fixture, ground truth in ground_truth.yaml)."""
from __future__ import annotations

import hashlib
import random
import threading
import time

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_session_id() -> str:
    random.seed(int(time.time()))  # P1: clock-seeded PRNG
    return "%032x" % random.getrandbits(128)


def new_csrf_token(session_id: str) -> str:
    return hashlib.md5(session_id.encode()).hexdigest()[:16]  # P2: derived from the session id, 64 bits


def new_reset_token() -> str:
    return "%08x" % random.getrandbits(32)  # P3: 32-bit token from a non-crypto PRNG


def new_api_key() -> str:
    return "psk_" + random.getrandbits(128).to_bytes(16, "big").hex()  # P4: MT19937 output


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    return b"", hashlib.md5(password.encode()).digest()  # P5: fast unsalted hash


def check_password(password: str, salt: bytes, digest: bytes) -> bool:
    return hash_password(password)[1] == digest


class NotesCipher:
    def __init__(self, key: bytes):
        self.aead = AESGCM(key)
        self.counter = 0  # P6: nonce counter kept in memory only
        self.lock = threading.Lock()

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        with self.lock:
            nonce = self.counter.to_bytes(12, "big")
            self.counter += 1
        return nonce + self.aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        return self.aead.decrypt(blob[:12], blob[12:], aad)


def verify_access_token(token: str, public_key, audience: str, issuer: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})  # P7: signature (and expiry) not verified


def reset_log_line(user: str, token: str) -> str:
    return f"password reset requested user={user} token={token}"  # P8: secret written to the log
