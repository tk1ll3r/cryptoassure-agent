"""Cryptographic core of CryptoVault (lab target)."""
from __future__ import annotations

import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV

NONCE_LEN = 12  # 96-bit IV, the length recommended by SP 800-38D


def new_nonce(key_id: str) -> bytes:
    """Random 96-bit nonce from the OS CSPRNG (SP 800-38D RBG-based IV construction)."""
    return os.urandom(NONCE_LEN)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None) -> bytes:
    """Raises cryptography.exceptions.InvalidTag when the tag does not verify."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def field_encrypt(key: bytes, value: bytes, context: bytes) -> bytes:
    """Deterministic, misuse-resistant field encryption (AES-SIV, RFC 5297) so equal values can be matched."""
    return AESSIV(key).encrypt(value, [context])


def field_decrypt(key: bytes, token: bytes, context: bytes) -> bytes:
    return AESSIV(key).decrypt(token, [context])


def sign_message(private_pem: bytes, message: bytes) -> bytes:
    """ECDSA P-256 / SHA-256; the per-signature nonce k is generated inside OpenSSL."""
    sk = serialization.load_pem_private_key(private_pem, password=None)
    return sk.sign(message, ec.ECDSA(hashes.SHA256()))


def verify_signature(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    pk = serialization.load_pem_public_key(public_pem)
    try:
        pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def fingerprint(data: bytes) -> str:
    """Public fingerprint used in logs instead of secret values."""
    return hashlib.sha256(data).hexdigest()[:16]
