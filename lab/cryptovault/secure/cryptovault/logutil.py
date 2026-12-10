"""Operational logging (never logs key material or plaintext)."""
import logging

from . import config

log = logging.getLogger("cryptovault")


def setup() -> None:
    if config.LOG_FILE and not log.handlers:
        h = logging.FileHandler(config.LOG_FILE)
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        log.addHandler(h)
        log.setLevel(logging.INFO)


def audit_encrypt(key_id: str, nonce: bytes, n_bytes: int) -> None:
    log.info("encrypt key_id=%s nonce=%s bytes=%d", key_id, nonce.hex(), n_bytes)
