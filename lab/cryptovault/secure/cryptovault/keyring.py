"""Key access through the KMS (keys cached briefly in memory, never written to disk)."""
from __future__ import annotations

import threading
import time

import httpx

from . import config
from .retry import with_retry


class KeyNotFound(Exception):
    pass


class KeyNotUsable(Exception):
    pass


_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()
_client = httpx.Client(
    base_url=config.KMS_URL,
    timeout=5.0,
    headers={"X-Principal": config.PRINCIPAL, "X-Region": config.REGION, "X-Host": config.HOSTNAME, "User-Agent": "cryptovault/1.0"},
)


def key_record(key_id: str) -> dict:
    """Metadata + material for a key (the lab KMS releases material to the service principal)."""
    now = time.time()
    with _lock:
        hit = _cache.get(key_id)
        if hit and now - hit[0] < config.KEY_CACHE_TTL_S:
            return hit[1]
    r = with_retry(lambda: _client.post(f"/kms/keys/{key_id}/material"))
    if r.status_code == 404:
        raise KeyNotFound(key_id)
    if r.status_code == 403:
        raise KeyNotUsable(f"access to {key_id} denied")
    r.raise_for_status()
    rec = r.json()
    with _lock:
        _cache[key_id] = (now, rec)
    return rec


def describe(key_id: str) -> dict:
    r = with_retry(lambda: _client.get(f"/kms/keys/{key_id}"))
    if r.status_code == 404:
        raise KeyNotFound(key_id)
    r.raise_for_status()
    return r.json()


def rotate(key_id: str) -> dict:
    r = _client.post(f"/kms/keys/{key_id}/rotate")
    if r.status_code == 404:
        raise KeyNotFound(key_id)
    r.raise_for_status()
    with _lock:
        _cache.pop(key_id, None)
    return r.json()


def check_usable(rec: dict) -> None:
    """Reject keys that are not active or are past their cryptoperiod (SP 800-57)."""
    if rec.get("state") != "active":
        raise KeyNotUsable(f"key {rec.get('key_id')} is {rec.get('state')}")
    exp = rec.get("expires_at")
    if exp is not None and float(exp) < time.time():
        raise KeyNotUsable(f"key {rec.get('key_id')} expired")


def data_key(key_id: str | None = None) -> tuple[str, bytes]:
    key_id = key_id or config.DATA_KEY_ID
    rec = key_record(key_id)
    check_usable(rec)
    return key_id, bytes.fromhex(rec["material_hex"])


def field_key() -> bytes:
    """Key for deterministic field encryption, fetched from the KMS."""
    rec = key_record(config.FIELD_KEY_ID)
    check_usable(rec)
    return bytes.fromhex(rec["material_hex"])


def signing_key_pem() -> bytes:
    rec = key_record(config.SIGN_KEY_ID)
    check_usable(rec)
    return rec["private_pem"].encode()


def jwt_private_pem() -> bytes:
    rec = key_record(config.JWT_KEY_ID)
    check_usable(rec)
    return rec["private_pem"].encode()


def public_pem(key_id: str) -> bytes:
    return describe(key_id)["public_pem"].encode()
