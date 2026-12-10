"""productsim: shared configuration, key storage, token signing, logging and audit trail."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

MODE = os.environ.get("PS_MODE", "secure")
STATE_DIR = Path(os.environ.get("PS_STATE_DIR", f"lab/runtime/productsim/{MODE}"))
STATE_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = Path(os.environ.get("PS_LOG_FILE", STATE_DIR / "app.log"))
AUDIT_FILE = Path(os.environ.get("PS_AUDIT_FILE", STATE_DIR / "audit.jsonl"))
DEBUG_TOKENS = os.environ.get("PS_DEBUG_TOKENS", "1") == "1"  # staging builds echo reset tokens instead of mailing them
ISSUER = "https://productsim.local"
AUDIENCE = "productsim-api"
TOKEN_TTL = 900

logging.basicConfig(filename=str(LOG_FILE), level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("productsim")
_audit_lock = threading.Lock()


def audit(event: str, user: str | None, outcome: str = "ok", key_id: str | None = None, ip: str | None = None, ua: str | None = None) -> None:
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "user": user, "event": event, "key_id": key_id, "outcome": outcome, "ip": ip, "ua": ua, "host": "productsim-" + MODE}
    with _audit_lock, open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def _load_or_create(path: Path, create) -> bytes:
    if not path.exists():
        data = create()
        path.write_bytes(data)
        path.chmod(0o600)
    return path.read_bytes()


SIGNING_KEY = serialization.load_pem_private_key(
    _load_or_create(STATE_DIR / "jwt_signing.pem", lambda: ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())), password=None)
PUBLIC_KEY = SIGNING_KEY.public_key()
_spki = PUBLIC_KEY.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
KID = hashlib.sha256(_spki).hexdigest()[:16]
NOTES_KEY = _load_or_create(STATE_DIR / "notes.key", lambda: os.urandom(32))
NOTES_KEY_ID = "notes-" + hashlib.sha256(NOTES_KEY).hexdigest()[:8]


def issue_access_token(sub: str, scope: str = "notes:rw") -> str:
    now = int(time.time())
    claims = {"sub": sub, "scope": scope, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + TOKEN_TTL, "jti": secrets.token_hex(16)}
    return jwt.encode(claims, SIGNING_KEY, algorithm="ES256", headers={"kid": KID})


def _b64u(i: int) -> str:
    return base64.urlsafe_b64encode(i.to_bytes(32, "big")).rstrip(b"=").decode()


def jwks() -> dict[str, Any]:
    n = PUBLIC_KEY.public_numbers()
    return {"keys": [{"kty": "EC", "crv": "P-256", "x": _b64u(n.x), "y": _b64u(n.y), "kid": KID, "use": "sig", "alg": "ES256"}]}
