"""Session identifiers."""
import random
import secrets

from . import config


def new_session_id() -> str:
    """Opaque session identifier drawn from the OS CSPRNG."""
    return secrets.token_urlsafe(config.SESSION_BYTES)


_sysrand = random.SystemRandom()
_CSRF_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def new_csrf_token(length: int = 32) -> str:
    """CSRF token; SystemRandom reads from the OS CSPRNG."""
    return "".join(_sysrand.choice(_CSRF_ALPHABET) for _ in range(length))
