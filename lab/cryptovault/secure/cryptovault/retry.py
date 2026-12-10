"""Retry helper for calls to the KMS."""
import random
import time


def backoff_delay(attempt: int, base: float = 0.05, cap: float = 2.0) -> float:
    """Exponential backoff with full jitter (non-security use of `random`)."""
    return random.uniform(0, min(cap, base * (2 ** attempt)))


def with_retry(fn, attempts: int = 4):
    last = None
    for i in range(attempts):
        try:
            return fn()
        except Exception as e:  # network hiccup to the KMS
            last = e
            time.sleep(backoff_delay(i))
    raise last
