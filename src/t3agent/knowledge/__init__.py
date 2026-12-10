"""Static knowledge: weakness taxonomy, remediation templates, SR/CR requirements."""
from __future__ import annotations

import functools
from pathlib import Path
from typing import Any

import yaml

_HERE = Path(__file__).parent


@functools.lru_cache(maxsize=None)
def _load(name: str) -> dict[str, Any]:
    return yaml.safe_load((_HERE / name).read_text(encoding="utf-8")) or {}


def weaknesses() -> dict[str, dict[str, Any]]:
    return _load("weaknesses.yaml")["weaknesses"]


def weakness(label: str) -> dict[str, Any]:
    w = weaknesses().get(label)
    if w is None:
        return {"cwe": None, "alt": [], "track": "B", "severity": "medium", "remediation": None, "req": [], "name": label}
    return w


def remediations() -> dict[str, dict[str, Any]]:
    return _load("remediations.yaml")["remediations"]


def requirements() -> dict[str, Any]:
    return _load("requirements.yaml")


def requirement_text(rid: str) -> str:
    r = requirements()
    return (r["security_requirements"].get(rid) or r["crypto_requirements"].get(rid) or {}).get("text", "")
