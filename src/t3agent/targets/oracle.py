"""State snapshots and effect oracles for black-box object tests.

The oracle never stores raw response values. It keeps a dotted path for each stable field and a
SHA-256 digest of its canonical JSON value, so a validator can compare two observations without
copying credentials, ciphertext or personal data into evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, Field

from t3agent.core.runs import RunContext

_SENSITIVE_FIELD = re.compile(
    r"(?i)(?:authorization|cookie|token|secret|password|passwd|api[-_]?key|private[-_]?key|"
    r"key[-_]?material|dpop|signature|nonce|ciphertext|plaintext|jti)"
)
_VOLATILE_FIELD = re.compile(
    r"(?i)(?:^|[_-])(?:timestamp|time|ts|date|request[_-]?id|trace[_-]?id|correlation[_-]?id|"
    r"updated[_-]?at|last[_-]?seen|etag)(?:$|[_-])"
)


class StateSnapshot(BaseModel):
    evidence_id: str
    method: str
    url: str
    identity_id: str = ""
    object_id: str | None = None
    status: int = 0
    body_sha256: str | None = None
    fields: dict[str, str] = Field(default_factory=dict)  # dotted path -> value digest


class FieldDiff(BaseModel):
    changed: list[str] = Field(default_factory=list)
    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.update(_flatten(item, path))
    elif isinstance(value, list):
        for i, item in enumerate(value[:100]):
            out.update(_flatten(item, f"{prefix}[{i}]"))
    else:
        out[prefix] = value
    return out


def parse_body(body: Any) -> Any:
    if isinstance(body, (dict, list)):
        return body
    if not body:
        return None
    try:
        return json.loads(str(body))
    except (ValueError, TypeError):
        return None


def stable_fields(body: Any) -> dict[str, str]:
    value = parse_body(body)
    if value is None:
        return {}
    fields: dict[str, str] = {}
    for path, item in _flatten(value).items():
        if not path:
            continue
        leaf = path.rsplit(".", 1)[-1]
        if _SENSITIVE_FIELD.search(leaf) or _VOLATILE_FIELD.search(leaf):
            continue
        fields[path] = _digest(item)
    return fields


def field_value(body: Any, path: str) -> Any:
    value = parse_body(body)
    if value is None or not path:
        return None
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def snapshot_from_evidence(ctx: RunContext, evidence_id: str, *, object_id: str | None = None) -> StateSnapshot:
    record = ctx.evidence.get(evidence_id)
    if not record or record.kind != "tool_call":
        raise ValueError(f"evidence '{evidence_id}' is not a tool call")
    result = ctx.evidence.load_result(evidence_id)
    if not isinstance(result, dict) or not isinstance(result.get("request"), dict):
        raise ValueError(f"evidence '{evidence_id}' lacks an HTTP request observation")
    request = result["request"]
    body = result.get("body") or ""
    return StateSnapshot(
        evidence_id=evidence_id,
        method=str(request.get("method") or "").upper(),
        url=str(request.get("url") or ""),
        identity_id=str(request.get("identity_id") or ""),
        object_id=object_id,
        status=int(result.get("status") or 0),
        body_sha256=result.get("body_sha256"),
        fields=stable_fields(body),
    )


def diff_fields(before: StateSnapshot, after: StateSnapshot) -> FieldDiff:
    before_keys, after_keys = set(before.fields), set(after.fields)
    return FieldDiff(
        changed=sorted(k for k in before_keys & after_keys if before.fields[k] != after.fields[k]),
        added=sorted(after_keys - before_keys),
        removed=sorted(before_keys - after_keys),
    )


def effect_changed(before_body: Any, after_body: Any, effect_path: str) -> bool:
    if not effect_path:
        return False
    before = field_value(before_body, effect_path)
    after = field_value(after_body, effect_path)
    if after in (None, ""):
        return False
    return before in (None, "") or str(before) != str(after)


def cleanup_restored(before: StateSnapshot, after: StateSnapshot) -> bool:
    """Compare stable fields after cleanup with the pre-test snapshot."""
    if not before.fields or not after.fields:
        return False
    changed = diff_fields(before, after)
    return not changed.changed and not changed.removed


def cleanup_paths_for(profile: Any) -> set[str]:
    paths = {str(p) for p in ((profile.service.cleanup_paths if profile.service else []) or [])}
    for factory in (profile.service.object_factories if profile.service else []) or []:
        if factory.cleanup and factory.cleanup.path:
            paths.add(str(factory.cleanup.path))
    return paths
