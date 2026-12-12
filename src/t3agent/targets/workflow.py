"""Import a Playwright HAR as a redacted, ordered product workflow.

Only request/response metadata and one-way fingerprints leave the importer. HAR cookies,
authorization headers, request bodies, and response bodies are never copied to an artifact.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from t3agent.core.util import canonical_json
from t3agent.targets.profile import TargetProfile
from t3agent.targets.surface import (
    IdentityNode,
    ObjectNode,
    Param,
    SurfaceModel,
    Workflow,
    WorkflowStep,
    classify_tags,
    make_endpoint,
    normalise_path,
    url_in_scope,
)

_OBJECT_CONTAINER = re.compile(r"^(?:keys?|objects?|users?|notes?|documents?|files?|accounts?|records?|resources?|items?)$", re.I)
_ID_RE = re.compile(r"^(?:\d{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|[0-9a-fA-F]{16,})$")
_OBJECT_FIELD = re.compile(r"^(?:id|key_id|object_id|user_id|note_id|record_id|resource_id|document_id|file_id|account_id)$", re.I)
_SECRET_NAME = re.compile(r"(?:authorization|cookie|token|secret|password|passwd|api[-_]?key|private[-_]?key|dpop|nonce|plaintext|ciphertext|signature)", re.I)
_STATE_FIELDS = {"action", "operation", "method", "status", "state", "type", "algorithm", "version", "enabled", "valid"}


def _fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _safe_query(url: str) -> list[dict[str, str]]:
    return [{"name": k, "location": "query", "example": None} for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def _body_fields(request: dict[str, Any]) -> list[dict[str, str]]:
    post = request.get("postData") or {}
    text = post.get("text")
    if not isinstance(text, str):
        return []
    try:
        body = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(body, dict):
        return []
    return [{"name": str(k), "location": "json", "type": type(v).__name__} for k, v in body.items() if isinstance(k, str)]


def _request_fingerprint(request: dict[str, Any]) -> str:
    """Hash the actual request bytes, including auth, without retaining them."""
    if request.get("_t3_fingerprint"):
        return str(request["_t3_fingerprint"])
    return _fingerprint({
        "method": str(request.get("method") or "GET").upper(),
        "url": str(request.get("url") or ""),
        "postData": (request.get("postData") or {}).get("text"),
        "headers": request.get("headers") or [],
    })


def _safe_url(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        port = ""
    query = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if _SECRET_NAME.search(name):
            value = "<redacted>"
        elif _OBJECT_FIELD.fullmatch(name):
            value = value
        else:
            value = "<redacted>"
        query.append((name, value))
    return urlunsplit((parts.scheme, host + port, parts.path, urlencode(query), ""))


def _safe_payload(value: Any, key: str = "") -> Any:
    if _SECRET_NAME.search(key):
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): _safe_payload(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_safe_payload(v, key) for v in value[:100]]
    if _OBJECT_FIELD.fullmatch(key):
        return value
    if key.lower() in _STATE_FIELDS and isinstance(value, (str, int, float, bool)):
        return value
    return "<redacted>" if value is not None else None


def scrub_playwright_har(har_path: Path) -> dict[str, Any]:
    """Rewrite a raw Playwright HAR in place, removing credentials and payloads."""
    path = Path(har_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = ((raw.get("log") or {}).get("entries") or []) if isinstance(raw, dict) else []
    kept_headers = {"accept", "content-type", "origin", "referer", "user-agent"}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        entry.pop("comment", None)
        request.pop("comment", None)
        response.pop("comment", None)
        request["_t3_fingerprint"] = _request_fingerprint(request)
        request["url"] = _safe_url(str(request.get("url") or ""))
        request["headers"] = [
            ({**h, "value": _safe_url(str(h.get("value") or ""))}
             if str(h.get("name", "")).lower() == "referer" else h)
            for h in (request.get("headers") or [])
            if str(h.get("name", "")).lower() in kept_headers
        ]
        request["cookies"] = []
        request["queryString"] = [
            {"name": name, "value": value}
            for name, value in parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True)
        ]
        post = request.get("postData") or {}
        text = post.get("text")
        if isinstance(text, str):
            try:
                post["text"] = json.dumps(_safe_payload(json.loads(text)), ensure_ascii=False, separators=(",", ":"))
            except (ValueError, TypeError):
                post["text"] = "<redacted>"
        for field in post.get("params") or []:
            if isinstance(field, dict):
                field["value"] = "<redacted>"
                field.pop("fileName", None)
                field.pop("contentType", None)
        request["postData"] = post

        response["cookies"] = []
        response["headers"] = [h for h in (response.get("headers") or [])
                               if str(h.get("name", "")).lower() in kept_headers | {"server", "content-length"}]
        content = response.get("content") or {}
        response_text = content.get("text")
        if isinstance(response_text, str) and response_text:
            content["_t3_sha256"] = hashlib.sha256(response_text.encode("utf-8", errors="replace")).hexdigest()
            try:
                content["text"] = json.dumps(_safe_payload(json.loads(response_text)), ensure_ascii=False, separators=(",", ":"))
            except (ValueError, TypeError):
                content["text"] = ""
        content.pop("encoding", None)
        response["content"] = content
    for i, page in enumerate((raw.get("log") or {}).get("pages") or []):
        if isinstance(page, dict):
            page["title"] = f"page-{i + 1}"
            page.pop("comment", None)
    path.write_text(json.dumps(raw, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return {"entries": len(entries), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _state_label(method: str, path: str, status: int | None) -> str:
    low = path.lower()
    if status is not None and status >= 400:
        return f"rejected:{status}"
    if re.search(r"(?:^|[/_-])login(?:$|[/_-])", low):
        return "authenticated"
    if re.search(r"(?:^|[/_-])logout(?:$|[/_-])", low):
        return "logged_out"
    if re.search(r"(?:^|[/_-])rotate(?:$|[/_-])", low):
        return "rotated"
    resource = next((s for s in reversed(path.split("/")) if s and not _ID_RE.match(s)), "resource")
    if method == "DELETE":
        return f"deleted:{resource}"
    if method == "POST":
        return f"created-or-transitioned:{resource}"
    if method in {"PUT", "PATCH"}:
        return f"updated:{resource}"
    return f"observed:{resource}"


def _object_values(value: Any, key: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for name, child in value.items():
            if _OBJECT_FIELD.fullmatch(str(name)) and isinstance(child, (str, int)):
                text = str(child)
                if 1 <= len(text) <= 128 and not any(c.isspace() for c in text) and "." not in text:
                    out.append((str(name), text))
            else:
                out.extend(_object_values(child, str(name)))
    elif isinstance(value, list):
        for child in value[:100]:
            out.extend(_object_values(child, key))
    return out


def import_playwright_har(
    profile: TargetProfile,
    har_path: Path,
    *,
    identity_id: str,
    role: str,
    label: str = "Playwright workflow",
    max_entries: int = 20_000,
) -> tuple[SurfaceModel, Workflow, dict[str, Any]]:
    """Read a bounded HAR, retaining only same-origin request metadata and fingerprints."""
    if not profile.service:
        raise ValueError(f"target '{profile.id}' has no service")
    if identity_id and not any(i.id == identity_id for i in profile.service.identities):
        raise ValueError(f"identity '{identity_id}' is not configured for target '{profile.id}'")
    path = Path(har_path)
    if path.stat().st_size > 25_000_000:
        raise ValueError("HAR file exceeds the 25 MB import limit")
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = ((raw.get("log") or {}).get("entries") or []) if isinstance(raw, dict) else []
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be an array")
    entries = entries[:max_entries]
    surface = SurfaceModel(target_id=profile.id, base_url=profile.service.base_url.rstrip("/"))
    for identity in profile.service.identities:
        surface.identities.append(IdentityNode(id=identity.id, role=identity.role, source="profile"))
    if identity_id and not any(i.id == identity_id for i in surface.identities):
        surface.identities.append(IdentityNode(id=identity_id, role=role, source="har"))

    steps: list[WorkflowStep] = []
    objects: dict[str, ObjectNode] = {}
    previous_state: str | None = None
    accepted = skipped = 0
    for entry in entries:
        if not isinstance(entry, dict):
            skipped += 1
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        url = str(request.get("url") or "")
        eng = profile.engagement
        if not url or not url_in_scope(url, profile.service.base_url,
                                       scope_hosts=eng.scope_hosts if eng else None,
                                       scope_paths=eng.scope_paths if eng else None):
            skipped += 1
            continue
        safe_url = _safe_url(url)
        method = str(request.get("method") or "GET").upper()
        parts = urlsplit(safe_url)
        path_only = parts.path or "/"
        normalized = normalise_path(path_only)
        params = _safe_query(safe_url)
        params += _body_fields(request)
        content = response.get("content") or {}
        body_text = str(content.get("text") or "")
        body_hash = str(content.get("_t3_sha256") or "") or (hashlib.sha256(body_text.encode("utf-8", errors="replace")).hexdigest() if body_text else None)
        headers = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (response.get("headers") or []) if isinstance(h, dict)}
        status = response.get("status")
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None
        ep = make_endpoint(method, safe_url, status=status, headers=headers, body=b"", source="playwright-har")
        for p in params:
            if not any((old.location, old.name) == (p["location"], p["name"]) for old in ep.params):
                ep.params.append(Param(**p, source="playwright-har"))
        ep.tags = classify_tags(method, normalized, ep.params)
        ep.response_sha256 = body_hash
        surface.add(ep)

        segments = [s for s in path_only.split("/") if s]
        object_ids: list[str] = []
        for i in range(1, len(segments)):
            if _OBJECT_CONTAINER.match(segments[i - 1]) and _ID_RE.match(segments[i]):
                object_id = segments[i]
                object_ids.append(object_id)
                node = objects.setdefault(object_id, ObjectNode(
                    id=object_id,
                    object_type=segments[i - 1].lower().rstrip("s"),
                    owner_identity_id=None,
                    owner_observed=False,
                    endpoint_paths=[],
                    source="playwright-har",
                ))
                if normalized not in node.endpoint_paths:
                    node.endpoint_paths.append(normalized)
        request_data: Any = None
        try:
            request_data = json.loads(str((request.get("postData") or {}).get("text") or ""))
        except (ValueError, TypeError):
            pass
        response_data: Any = None
        try:
            response_data = json.loads(body_text) if body_text else None
        except (ValueError, TypeError):
            pass
        request_objects = _object_values(request_data)
        response_objects = _object_values(response_data)
        path_has_object = bool(object_ids)
        tail = segments[-1] if segments else ""
        is_create = (
            method == "POST" and status is not None and 200 <= status < 300 and not path_has_object
            and bool(_OBJECT_CONTAINER.match(tail))
        )
        for field_name, object_id in request_objects + response_objects:
            object_ids.append(object_id)
            object_type = field_name.removesuffix("_id").lower() if field_name.lower() != "id" else "object"
            node = objects.setdefault(object_id, ObjectNode(
                id=object_id,
                object_type=object_type,
                owner_identity_id=(identity_id or None) if is_create else None,
                owner_observed=bool(identity_id and is_create),
                endpoint_paths=[],
                source="playwright-har",
            ))
            if is_create and identity_id:
                node.owner_identity_id = identity_id
                node.owner_observed = True
            if normalized not in node.endpoint_paths:
                node.endpoint_paths.append(normalized)
        object_ids = list(dict.fromkeys(object_ids))

        # HAR state is represented by the ordered response status. Product-specific state labels
        # can be added by the agent after inspecting the observed request/response sequence.
        state = _state_label(method, path_only, status)
        steps.append(WorkflowStep(
            sequence=len(steps) + 1,
            method=method,
            path=normalized,
            status=status,
            identity_id=identity_id or None,
            object_ids=object_ids,
            request_fingerprint=_request_fingerprint(request),
            response_fingerprint=body_hash,
            state_before=previous_state,
            state_after=state,
        ))
        previous_state = state
        accepted += 1

    surface.objects.extend(objects.values())
    source_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    workflow = Workflow(
        id=f"wf-{source_hash[:16]}-{identity_id or 'anonymous'}",
        label=label[:120],
        identity_id=identity_id or None,
        role=role[:80] or "unknown",
        steps=steps,
    )
    surface.add_workflow(workflow)
    surface.stats = {"workflow_entries": len(entries), "workflow_steps": accepted, "workflow_skipped": skipped}
    return surface, workflow, {"entries": len(entries), "steps": accepted, "skipped": skipped, "workflow_id": workflow.id, "source_sha256": source_hash}
