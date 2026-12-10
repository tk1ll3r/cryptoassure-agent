"""Mock KMS / secrets manager for the Topic 03 lab.

* keeps key lifecycle state (created / active / expires / rotated / disabled / pending_deletion)
* releases key material to authorised principals (lab stand-in for GenerateDataKey/Decrypt)
* stores secrets (GetSecretValue / PutSecretValue)
* writes a CloudTrail-like audit event for every call -> telemetry for threat hunting (Track C)

Lab-only conveniences: headers X-Principal / X-Region / X-Host / X-Source-IP identify the
caller, X-Sim-Time overrides the audit timestamp so multi-day scenarios can be replayed fast.
"""
from __future__ import annotations

import fnmatch
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

STATE_FILE = Path(os.environ.get("KMS_STATE", "kms_state.json"))
AUDIT_FILE = Path(os.environ.get("KMS_AUDIT", "kms_audit.jsonl"))
DEFAULT_REGION = os.environ.get("KMS_REGION", "ap-southeast-1")

app = FastAPI(title="Mock KMS (lab)", version="1.0")
_lock = threading.RLock()

DEFAULT_ACL = {
    "svc-cryptovault": ["kms:GetKeyMaterial:k-*", "kms:DescribeKey:*", "kms:RotateKey:k-*", "secrets:GetSecretValue:prod/api-token"],
    "svc-ci": ["secrets:GetSecretValue:ci/*", "kms:DescribeKey:*"],
    "svc-backup": ["secrets:GetSecretValue:prod/backup-passphrase", "kms:DescribeKey:*", "kms:ListKeys:*", "secrets:ListSecrets:*"],
    "svc-rotation": ["kms:RotateKey:*", "kms:DescribeKey:*", "kms:ListKeys:*", "secrets:PutSecretValue:*", "secrets:GetSecretValue:*"],
    "admin-ops": ["*"],
}


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _aes_key() -> dict:
    return {"type": "aes256", "material_hex": os.urandom(32).hex()}


def _ec_key() -> dict:
    sk = ec.generate_private_key(ec.SECP256R1())
    priv = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    pub = sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return {"type": "ec-p256", "private_pem": priv, "public_pem": pub}


def _new_key(key_id: str, purpose: str, kind: str, ttl_days: float, created: float | None = None) -> dict:
    created = created or _now()
    mat = _aes_key() if kind == "aes256" else _ec_key()
    return {
        "key_id": key_id,
        "alias": f"alias/{key_id}",
        "purpose": purpose,
        "state": "active",
        "version": 1,
        "created_at": created,
        "activated_at": created,
        "expires_at": created + ttl_days * 86400 if ttl_days else None,
        "rotated_from": None,
        "rotated_at": None,
        **mat,
    }


def _initial_state() -> dict:
    now = _now()
    keys = {
        "k-data-01": _new_key("k-data-01", "data", "aes256", 365),
        "k-field-01": _new_key("k-field-01", "field", "aes256", 365),
        "k-sign-01": _new_key("k-sign-01", "sign", "ec", 365),
        "k-jwt-01": _new_key("k-jwt-01", "jwt", "ec", 180),
        # legacy data key: past its cryptoperiod but never disabled (lifecycle test)
        "k-legacy-01": _new_key("k-legacy-01", "data", "aes256", 365, created=now - 400 * 86400),
    }
    secrets = {
        name: {"name": name, "value": os.urandom(18).hex(), "version": 1, "created_at": now}
        for name in ["prod/db-password", "prod/api-token", "prod/backup-passphrase", "ci/deploy-token", "ci/registry-token"]
    }
    return {"keys": keys, "secrets": secrets, "acl": dict(DEFAULT_ACL)}


def _load() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    st = _initial_state()
    _save(st)
    return st


def _save(st: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=1))
    os.replace(tmp, STATE_FILE)


STATE = _load()


def _audit(request: Request, action: str, resource_type: str, resource_id: str, result: str, error: str | None = None, read_only: bool = True, extra: dict | None = None) -> None:
    h = request.headers
    sim = h.get("x-sim-time")
    ev = {
        "eventID": str(uuid.uuid4()),
        "eventTime": sim if sim else _iso(_now()),
        "eventSource": "kms.lab",
        "eventName": action,
        "principal": h.get("x-principal", "anonymous"),
        "sourceIPAddress": h.get("x-source-ip") or (request.client.host if request.client else None),
        "userAgent": h.get("user-agent", ""),
        "awsRegion": h.get("x-region", DEFAULT_REGION),
        "host": h.get("x-host", "unknown-host"),
        "resourceType": resource_type,
        "resourceId": resource_id,
        "result": result,
        "errorCode": error,
        "readOnly": read_only,
        "requestID": h.get("x-request-id") or uuid.uuid4().hex[:16],
    }
    if extra:
        ev.update(extra)
    line = json.dumps(ev, separators=(",", ":"))
    with _lock:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(AUDIT_FILE, "a") as f:
            f.write(line + "\n")


def _allowed(principal: str, action: str, resource: str) -> bool:
    for rule in STATE["acl"].get(principal, []):
        if rule == "*":
            return True
        parts = rule.split(":")
        if len(parts) == 3:
            svc, act, res = parts
            full_action = f"{svc}:{act}"
            if fnmatch.fnmatch(action, full_action) and fnmatch.fnmatch(resource, res):
                return True
    return False


def _authorize(request: Request, action: str, rtype: str, rid: str, read_only: bool = True) -> None:
    principal = request.headers.get("x-principal", "anonymous")
    if not _allowed(principal, action, rid):
        _audit(request, action.split(":")[1], rtype, rid, "denied", "AccessDenied", read_only)
        raise HTTPException(403, "AccessDenied")


def _public(k: dict) -> dict:
    d = {x: k.get(x) for x in ("key_id", "alias", "purpose", "state", "version", "created_at", "activated_at", "expires_at", "rotated_from", "rotated_at", "type")}
    if k.get("public_pem"):
        d["public_pem"] = k["public_pem"]
    return d


@app.get("/healthz")
def healthz():
    return {"ok": True, "keys": len(STATE["keys"]), "secrets": len(STATE["secrets"])}


class CreateKeyReq(BaseModel):
    key_id: str
    purpose: str = "data"
    type: str = "aes256"
    ttl_days: float = 365


@app.post("/kms/keys")
def create_key(req: CreateKeyReq, request: Request):
    _authorize(request, "kms:CreateKey", "key", req.key_id, read_only=False)
    with _lock:
        if req.key_id in STATE["keys"]:
            raise HTTPException(409, "exists")
        STATE["keys"][req.key_id] = _new_key(req.key_id, req.purpose, "aes256" if req.type == "aes256" else "ec", req.ttl_days)
        _save(STATE)
    _audit(request, "CreateKey", "key", req.key_id, "success", read_only=False)
    return _public(STATE["keys"][req.key_id])


@app.get("/kms/keys")
def list_keys(request: Request):
    _authorize(request, "kms:ListKeys", "key", "*")
    _audit(request, "ListKeys", "key", "*", "success")
    return {"keys": [_public(k) for k in STATE["keys"].values()]}


@app.get("/kms/keys/{key_id}")
def describe_key(key_id: str, request: Request):
    _authorize(request, "kms:DescribeKey", "key", key_id)
    k = STATE["keys"].get(key_id)
    if not k:
        _audit(request, "DescribeKey", "key", key_id, "error", "NotFound")
        raise HTTPException(404, "not found")
    _audit(request, "DescribeKey", "key", key_id, "success")
    return _public(k)


@app.post("/kms/keys/{key_id}/material")
def key_material(key_id: str, request: Request):
    _authorize(request, "kms:GetKeyMaterial", "key", key_id)
    k = STATE["keys"].get(key_id)
    if not k:
        _audit(request, "GetKeyMaterial", "key", key_id, "error", "NotFound")
        raise HTTPException(404, "not found")
    if k["state"] in ("disabled", "pending_deletion"):
        _audit(request, "GetKeyMaterial", "key", key_id, "error", "KeyUnavailable")
        raise HTTPException(409, f"key {k['state']}")
    _audit(request, "GetKeyMaterial", "key", key_id, "success")
    return dict(k)


@app.post("/kms/keys/{key_id}/rotate")
def rotate_key(key_id: str, request: Request):
    _authorize(request, "kms:RotateKey", "key", key_id, read_only=False)
    with _lock:
        k = STATE["keys"].get(key_id)
        if not k:
            raise HTTPException(404, "not found")
        kind = "aes256" if k["type"] == "aes256" else "ec"
        ttl = ((k["expires_at"] - k["activated_at"]) / 86400) if k.get("expires_at") else 0
        new = _new_key(key_id, k["purpose"], kind, ttl)
        new["version"] = k["version"] + 1
        new["rotated_from"] = f"{key_id}#v{k['version']}"
        new["rotated_at"] = _now()
        STATE["keys"][key_id] = new
        _save(STATE)
    _audit(request, "RotateKey", "key", key_id, "success", read_only=False)
    return _public(new)


@app.post("/kms/keys/{key_id}/disable")
def disable_key(key_id: str, request: Request):
    _authorize(request, "kms:DisableKey", "key", key_id, read_only=False)
    with _lock:
        k = STATE["keys"].get(key_id)
        if not k:
            raise HTTPException(404, "not found")
        k["state"] = "disabled"
        _save(STATE)
    _audit(request, "DisableKey", "key", key_id, "success", read_only=False)
    return _public(k)


@app.post("/kms/keys/{key_id}/schedule-deletion")
def schedule_deletion(key_id: str, request: Request):
    _authorize(request, "kms:ScheduleKeyDeletion", "key", key_id, read_only=False)
    with _lock:
        k = STATE["keys"].get(key_id)
        if not k:
            raise HTTPException(404, "not found")
        k["state"] = "pending_deletion"
        _save(STATE)
    _audit(request, "ScheduleKeyDeletion", "key", key_id, "success", read_only=False)
    return _public(k)


@app.get("/kms/secrets")
def list_secrets(request: Request):
    _authorize(request, "secrets:ListSecrets", "secret", "*")
    _audit(request, "ListSecrets", "secret", "*", "success")
    return {"secrets": sorted(STATE["secrets"])}


@app.get("/kms/secrets/{name:path}")
def get_secret(name: str, request: Request):
    _authorize(request, "secrets:GetSecretValue", "secret", name)
    s = STATE["secrets"].get(name)
    if not s:
        _audit(request, "GetSecretValue", "secret", name, "error", "NotFound")
        raise HTTPException(404, "not found")
    _audit(request, "GetSecretValue", "secret", name, "success")
    return {"name": name, "value": s["value"], "version": s["version"]}


class PutSecretReq(BaseModel):
    value: str | None = None


@app.put("/kms/secrets/{name:path}")
def put_secret(name: str, req: PutSecretReq, request: Request):
    _authorize(request, "secrets:PutSecretValue", "secret", name, read_only=False)
    with _lock:
        old = STATE["secrets"].get(name, {"version": 0})
        STATE["secrets"][name] = {"name": name, "value": req.value or os.urandom(18).hex(), "version": old["version"] + 1, "created_at": _now()}
        _save(STATE)
    _audit(request, "PutSecretValue", "secret", name, "success", read_only=False)
    return {"name": name, "version": STATE["secrets"][name]["version"]}


class AclReq(BaseModel):
    rules: list[str]


@app.put("/kms/admin/acl/{principal}")
def put_acl(principal: str, req: AclReq, request: Request):
    _authorize(request, "kms:PutPolicy", "policy", principal, read_only=False)
    with _lock:
        STATE["acl"][principal] = req.rules
        _save(STATE)
    _audit(request, "PutPolicy", "policy", principal, "success", read_only=False, extra={"rules": req.rules})
    return {"principal": principal, "rules": req.rules}


@app.get("/kms/admin/acl")
def get_acl(request: Request):
    _authorize(request, "kms:GetPolicy", "policy", "*")
    return STATE["acl"]
