"""Normalize real telemetry to one event schema so that hunting rules are written once.

Readers stream records (files, directories, globs; .gz transparently) and never load a whole
export into memory. Each normalized event:

  ts (ISO-8601 UTC) · epoch · principal · principal_type · action · service · resource_type ·
  resource_id · result (success|failure|denied) · error_code · source_ip · user_agent · region ·
  host · source_type · raw_ref (file:record) · extra{}

Supported: kms_audit_jsonl (lab KMS mock), cloudtrail_json ({"Records": [...]} files or JSONL of
records), auditd_raw (audit.log lines, grouped by event serial), k8s_audit (audit.k8s.io/v1
JSONL), vault_audit (Vault file audit device JSONL), generic_jsonl (profile `mapping`).
"""
from __future__ import annotations

import glob
import gzip
import hashlib
import io
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from t3agent.targets.profile import TargetProfile, TelemetrySource

SCHEMA = ["ts", "epoch", "principal", "principal_type", "action", "service", "resource_type", "resource_id", "result", "error_code",
          "source_ip", "user_agent", "region", "host", "source_type", "raw_ref", "extra"]


# ------------------------------------------------------------------ io helpers
def expand(path: str, base: TargetProfile | None = None) -> list[Path]:
    p = base.resolve(path) if base else Path(os.path.expanduser(path))
    s = str(p)
    if any(ch in s for ch in "*?["):
        return [Path(x) for x in sorted(glob.glob(s, recursive=True)) if Path(x).is_file()]
    if p.is_dir():
        return sorted(x for x in p.rglob("*") if x.is_file() and not x.name.startswith("."))
    return [p] if p.exists() else []


def open_text(p: Path) -> io.TextIOBase:
    if p.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(p, "rb"), encoding="utf-8", errors="replace")
    return open(p, encoding="utf-8", errors="replace")


def _expand(obj: Any) -> list[Any]:
    if isinstance(obj, dict):
        for k in ("Records", "items", "records"):
            if isinstance(obj.get(k), list):
                return obj[k]
    return [obj]


def json_records(p: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    """JSON lines, or JSON documents holding {"Records": [...]} (CloudTrail), {"items": [...]}
    (kubectl / k8s EventList) or a top-level list - single-line or pretty-printed."""
    with open_text(p) as fh:
        text_start = fh.read(4096)
        rest_reader = fh
        stripped = text_start.lstrip()
        if not stripped:
            return
        n = 0
        if stripped[0] == "[" or (stripped[0] == "{" and "\n" in stripped and not _first_line_parses(stripped)):
            for rec in _expand(json.loads(text_start + rest_reader.read())):
                yield n, rec
                n += 1
            return
        buf = text_start
        while True:
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                if line.strip():
                    for rec in _expand(json.loads(line)):
                        yield n, rec
                        n += 1
            chunk = rest_reader.read(1 << 16)
            if not chunk:
                if buf.strip():
                    for rec in _expand(json.loads(buf)):
                        yield n, rec
                        n += 1
                return
            buf += chunk


def _first_line_parses(s: str) -> bool:
    try:
        json.loads(s.split("\n", 1)[0])
        return True
    except json.JSONDecodeError:
        return False


def to_ts(v: Any) -> tuple[str | None, float | None]:
    if v is None or v == "":
        return None, None
    try:
        if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d+(\.\d+)?", v)):
            x = float(v)
            x = x / 1000 if x > 1e12 else x
            dt = datetime.fromtimestamp(x, timezone.utc)
        else:
            s = str(v).strip().replace(" ", "T", 1) if re.match(r"\d{4}-\d\d-\d\d \d", str(v)) else str(v).strip()
            s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", dt.timestamp()
    except (ValueError, OSError, OverflowError):
        return None, None


def dig(d: Any, path: str) -> Any:
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            i = int(part)
            cur = cur[i] if -len(cur) <= i < len(cur) else None
        else:
            return None
    return cur


def event(source_type: str, raw_ref: str, **kw: Any) -> dict[str, Any]:
    ts, ep = to_ts(kw.pop("ts", None))
    e = {k: None for k in SCHEMA}
    e.update({"ts": ts, "epoch": ep, "source_type": source_type, "raw_ref": raw_ref, "extra": {}})
    e.update({k: v for k, v in kw.items() if k in SCHEMA})
    return e


def _result(ok: Any, error: Any = None) -> str:
    if error:
        return "denied" if re.search(r"(?i)denied|unauthori[sz]ed|forbidden|permission", str(error)) else "failure"
    s = str(ok).lower() if ok is not None else "success"
    if s in ("success", "ok", "true", "yes", "allowed", "allow", "200", "1"):
        return "success"
    if s in ("denied", "deny", "forbidden", "unauthorized", "401", "403"):
        return "denied"
    return "failure"


# ------------------------------------------------------------------ per format
def n_kms_audit(r: dict[str, Any], ref: str) -> dict[str, Any]:
    return event("kms_audit_jsonl", ref, ts=r.get("eventTime"), principal=r.get("principal"), principal_type="service", action=r.get("eventName"),
                 service=r.get("eventSource"), resource_type=r.get("resourceType"), resource_id=r.get("resourceId"),
                 result=_result(r.get("result"), r.get("errorCode") if r.get("result") != "success" else None), error_code=r.get("errorCode"),
                 source_ip=r.get("sourceIPAddress"), user_agent=r.get("userAgent"), region=r.get("awsRegion"), host=r.get("host"))


def n_cloudtrail(r: dict[str, Any], ref: str) -> dict[str, Any]:
    ui = r.get("userIdentity") or {}
    principal = ui.get("arn") or ui.get("principalId") or ui.get("userName") or ui.get("invokedBy") or ui.get("type")
    session = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    res = r.get("resources") or []
    rp = r.get("requestParameters") or {}
    resource_id = (res[0].get("ARN") if res else None) or rp.get("keyId") or rp.get("secretId") or rp.get("bucketName") or rp.get("roleArn")
    resource_type = (res[0].get("type") if res else None) or ("AWS::KMS::Key" if rp.get("keyId") else "AWS::SecretsManager::Secret" if rp.get("secretId") else None)
    return event("cloudtrail_json", ref, ts=r.get("eventTime"), principal=principal, principal_type=ui.get("type"), action=r.get("eventName"),
                 service=r.get("eventSource"), resource_type=resource_type, resource_id=resource_id,
                 result=_result(None, r.get("errorCode")), error_code=r.get("errorCode"), source_ip=r.get("sourceIPAddress"), user_agent=r.get("userAgent"),
                 region=r.get("awsRegion"), host=r.get("recipientAccountId"),
                 extra={k: v for k, v in {"role": session.get("arn"), "access_key": ui.get("accessKeyId"), "read_only": r.get("readOnly"),
                                          "event_type": r.get("eventType"), "error_message": r.get("errorMessage"), "mfa": (ui.get("sessionContext") or {}).get("attributes", {}).get("mfaAuthenticated")}.items() if v is not None})


def n_k8s(r: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if r.get("stage") and r["stage"] != "ResponseComplete":
        return None
    obj = r.get("objectRef") or {}
    code = (r.get("responseStatus") or {}).get("code")
    rid = "/".join(x for x in (obj.get("namespace"), obj.get("name")) if x) or None
    return event("k8s_audit", ref, ts=r.get("stageTimestamp") or r.get("requestReceivedTimestamp"), principal=(r.get("user") or {}).get("username"),
                 principal_type="serviceaccount" if str((r.get("user") or {}).get("username", "")).startswith("system:serviceaccount:") else "user",
                 action=r.get("verb"), service="kubernetes", resource_type=obj.get("resource") + (f"/{obj['subresource']}" if obj.get("subresource") else "") if obj.get("resource") else None,
                 resource_id=rid, result="success" if code and int(code) < 400 else ("denied" if code in (401, 403) else "failure"), error_code=str(code) if code and int(code) >= 400 else None,
                 source_ip=(r.get("sourceIPs") or [None])[0], user_agent=r.get("userAgent"), extra={"groups": (r.get("user") or {}).get("groups"), "audit_id": r.get("auditID")})


def n_vault(r: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if r.get("type") == "request":
        return None  # every request has a response entry with the outcome
    req, auth = r.get("request") or {}, r.get("auth") or {}
    err = r.get("error")
    path = req.get("path") or ""
    return event("vault_audit", ref, ts=r.get("time"), principal=auth.get("display_name") or auth.get("entity_id") or (auth.get("metadata") or {}).get("role_name"),
                 principal_type=(auth.get("token_type") or "token"), action=req.get("operation"), service="vault",
                 resource_type=path.split("/")[0] if path else None, resource_id=path, result=_result(None, err), error_code=err,
                 source_ip=req.get("remote_address"), user_agent=(req.get("headers") or {}).get("user-agent", [None])[0] if isinstance((req.get("headers") or {}).get("user-agent"), list) else None,
                 extra={"policies": auth.get("policies"), "mount_type": req.get("mount_type"), "namespace": (req.get("namespace") or {}).get("path")})


def n_generic(mapping: dict[str, str], source_type: str = "generic_jsonl"):
    def f(r: dict[str, Any], ref: str) -> dict[str, Any]:
        vals = {k: dig(r, v) for k, v in mapping.items()}
        if "resource" in vals and "resource_id" not in vals:
            vals["resource_id"] = vals.pop("resource")
        res = vals.pop("result", None)
        vals["result"] = _result(res) if res is not None else "success"
        if vals.get("error_code") and vals["result"] == "success":
            vals["result"] = _result(None, vals["error_code"])
        return event(source_type, ref, **{k: (str(v) if v is not None and k not in ("ts", "extra") else v) for k, v in vals.items()})
    return f


# auditd ------------------------------------------------------------------
AUDIT_HDR = re.compile(r"^(?:node=(\S+) )?type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")
KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
SYSCALLS_X86_64 = {"0": "read", "1": "write", "2": "open", "4": "stat", "9": "mmap", "41": "socket", "42": "connect", "44": "sendto", "56": "clone", "57": "fork",
                   "59": "execve", "62": "kill", "82": "rename", "84": "rmdir", "87": "unlink", "90": "chmod", "92": "chown", "101": "ptrace", "257": "openat",
                   "263": "unlinkat", "264": "renameat", "268": "fchmodat", "316": "renameat2", "322": "execveat", "437": "openat2"}


HEX_FIELDS = {"name", "proctitle", "comm", "exe", "cwd", "acct", "key", "data", "path", "cmd"}


def _kv(s: str) -> dict[str, str]:
    out = {}
    for m in KV.finditer(s):
        k, v = m.group(1), (m.group(3) if m.group(3) is not None else m.group(2))
        # auditd hex-encodes these fields when they contain spaces or special characters (unquoted)
        if m.group(3) is None and (k in HEX_FIELDS or re.fullmatch(r"a\d+", k)) and re.fullmatch(r"(?:[0-9A-F]{2})+", v or ""):
            try:
                v = bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ")
            except ValueError:
                pass
        out.setdefault(k, v)
    return out


def auditd_events(p: Path, max_open: int = 2000) -> Iterator[dict[str, Any]]:
    """Group audit.log records by event serial (records of one event may interleave with others);
    an event is complete at its EOE record, or when it is among the oldest of too many open events."""
    groups: dict[str, dict[str, Any]] = {}
    with open_text(p) as fh:
        for ln, line in enumerate(fh, 1):
            m = AUDIT_HDR.match(line.strip())
            if not m:
                continue
            node, typ, ts, serial, rest = m.groups()
            g = groups.setdefault(serial, {"ts": ts, "node": node, "first_line": ln, "records": []})
            if typ == "EOE":
                yield _audit_event(p, serial, groups.pop(serial))
                continue
            g["records"].append((typ, _kv(rest)))
            if len(groups) > max_open:
                for s0 in list(groups)[: max_open // 2]:
                    yield _audit_event(p, s0, groups.pop(s0))
    for s0 in list(groups):
        yield _audit_event(p, s0, groups.pop(s0))


def _audit_event(p: Path, serial: str, g: dict[str, Any]) -> dict[str, Any]:
    recs = g["records"] or [("UNKNOWN", {})]
    first = recs[0][1]
    sysc = next((kv for t, kv in recs if t == "SYSCALL"), None)
    paths = [kv for t, kv in recs if t == "PATH" and kv.get("nametype") not in ("PARENT",)]
    execve = next((kv for t, kv in recs if t == "EXECVE"), None)
    kind = next((t for t, _ in recs if t not in ("PATH", "CWD", "PROCTITLE", "EOE", "SYSCALL", "EXECVE")), None) or ("SYSCALL" if sysc else recs[0][0])
    kv = sysc or first
    action = SYSCALLS_X86_64.get(kv.get("syscall", ""), kv.get("syscall")) if sysc else kind
    principal = kv.get("AUID") or kv.get("auid") or kv.get("acct")
    if principal in ("4294967295", "unset"):
        principal = kv.get("UID") or kv.get("uid")
    ok = kv.get("success") or kv.get("res") or kv.get("result")
    argv = [execve[k] for k in sorted((k for k in execve if re.fullmatch(r"a\d+", k)), key=lambda k: int(k[1:]))] if execve else None
    return event("auditd_raw", f"{p}:{g['first_line']}", ts=g["ts"], principal=principal, principal_type="uid", action=action, service="auditd",
                 resource_type="file" if paths else kind.lower(), resource_id=paths[0].get("name") if paths else (kv.get("exe") or kv.get("comm")),
                 result="success" if str(ok).lower() in ("yes", "success", "1") else "failure", error_code=kv.get("exit") if str(ok).lower() in ("no", "failed") else None,
                 source_ip=kv.get("addr") if kv.get("addr") not in (None, "?") else None, host=g["node"] or kv.get("hostname") if kv.get("hostname") not in (None, "?") else g["node"],
                 extra={k: v for k, v in {"serial": serial, "type": kind, "key": kv.get("key") if kv.get("key") not in (None, "(null)") else None, "exe": kv.get("exe"),
                                          "comm": kv.get("comm"), "uid": kv.get("uid"), "euid": kv.get("euid"), "pid": kv.get("pid"), "ppid": kv.get("ppid"),
                                          "argv": argv, "tty": kv.get("tty")}.items() if v is not None})


# ------------------------------------------------------------------ dispatcher
JSON_NORMALIZERS = {"kms_audit_jsonl": n_kms_audit, "cloudtrail_json": n_cloudtrail, "k8s_audit": n_k8s, "vault_audit": n_vault}
SUPPORTED = set(JSON_NORMALIZERS) | {"generic_jsonl", "auditd_raw"}


def iter_source(src: TelemetrySource, profile: TargetProfile | None = None, stats: Counter | None = None) -> Iterator[dict[str, Any]]:
    stats = stats if stats is not None else Counter()
    if src.type not in SUPPORTED:
        stats["unsupported"] += 1
        return
    files = expand(src.path, profile)
    stats["files"] += len(files)
    for p in files:
        if src.type == "auditd_raw":
            for e in auditd_events(p):
                stats["records"] += 1
                yield e
            continue
        fn = JSON_NORMALIZERS.get(src.type) or n_generic(src.mapping or {"ts": "time", "principal": "user", "action": "event", "result": "outcome"})
        try:
            for i, rec in json_records(p):
                stats["records"] += 1
                if not isinstance(rec, dict):
                    stats["parse_errors"] += 1
                    continue
                try:
                    e = fn(rec, f"{p}:{i + 1}")
                except Exception:
                    stats["parse_errors"] += 1
                    continue
                if e is None:
                    stats["skipped"] += 1
                    continue
                if e["ts"] is None:
                    stats["no_timestamp"] += 1
                yield e
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as ex:
            stats["parse_errors"] += 1
            stats[f"error:{p.name}:{type(ex).__name__}"] += 1


def iter_profile(profile: TargetProfile) -> Iterator[dict[str, Any]]:
    for src in profile.telemetry:
        yield from iter_source(src, profile)


def inspect(profile: TargetProfile, top: int = 8) -> list[dict[str, Any]]:
    """Per source: record counts, time range, top principals / actions / resources, failures, parse problems."""
    out = []
    for src in profile.telemetry:
        st: Counter = Counter()
        principals: Counter = Counter()
        actions: Counter = Counter()
        resources: Counter = Counter()
        results: Counter = Counter()
        ips: set[str] = set()
        lo = hi = None
        n = 0
        for e in iter_source(src, profile, st):
            n += 1
            principals[e["principal"] or "?"] += 1
            actions[e["action"] or "?"] += 1
            if e["resource_id"]:
                resources[e["resource_id"]] += 1
            results[e["result"] or "?"] += 1
            if e["source_ip"]:
                ips.add(e["source_ip"])
            if e["epoch"] is not None:
                lo = e["ts"] if lo is None or e["ts"] < lo else lo
                hi = e["ts"] if hi is None or e["ts"] > hi else hi
        out.append({"type": src.type, "name": src.name, "path": src.path, "supported": src.type in SUPPORTED, "files": st["files"], "events": n,
                    "records_read": st["records"], "skipped": st["skipped"], "parse_errors": st["parse_errors"], "no_timestamp": st["no_timestamp"],
                    "first": lo, "last": hi, "results": dict(results), "distinct_principals": len(principals), "distinct_source_ips": len(ips),
                    "top_principals": principals.most_common(top), "top_actions": actions.most_common(top), "top_resources": resources.most_common(top)})
    return out


# ------------------------------------------------------------------ lab -> CloudTrail
LAB_TO_CLOUDTRAIL = {
    "CreateKey": ("kms.amazonaws.com", "CreateKey"), "ListKeys": ("kms.amazonaws.com", "ListKeys"), "DescribeKey": ("kms.amazonaws.com", "DescribeKey"),
    "GetKeyMaterial": ("kms.amazonaws.com", "GenerateDataKey"), "RotateKey": ("kms.amazonaws.com", "RotateKeyOnDemand"),
    "DisableKey": ("kms.amazonaws.com", "DisableKey"), "ScheduleKeyDeletion": ("kms.amazonaws.com", "ScheduleKeyDeletion"),
    "PutPolicy": ("kms.amazonaws.com", "PutKeyPolicy"), "ListSecrets": ("secretsmanager.amazonaws.com", "ListSecrets"),
    "GetSecretValue": ("secretsmanager.amazonaws.com", "GetSecretValue"), "PutSecretValue": ("secretsmanager.amazonaws.com", "PutSecretValue"),
}
LAB_ERRORS = {"AccessDenied": "AccessDeniedException", "NotFound": "NotFoundException", "KeyUnavailable": "KMSInvalidStateException"}
ACCOUNT = "111122223333"  # the example account id used in AWS documentation


def lab_to_cloudtrail(r: dict[str, Any]) -> dict[str, Any]:
    src, name = LAB_TO_CLOUDTRAIL.get(r.get("eventName", ""), ("kms.amazonaws.com", r.get("eventName")))
    region = r.get("awsRegion") or "ap-southeast-1"
    principal = r.get("principal") or "unknown"
    is_secret = src.startswith("secretsmanager")
    rid = r.get("resourceId") or "*"
    arn = (f"arn:aws:secretsmanager:{region}:{ACCOUNT}:secret:{rid}" if is_secret else f"arn:aws:kms:{region}:{ACCOUNT}:key/{rid}") if rid != "*" else None
    ts = (r.get("eventTime") or "").split(".")[0].rstrip("Z") + "Z"
    rec = {
        "eventVersion": "1.09",
        "userIdentity": {"type": "AssumedRole", "principalId": f"AROA{hashlib.sha256(principal.encode()).hexdigest()[:16].upper()}:{principal}",
                         "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{principal}/{principal}-session", "accountId": ACCOUNT,
                         "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{principal}", "accountId": ACCOUNT, "userName": principal},
                                            "attributes": {"mfaAuthenticated": "false"}}},
        "eventTime": ts, "eventSource": src, "eventName": name, "awsRegion": region,
        "sourceIPAddress": r.get("sourceIPAddress"), "userAgent": r.get("userAgent"),
        "requestParameters": ({"secretId": rid} if is_secret else {"keyId": rid}) if rid != "*" else None,
        "responseElements": None, "requestID": r.get("requestID"), "eventID": r.get("eventID"), "readOnly": bool(r.get("readOnly")),
        "resources": [{"accountId": ACCOUNT, "type": "AWS::SecretsManager::Secret" if is_secret else "AWS::KMS::Key", "ARN": arn}] if arn else [],
        "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": ACCOUNT, "eventCategory": "Management",
    }
    if r.get("result") != "success" and r.get("errorCode"):
        rec["errorCode"] = LAB_ERRORS.get(r["errorCode"], r["errorCode"])
        rec["errorMessage"] = f"{r['errorCode']} ({r.get('result')})"
    return rec
