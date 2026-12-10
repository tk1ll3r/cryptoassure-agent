"""Telemetry normalizers on samples in each source's published format."""
from __future__ import annotations

import gzip
import json

from t3agent.targets.profile import TelemetrySource
from t3agent.tools.telemetry import normalize as N

CT_RECORD = {
    "eventVersion": "1.09",
    "userIdentity": {"type": "AssumedRole", "principalId": "AROAEXAMPLE:ci", "arn": "arn:aws:sts::111122223333:assumed-role/ci-deploy/ci",
                     "accountId": "111122223333", "accessKeyId": "ASIAEXAMPLE",
                     "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/ci-deploy"}, "attributes": {"mfaAuthenticated": "false"}}},
    "eventTime": "2026-12-01T03:04:05Z", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "awsRegion": "ap-southeast-1",
    "sourceIPAddress": "203.0.113.7", "userAgent": "aws-cli/2.15", "errorCode": "AccessDeniedException", "errorMessage": "not authorized",
    "requestParameters": {"keyId": "arn:aws:kms:ap-southeast-1:111122223333:key/1234abcd"},
    "resources": [{"accountId": "111122223333", "type": "AWS::KMS::Key", "ARN": "arn:aws:kms:ap-southeast-1:111122223333:key/1234abcd"}],
    "readOnly": True, "eventType": "AwsApiCall", "recipientAccountId": "111122223333",
}


def _events(tmp_path, typ, name, content, mapping=None, binary=False):
    p = tmp_path / name
    (p.write_bytes if binary else p.write_text)(content)
    return list(N.iter_source(TelemetrySource(type=typ, path=str(p), mapping=mapping or {})))


def test_cloudtrail_single_line_gz_and_pretty(tmp_path):
    doc = json.dumps({"Records": [CT_RECORD, {**CT_RECORD, "eventName": "GenerateDataKey", "errorCode": None}]}, separators=(",", ":"))
    ev = _events(tmp_path, "cloudtrail_json", "a.json.gz", gzip.compress(doc.encode()), binary=True)
    assert len(ev) == 2
    e = ev[0]
    assert e["ts"] == "2026-12-01T03:04:05.000Z" and e["principal"].endswith("assumed-role/ci-deploy/ci") and e["principal_type"] == "AssumedRole"
    assert e["action"] == "Decrypt" and e["service"] == "kms.amazonaws.com" and e["result"] == "denied" and e["error_code"] == "AccessDeniedException"
    assert e["resource_type"] == "AWS::KMS::Key" and e["resource_id"].endswith("key/1234abcd") and e["extra"]["role"].endswith("role/ci-deploy")
    assert ev[1]["result"] == "success"
    pretty = _events(tmp_path, "cloudtrail_json", "b.json", json.dumps({"Records": [CT_RECORD]}, indent=2))
    assert len(pretty) == 1 and pretty[0]["action"] == "Decrypt"


def test_lab_export_round_trip():
    lab = {"eventID": "e1", "eventTime": "2026-12-09T18:44:18.941Z", "eventSource": "kms.lab", "eventName": "GetKeyMaterial", "principal": "svc-cv",
           "sourceIPAddress": "127.0.0.1", "userAgent": "cv/1.0", "awsRegion": "ap-southeast-1", "resourceType": "key", "resourceId": "k-data-01",
           "result": "denied", "errorCode": "AccessDenied", "readOnly": True, "requestID": "r1"}
    ct = N.lab_to_cloudtrail(lab)
    assert ct["eventSource"] == "kms.amazonaws.com" and ct["eventName"] == "GenerateDataKey" and ct["errorCode"] == "AccessDeniedException"
    e = N.n_cloudtrail(ct, "x:1")
    assert e["principal"].endswith("assumed-role/svc-cv/svc-cv-session") and e["result"] == "denied" and e["resource_id"].endswith("key/k-data-01")
    assert N.lab_to_cloudtrail(lab)["userIdentity"]["principalId"] == ct["userIdentity"]["principalId"]  # deterministic


AUDIT_LOG = """type=SYSCALL msg=audit(1764558245.123:4242): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=0 a3=0 items=1 ppid=900 pid=1001 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="cat" exe="/usr/bin/cat" key="t3-keys" AUID="alice" UID="root"
type=CWD msg=audit(1764558245.123:4242): cwd="/root"
type=PATH msg=audit(1764558245.123:4242): item=0 name="/etc/ssl/private/server.key" inode=12345678 dev=08:01 mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL
type=PROCTITLE msg=audit(1764558245.123:4242): proctitle=636174002F6574632F73736C2F707269766174652F7365727665722E6B6579
type=EOE msg=audit(1764558245.123:4242):
type=SYSCALL msg=audit(1764558246.000:4243): arch=c000003e syscall=59 success=no exit=-13 items=1 ppid=1 pid=1002 auid=4294967295 uid=33 comm="sh" exe="/bin/sh" key=(null)
type=PATH msg=audit(1764558246.000:4243): item=0 name=2F746D702F6D7920736372697074 inode=99 nametype=NORMAL
type=USER_LOGIN msg=audit(1764558247.500:4244): pid=1200 uid=0 auid=1000 ses=4 msg='op=login acct="bob" exe="/usr/sbin/sshd" hostname=? addr=198.51.100.9 terminal=ssh res=failed'
"""


def test_auditd_grouping_and_hex(tmp_path):
    ev = _events(tmp_path, "auditd_raw", "audit.log", AUDIT_LOG)
    assert len(ev) == 3
    a, b, c = ev
    assert a["action"] == "openat" and a["resource_id"] == "/etc/ssl/private/server.key" and a["principal"] == "alice" and a["result"] == "success"
    assert a["extra"]["key"] == "t3-keys" and a["extra"]["exe"] == "/usr/bin/cat" and a["ts"].startswith("2025-12-01T")
    assert b["action"] == "execve" and b["resource_id"] == "/tmp/my script" and b["principal"] == "33" and b["result"] == "failure" and "key" not in b["extra"]
    assert c["action"] == "USER_LOGIN" and c["source_ip"] == "198.51.100.9" and c["result"] == "failure"


K8S = [
    {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": "a1", "stage": "RequestReceived", "verb": "get",
     "user": {"username": "system:serviceaccount:shop:api"}, "objectRef": {"resource": "secrets", "namespace": "shop", "name": "jwt-signing"}},
    {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": "a1", "stage": "ResponseComplete", "verb": "get",
     "user": {"username": "system:serviceaccount:shop:api", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["10.0.0.5"], "userAgent": "kubectl/v1.30",
     "objectRef": {"resource": "secrets", "namespace": "shop", "name": "jwt-signing", "apiVersion": "v1"}, "responseStatus": {"code": 403},
     "requestReceivedTimestamp": "2026-12-01T01:00:00.000000Z", "stageTimestamp": "2026-12-01T01:00:00.012345Z"},
]


def test_k8s_audit(tmp_path):
    ev = _events(tmp_path, "k8s_audit", "k8s.jsonl", "\n".join(json.dumps(x) for x in K8S))
    assert len(ev) == 1
    e = ev[0]
    assert e["principal_type"] == "serviceaccount" and e["action"] == "get" and e["resource_type"] == "secrets" and e["resource_id"] == "shop/jwt-signing"
    assert e["result"] == "denied" and e["error_code"] == "403" and e["source_ip"] == "10.0.0.5" and e["ts"] == "2026-12-01T01:00:00.012Z"


VAULT = [
    {"time": "2026-12-01T02:00:00.123456789Z", "type": "request", "auth": {"display_name": "approle-ci"}, "request": {"operation": "read", "path": "transit/keys/payments"}},
    {"time": "2026-12-01T02:00:00.223456789Z", "type": "response", "auth": {"display_name": "approle-ci", "policies": ["default", "ci"], "token_type": "service"},
     "request": {"operation": "read", "path": "transit/export/encryption-key/payments", "remote_address": "10.1.2.3", "mount_type": "transit"},
     "error": "1 error occurred:\n\t* permission denied\n\n"},
]


def test_vault_audit(tmp_path):
    ev = _events(tmp_path, "vault_audit", "vault.log", "\n".join(json.dumps(x) for x in VAULT))
    assert len(ev) == 1
    e = ev[0]
    assert e["principal"] == "approle-ci" and e["action"] == "read" and e["resource_id"] == "transit/export/encryption-key/payments" and e["resource_type"] == "transit"
    assert e["result"] == "denied" and e["source_ip"] == "10.1.2.3" and e["extra"]["policies"] == ["default", "ci"] and e["ts"].startswith("2026-12-01T02:00:00.223")


def test_generic_mapping(tmp_path):
    lines = [{"when": 1764554400, "who": {"name": "tester"}, "what": "api_key_created", "obj": "k1", "status": "ok", "client": {"ip": "127.0.0.1"}},
             {"when": 1764554401000, "who": {"name": "eve"}, "what": "login", "status": "denied"}]
    ev = _events(tmp_path, "generic_jsonl", "app.jsonl", "\n".join(json.dumps(x) for x in lines),
                 mapping={"ts": "when", "principal": "who.name", "action": "what", "resource": "obj", "result": "status", "source_ip": "client.ip"})
    assert [e["result"] for e in ev] == ["success", "denied"]
    assert ev[0]["resource_id"] == "k1" and ev[0]["source_ip"] == "127.0.0.1" and ev[0]["ts"] == "2025-12-01T02:00:00.000Z"
    assert ev[1]["ts"] == "2025-12-01T02:00:01.000Z"  # epoch milliseconds


def test_inspect_counts_parse_errors(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text('{"time": "2026-01-01T00:00:00Z", "user": "a", "event": "x", "outcome": "ok"}\n["not", "an", "object"]\n')
    from t3agent.targets.profile import TargetProfile

    prof = TargetProfile(id="t", kind="telemetry", telemetry=[{"type": "generic_jsonl", "path": str(p)}, {"type": "otrf", "path": str(p)}])
    r = N.inspect(prof)
    assert r[0]["events"] == 1 and r[0]["parse_errors"] == 1 and not r[1]["supported"]
