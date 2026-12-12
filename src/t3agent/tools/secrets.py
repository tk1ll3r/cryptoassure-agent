"""Secrets / key-material scanner for source trees.

Reports *where* key material is and *what kind* it is (type, size, public fingerprint),
never the key itself: PEM bodies are parsed locally and only metadata leaves this module.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from t3agent.targets.profile import TargetProfile

PEM_RE = re.compile(rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----(.*?)-----END \1-----", re.S)
CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
HEX_ASSIGN_RE = re.compile(r"""(?P<name>[A-Za-z_][\w\.]*)\s*[:=]\s*(?:bytes\.fromhex\(\s*)?[bru]?['"](?P<val>[0-9a-fA-F]{32,})['"]""")
GENERIC_ASSIGN_RE = re.compile(r"""(?P<name>[A-Za-z_][\w\.]*(?:password|passwd|secret|api_?key|token|auth)[\w\.]*)\s*[:=]\s*[bru]?['"](?P<val>[^'"\s]{8,})['"]""", re.I)
AWS_RE = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
KEYISH = re.compile(r"(?i)(key|secret|master|kek|dek|seed|priv)")
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".so", ".a", ".o", ".exe", ".dll", ".pyc", ".mp4", ".docx", ".xlsx", ".pptx", ".bin"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _pem_meta(block: bytes, label: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    meta: dict[str, Any] = {"pem_label": label.decode()}
    if b"ENCRYPTED" in label or b"Proc-Type: 4,ENCRYPTED" in block:
        meta["encrypted"] = True
        return meta
    meta["encrypted"] = False
    try:
        if b"OPENSSH" in label:
            key = serialization.load_ssh_private_key(block, password=None)
        else:
            key = serialization.load_pem_private_key(block, password=None)
    except Exception as e:
        meta["parse_error"] = type(e).__name__
        return meta
    if isinstance(key, rsa.RSAPrivateKey):
        meta.update(key_type="RSA", key_size=key.key_size)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        meta.update(key_type="EC", curve=key.curve.name, key_size=key.curve.key_size)
    elif isinstance(key, dsa.DSAPrivateKey):
        meta.update(key_type="DSA", key_size=key.key_size)
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        meta.update(key_type="Ed25519", key_size=256)
    elif isinstance(key, ed448.Ed448PrivateKey):
        meta.update(key_type="Ed448", key_size=456)
    else:
        meta.update(key_type=type(key).__name__)
    try:
        pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        meta["public_fingerprint_sha256"] = hashlib.sha256(pub).hexdigest()
    except Exception:
        pass
    return meta


def _cert_meta(block: bytes) -> dict[str, Any]:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        c = x509.load_pem_x509_certificate(block)
    except Exception as e:
        return {"parse_error": type(e).__name__}
    pk = c.public_key()
    now = dt.datetime.now(dt.timezone.utc)
    meta = {
        "subject": c.subject.rfc4514_string(),
        "issuer": c.issuer.rfc4514_string(),
        "not_after": c.not_valid_after_utc.isoformat(),
        "expired": c.not_valid_after_utc < now,
        "self_signed": c.subject == c.issuer,
        "sig_hash": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None,
    }
    if isinstance(pk, rsa.RSAPublicKey):
        meta.update(key_type="RSA", key_size=pk.key_size)
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        meta.update(key_type="EC", key_size=pk.curve.key_size, curve=pk.curve.name)
    return meta


def scan_file(path: Path, context: str | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = path.read_bytes()
    except OSError:
        return out
    if b"\x00" in data[:4096]:
        return out

    def line_of(offset: int) -> int:
        return data.count(b"\n", 0, offset) + 1

    for m in PEM_RE.finditer(data):
        body = m.group(2)
        b64_chars = re.sub(rb"[^A-Za-z0-9+/=]", b"", body)
        if b"{" in body or b"%s" in body or b"..." in body or len(b64_chars) < 24:
            continue
        meta = _pem_meta(m.group(0), m.group(1))
        out.append({"rule_id": "SECRET-PRIVATE-KEY-PEM", "weakness": "private_key_file", "cwe": "CWE-312", "confidence": "high", "file": str(path), "line": line_of(m.start()), "context": context, "detail": meta,
                    "message": f"{meta.get('key_type', 'private')} key ({meta.get('key_size', '?')} bit) stored in the source tree" + (" (encrypted)" if meta.get("encrypted") else " unencrypted")})
        if meta.get("key_type") == "RSA" and meta.get("key_size", 4096) < 2048:
            out.append({"rule_id": "SECRET-WEAK-KEY-SIZE", "weakness": "short_key", "cwe": "CWE-326", "confidence": "high", "file": str(path), "line": line_of(m.start()), "context": context, "detail": meta, "message": f"RSA key of {meta['key_size']} bits"})
    for m in CERT_RE.finditer(data):
        meta = _cert_meta(m.group(0))
        if meta.get("key_type") == "RSA" and meta.get("key_size", 4096) < 2048:
            out.append({"rule_id": "CERT-WEAK-KEY", "weakness": "short_key", "cwe": "CWE-326", "confidence": "high", "file": str(path), "line": line_of(m.start()), "context": context, "detail": meta, "message": f"certificate with RSA-{meta['key_size']}"})
        if meta.get("sig_hash") in ("sha1", "md5"):
            out.append({"rule_id": "CERT-WEAK-SIG", "weakness": "weak_hash", "cwe": "CWE-328", "confidence": "high", "file": str(path), "line": line_of(m.start()), "context": context, "detail": meta, "message": f"certificate signed with {meta['sig_hash']}"})

    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return out
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        for m in HEX_ASSIGN_RE.finditer(line):
            name, val = m.group("name"), m.group("val")
            if not KEYISH.search(name) or re.search(r"(?i)(pub|hash|digest|expected|vector|kat|test|sample|fingerprint|tag|iv|nonce)", name):
                continue
            out.append({"rule_id": "SECRET-HEX-KEY", "weakness": "hardcoded_key", "cwe": "CWE-321", "confidence": "medium", "file": str(path), "line": i, "context": context,
                        "detail": {"name": name, "length_bits": len(val) * 4, "value_sha256_prefix": hashlib.sha256(val.lower().encode()).hexdigest()[:16], "entropy_bits_per_char": round(_entropy(val.lower()), 2)},
                        "message": f"{len(val) * 4}-bit hex literal assigned to '{name}'"})
        for m in GENERIC_ASSIGN_RE.finditer(line):
            name, val = m.group("name"), m.group("val")
            if (
                _entropy(val) < 3.0
                or val.lower() in {"password", "changeme", "secret", "token"}
                or val.startswith(("http", "{", "$", "%"))
                or re.search(r"(?i)oid\b", name)
                or re.fullmatch(r"\d+(?:\.\d+){3,}", val)
                or re.search(r"ObjectIdentifier\(", line)
            ):
                continue
            out.append({"rule_id": "SECRET-GENERIC", "weakness": "secret_in_source", "cwe": "CWE-798", "confidence": "low", "file": str(path), "line": i, "context": context,
                        "detail": {"name": name, "length": len(val), "entropy_bits_per_char": round(_entropy(val), 2)}, "message": f"possible credential in '{name}'"})
        if AWS_RE.search(line):
            out.append({"rule_id": "SECRET-AWS-ACCESS-KEY", "weakness": "secret_in_source", "cwe": "CWE-798", "confidence": "high", "file": str(path), "line": i, "context": context, "detail": {}, "message": "AWS access key id"})
        if JWT_RE.search(line):
            out.append({"rule_id": "SECRET-JWT", "weakness": "secret_in_source", "cwe": "CWE-798", "confidence": "low", "file": str(path), "line": i, "context": context, "detail": {}, "message": "embedded JWT"})
    return out


def secrets_scan(profile: TargetProfile) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    n = 0
    for p in profile.iter_source_files():
        if p.suffix.lower() in SKIP_EXT:
            continue
        n += 1
        findings += scan_file(p, profile.context_for(p))
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule_id"]))
    return {"tool": "t3-secrets", "tool_version": "1.0", "files_scanned": n, "n_findings": len(findings), "findings": findings}
