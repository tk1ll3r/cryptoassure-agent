"""TLS endpoint inspection: certificate (expiry, key, signature hash, SAN, chain) and negotiable
protocol versions / cipher suites."""
from __future__ import annotations

import datetime as dt
import hashlib
import socket
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID

WEAK_SUITES = ["AES128-SHA", "AES256-SHA", "DES-CBC3-SHA", "RC4-SHA", "AES128-SHA256", "AES256-SHA256"]


def _handshake(host: str, port: int, server_name: str | None, *, minv=None, maxv=None, ciphers: str | None = None, timeout: float = 5.0) -> dict[str, Any]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if minv:
        ctx.minimum_version = minv
    if maxv:
        ctx.maximum_version = maxv
    if ciphers:
        try:
            ctx.set_ciphers(ciphers)
        except ssl.SSLError as e:
            return {"ok": False, "error": f"client cannot offer {ciphers}: {e}"}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name or host) as s:
                return {"ok": True, "version": s.version(), "cipher": s.cipher()[0] if s.cipher() else None, "der": s.getpeercert(binary_form=True)}
    except (ssl.SSLError, OSError) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}


def _verify_chain(host: str, port: int, server_name: str | None, ca_file: str | None) -> dict[str, Any]:
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name or host):
                return {"trusted": True, "hostname_ok": True}
    except ssl.SSLCertVerificationError as e:
        return {"trusted": False, "verify_code": e.verify_code, "reason": e.verify_message}
    except (ssl.SSLError, OSError) as e:
        return {"trusted": False, "reason": str(e)[:200]}


def inspect_tls(host: str, port: int, server_name: str | None = None, ca_file: str | None = None) -> dict[str, Any]:
    base = _handshake(host, port, server_name)
    if not base["ok"]:
        return {"reachable": False, "error": base["error"], "host": host, "port": port}
    cert = x509.load_der_x509_certificate(base.pop("der"))
    now = dt.datetime.now(dt.timezone.utc)
    pk = cert.public_key()
    key: dict[str, Any] = {}
    if isinstance(pk, rsa.RSAPublicKey):
        key = {"type": "RSA", "size": pk.key_size}
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        key = {"type": "EC", "size": pk.curve.key_size, "curve": pk.curve.name}
    else:
        key = {"type": type(pk).__name__}
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        sans = [str(n.value) for n in san]
    except x509.ExtensionNotFound:
        sans = []
    expected = server_name or host
    cert_info = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "expired": cert.not_valid_after_utc < now,
        "not_yet_valid": cert.not_valid_before_utc > now,
        "days_left": (cert.not_valid_after_utc - now).days,
        "self_signed": cert.subject == cert.issuer,
        "sig_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "key": key,
        "san": sans,
        "name_matches": expected in sans,
        "sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }
    protocols = {}
    for name, v in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1), ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        r = _handshake(host, port, server_name, minv=v, maxv=v, ciphers="DEFAULT:@SECLEVEL=0" if v < ssl.TLSVersion.TLSv1_2 else None)
        protocols[name] = r["ok"]
    weak = {}
    for suite in WEAK_SUITES:
        r = _handshake(host, port, server_name, maxv=ssl.TLSVersion.TLSv1_2, ciphers=f"{suite}:@SECLEVEL=0")
        weak[suite] = r["ok"]
    return {
        "reachable": True,
        "host": host,
        "port": port,
        "negotiated": {"version": base["version"], "cipher": base["cipher"]},
        "certificate": cert_info,
        "chain": _verify_chain(host, port, server_name, ca_file),
        "protocols": protocols,
        "weak_suites_accepted": [s for s, ok in weak.items() if ok],
    }
