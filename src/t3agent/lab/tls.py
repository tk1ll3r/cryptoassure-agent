"""Local CA + server certificates for the TLS endpoints of the lab.

* tls      : cert issued by the lab CA, EC P-256, 30 days, SAN localhost/127.0.0.1
* tls-weak : self-signed RSA-2048 cert that has already expired, CN mismatch (flawed build)
The private keys are left on disk on purpose: they are the "private key file" assets used by
the threat-hunting scenarios (T1552.004).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from t3agent.core.config import Settings, get_settings


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NT219 Topic03 Lab"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write_key(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.chmod(0o600)


def tls_dir(settings: Settings | None = None) -> Path:
    return (settings or get_settings()).lab_runtime / "tls"


def ensure_certs(settings: Settings | None = None, force: bool = False) -> dict[str, Path]:
    d = tls_dir(settings)
    d.mkdir(parents=True, exist_ok=True)
    paths = {
        "ca_cert": d / "ca.pem",
        "ca_key": d / "ca.key",
        "server_cert": d / "server.pem",
        "server_key": d / "server.key",
        "weak_cert": d / "weak-server.pem",
        "weak_key": d / "weak-server.key",
    }
    if not force and all(p.exists() for p in paths.values()):
        return paths
    now = dt.datetime.now(dt.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("NT219 Lab Root CA"))
        .issuer_name(_name("NT219 Lab Root CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    _write_key(paths["ca_key"], ca_key)
    paths["ca_cert"].write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("localhost"))
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_key(paths["server_key"], srv_key)
    paths["server_cert"].write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))

    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    weak_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("cryptovault.internal"))
        .issuer_name(_name("cryptovault.internal"))
        .public_key(weak_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=400))
        .not_valid_after(now - dt.timedelta(days=35))
        .sign(weak_key, hashes.SHA256())
    )
    _write_key(paths["weak_key"], weak_key)
    paths["weak_cert"].write_bytes(weak_cert.public_bytes(serialization.Encoding.PEM))
    return paths
