"""SBOM collection: normalize components from the files a real product already has
(requirements / pip freeze / poetry.lock / Pipfile.lock / pom / package-lock / yarn.lock / go.mod /
a container's dpkg status / an existing CycloneDX or SPDX SBOM / manual declarations) into one
CycloneDX-like document with PURLs (CPE mapping happens in vulnintel)."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from t3agent.core.util import now_iso
from t3agent.targets.profile import TargetProfile

REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|<=|~=|!=|>|<|===)\s*([A-Za-z0-9_.\-+!*]+)")
# well-known crypto components (CR-07: crypto dependencies must be inventoryable)
CRYPTO_PKGS = {
    # python
    "cryptography", "pyjwt", "ecdsa", "pycryptodome", "pycryptodomex", "pycrypto", "pyopenssl", "bcrypt", "argon2-cffi", "passlib", "nacl", "pynacl",
    "python-jose", "jwcrypto", "m2crypto", "tink", "authlib", "itsdangerous", "paramiko", "rsa", "gnupg", "python-gnupg", "hashids",
    # javascript
    "jsonwebtoken", "jose", "node-forge", "crypto-js", "bcryptjs", "tweetnacl", "elliptic", "node-rsa", "jsrsasign", "sjcl", "jwk-to-pem", "jwks-rsa", "otplib",
    "speakeasy", "uuid", "nanoid", "express-session", "csurf", "passport-jwt",
    # java (artifact ids)
    "bcprov-jdk15on", "bcprov-jdk18on", "bcpkix-jdk18on", "jjwt", "jjwt-api", "jjwt-impl", "nimbus-jose-jwt", "java-jwt", "conscrypt-openjdk", "spring-security-crypto",
    # go (module paths)
    "golang.org/x/crypto", "github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5", "github.com/dgrijalva/jwt-go",
    "gopkg.in/square/go-jose.v2", "github.com/go-jose/go-jose/v3", "github.com/go-jose/go-jose/v4", "github.com/lestrrat-go/jwx", "github.com/lestrrat-go/jwx/v2",
    # native / os packages
    "openssl", "cryptopp", "bouncycastle", "libsodium", "gnutls", "mbedtls", "wolfssl", "boringssl", "libressl", "nss", "libgcrypt", "gnupg",
}
OS_CRYPTO_PREFIXES = ("libssl", "openssl", "libcrypto", "libgcrypt", "libgnutls", "gnutls", "libsodium", "libnss3", "nss", "libmbed", "libwolfssl", "libnettle",
                      "nettle", "libhogweed", "gnupg", "gpg", "libk5crypto", "libcrypt", "ca-certificates", "libp11-kit", "libtasn1", "libssh")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.split("[")[0]).lower()


def is_crypto(name: str, ecosystem: str) -> bool:
    n = name.lower()
    if ecosystem in ("deb", "rpm", "apk"):
        return n.startswith(OS_CRYPTO_PREFIXES)
    if ecosystem == "golang":
        return n in CRYPTO_PKGS or n.startswith(("golang.org/x/crypto", "github.com/golang-jwt/", "github.com/go-jose/", "github.com/lestrrat-go/jwx"))
    return n in CRYPTO_PKGS or _norm(n) in CRYPTO_PKGS


def _comp(name: str, version: str | None, ecosystem: str, source: str, op: str = "==", purl: str | None = None, **extra: Any) -> dict[str, Any]:
    keep_case = ecosystem in ("golang", "maven", "deb", "rpm", "apk", "generic")
    n = name if keep_case else _norm(name)
    purl_type = {"pypi": "pypi", "maven": "maven", "npm": "npm", "golang": "golang", "deb": "deb", "rpm": "rpm", "apk": "apk"}.get(ecosystem, "generic")
    if not purl:
        pname = n
        if purl_type == "npm" and n.startswith("@"):
            pname = "%40" + n[1:]
        if purl_type == "deb":
            pname = f"debian/{n}"
        purl = f"pkg:{purl_type}/{pname}@{version}" if version else f"pkg:{purl_type}/{pname}"
    return {"name": n, "version": version, "version_constraint": op if op != "==" else None, "ecosystem": ecosystem, "purl": purl, "source": source,
            "crypto": is_crypto(n, ecosystem), **extra}


def _purl_eco(purl: str | None) -> str:
    m = re.match(r"pkg:([a-z]+)/", purl or "")
    return {"pypi": "pypi", "maven": "maven", "npm": "npm", "golang": "golang", "deb": "deb", "rpm": "rpm", "apk": "apk"}.get(m.group(1) if m else "", "generic")


def parse_requirements(path: Path) -> list[dict[str, Any]]:
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = REQ_RE.match(line)
        if m:
            out.append(_comp(m.group(1), m.group(3), "pypi", str(path), m.group(2)))
        else:
            out.append(_comp(re.split(r"[;\s]", line)[0], None, "pypi", str(path), "unpinned"))
    return out


def parse_pom(path: Path) -> list[dict[str, Any]]:
    ns = {"m": "http://maven.apache.org/POM/4.0.0"}
    out = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return out
    props = {}
    for p in root.findall("m:properties/*", ns):
        props[p.tag.split("}")[-1]] = (p.text or "").strip()
    for d in root.findall(".//m:dependencies/m:dependency", ns):
        g = (d.findtext("m:groupId", "", ns) or "").strip()
        a = (d.findtext("m:artifactId", "", ns) or "").strip()
        v = (d.findtext("m:version", "", ns) or "").strip()
        if v.startswith("${"):
            v = props.get(v[2:-1], v)
        c = _comp(a, v or None, "maven", str(path))
        c["purl"] = f"pkg:maven/{g}/{a}@{v}" if v else f"pkg:maven/{g}/{a}"
        c["group"] = g
        out.append(c)
    return out


def parse_package_lock(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for k, v in (data.get("packages") or {}).items():
        if not k:
            continue
        out.append(_comp(k.split("node_modules/")[-1], v.get("version"), "npm", str(path)))
    return out


def parse_poetry_lock(path: Path) -> list[dict[str, Any]]:
    import tomllib

    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return [_comp(p["name"], p.get("version"), "pypi", str(path), scope=p.get("category")) for p in data.get("package", [])]


def parse_pipfile_lock(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for section in ("default", "develop"):
        for name, v in (data.get(section) or {}).items():
            ver = (v.get("version") or "").lstrip("=") or None
            out.append(_comp(name, ver, "pypi", str(path), scope="dev" if section == "develop" else "runtime"))
    return out


YARN_V1_KEY = re.compile(r'^"?(@?[^@\s"]+)@')
YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?')


def parse_yarn_lock(path: Path) -> list[dict[str, Any]]:
    """yarn.lock v1 (`name@^1:` + `  version "1.2.3"`) and berry (`"name@npm:^1":` + `  version: 1.2.3`)."""
    out, seen, cur = [], set(), None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            m = YARN_V1_KEY.match(line.split(",")[0].strip())
            cur = m.group(1) if m else None
            continue
        m = YARN_VERSION.match(line)
        if cur and m and not line.startswith("    "):
            if cur != "__metadata" and (cur, m.group(1)) not in seen:
                seen.add((cur, m.group(1)))
                out.append(_comp(cur, m.group(1), "npm", str(path)))
            cur = None
    return out


def parse_go_mod(path: Path) -> list[dict[str, Any]]:
    out, block = [], False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//")[0].strip()
        indirect = "// indirect" in raw
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        if line.startswith("require ") and not line.endswith("("):
            line, block_line = line[len("require "):].strip(), True
        elif block:
            block_line = True
        else:
            block_line = False
        if block_line and line:
            parts = line.split()
            if len(parts) >= 2:
                out.append(_comp(parts[0], parts[1], "golang", str(path), scope="indirect" if indirect else "direct"))
    return out


def parse_dpkg_status(path: Path) -> list[dict[str, Any]]:
    """/var/lib/dpkg/status from a container image or host: installed packages, with the source
    package (what Debian/Ubuntu security trackers and backported fixes refer to)."""
    out = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for para in text.split("\n\n"):
        f: dict[str, str] = {}
        key = None
        for line in para.splitlines():
            if line.startswith((" ", "\t")) and key:
                continue
            k, _, v = line.partition(":")
            key = k.strip()
            f[key] = v.strip()
        if not f.get("Package") or "installed" not in f.get("Status", "install ok installed"):
            continue
        arch = f.get("Architecture")
        c = _comp(f["Package"], f.get("Version"), "deb", str(path), source_package=(f.get("Source") or f["Package"]).split(" ")[0], arch=arch)
        if arch:
            c["purl"] += f"?arch={arch}"
        out.append(c)
    return out


def _cdx_walk(comps: list[dict[str, Any]], path: Path, out: list[dict[str, Any]]) -> None:
    for c in comps or []:
        purl = c.get("purl")
        eco = _purl_eco(purl)
        name = c.get("name", "")
        if c.get("group") and eco == "maven":
            name = c["name"]
        out.append(_comp(name, c.get("version"), eco, str(path), purl=purl, group=c.get("group"), cdx_type=c.get("type")))
        _cdx_walk(c.get("components") or [], path, out)


def parse_cyclonedx(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    out: list[dict[str, Any]] = []
    if text.lstrip().startswith("<"):
        root = ET.fromstring(text)
        for c in root.iter():
            if c.tag.split("}")[-1] != "component":
                continue
            get = lambda tag: next((x.text for x in c if x.tag.split("}")[-1] == tag), None)  # noqa: E731
            purl = get("purl")
            out.append(_comp(get("name") or "", get("version"), _purl_eco(purl), str(path), purl=purl, group=get("group")))
        return out
    data = json.loads(text)
    _cdx_walk(data.get("components") or [], path, out)
    return out


def parse_spdx(path: Path) -> list[dict[str, Any]]:
    """SPDX 2.x JSON (packages[].externalRefs purl) or tag-value (PackageName / PackageVersion / ExternalRef ... purl)."""
    text = path.read_text(encoding="utf-8")
    out = []
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        for p in data.get("packages") or []:
            purl = next((r.get("referenceLocator") for r in p.get("externalRefs") or [] if r.get("referenceType") == "purl"), None)
            if p.get("SPDXID") == "SPDXRef-DOCUMENT" or (p.get("primaryPackagePurpose") == "OPERATING-SYSTEM" and not purl):
                continue
            out.append(_comp(p.get("name", ""), p.get("versionInfo"), _purl_eco(purl), str(path), purl=purl, supplier=p.get("supplier")))
        return out
    cur: dict[str, Any] | None = None
    for line in text.splitlines():
        if line.startswith("PackageName:"):
            if cur:
                out.append(_comp(cur["name"], cur.get("version"), _purl_eco(cur.get("purl")), str(path), purl=cur.get("purl")))
            cur = {"name": line.split(":", 1)[1].strip()}
        elif cur is not None and line.startswith("PackageVersion:"):
            cur["version"] = line.split(":", 1)[1].strip()
        elif cur is not None and line.startswith("ExternalRef:") and " purl " in line:
            cur["purl"] = line.split()[-1]
    if cur:
        out.append(_comp(cur["name"], cur.get("version"), _purl_eco(cur.get("purl")), str(path), purl=cur.get("purl")))
    return out


PARSERS = {"requirements": parse_requirements, "pip_freeze": parse_requirements, "pom": parse_pom, "package_lock": parse_package_lock,
           "poetry_lock": parse_poetry_lock, "pipfile_lock": parse_pipfile_lock, "yarn_lock": parse_yarn_lock, "go_mod": parse_go_mod,
           "dpkg_status": parse_dpkg_status, "cyclonedx": parse_cyclonedx, "spdx": parse_spdx}
# file names `t3 targets init` recognises
LOCKFILES = {"requirements.txt": "requirements", "poetry.lock": "poetry_lock", "Pipfile.lock": "pipfile_lock", "pom.xml": "pom", "package-lock.json": "package_lock",
             "yarn.lock": "yarn_lock", "go.mod": "go_mod", "bom.json": "cyclonedx", "bom.xml": "cyclonedx", "sbom.cdx.json": "cyclonedx", "sbom.spdx.json": "spdx"}


def collect_sbom(profile: TargetProfile) -> dict[str, Any]:
    comps: list[dict[str, Any]] = []
    notes: list[str] = []
    for src in profile.sbom:
        if src.type in ("system", "manual"):
            for c in src.components:
                comps.append(_comp(c["name"], c.get("version"), c.get("ecosystem", "generic"), src.type, purl=c.get("purl"), note=c.get("note")))
            continue
        p = profile.resolve(src.path) if src.path else None
        if not p or not p.exists():
            notes.append(f"missing {src.type} file {src.path}")
            continue
        try:
            got = PARSERS[src.type](p)
        except Exception as e:  # a broken file is reported, not fatal
            notes.append(f"could not parse {src.type} {src.path}: {type(e).__name__}: {e}"[:300])
            continue
        if not got:
            notes.append(f"{src.type} {src.path}: no components found")
        comps += got
    # one entry per purl (several sources may list the same package)
    uniq: dict[str, dict[str, Any]] = {}
    for c in comps:
        uniq.setdefault(c["purl"], c)
    comps = list(uniq.values())
    unpinned = [c["name"] for c in comps if not c["version"] or c.get("version_constraint")]
    if unpinned:
        notes.append(f"not pinned to an exact version (CVE applicability will be UNKNOWN): {', '.join(sorted(set(unpinned)))}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"timestamp": now_iso(), "component": {"name": profile.id, "type": "application"}},
        "components": comps,
        "n_components": len(comps),
        "n_crypto": sum(1 for c in comps if c["crypto"]),
        "notes": notes,
    }
