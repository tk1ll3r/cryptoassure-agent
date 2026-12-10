"""SBOM importers on small samples of each published format."""
from __future__ import annotations

import json

from t3agent.tools import sbom as S


def _by_name(comps):
    return {c["name"]: c for c in comps}


def test_cyclonedx_json_nested(tmp_path):
    p = tmp_path / "bom.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "jsonwebtoken", "version": "8.5.1", "purl": "pkg:npm/jsonwebtoken@8.5.1"},
        {"type": "library", "group": "org.bouncycastle", "name": "bcprov-jdk18on", "version": "1.77", "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77",
         "components": [{"type": "library", "name": "inner", "version": "1.0", "purl": "pkg:generic/inner@1.0"}]},
    ]}))
    c = _by_name(S.parse_cyclonedx(p))
    assert c["jsonwebtoken"]["crypto"] and c["jsonwebtoken"]["ecosystem"] == "npm"
    assert c["bcprov-jdk18on"]["purl"] == "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77" and c["bcprov-jdk18on"]["crypto"]
    assert "inner" in c


def test_cyclonedx_xml(tmp_path):
    p = tmp_path / "bom.xml"
    p.write_text('<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"><components>'
                 '<component type="library"><name>cryptography</name><version>41.0.7</version><purl>pkg:pypi/cryptography@41.0.7</purl></component>'
                 '</components></bom>')
    c = _by_name(S.parse_cyclonedx(p))
    assert c["cryptography"]["version"] == "41.0.7" and c["cryptography"]["crypto"]


def test_spdx_json_and_tag_value(tmp_path):
    j = tmp_path / "sbom.spdx.json"
    j.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"SPDXID": "SPDXRef-Package-openssl", "name": "openssl", "versionInfo": "3.0.11-1~deb12u2",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64"}]},
        {"SPDXID": "SPDXRef-Package-pyjwt", "name": "PyJWT", "versionInfo": "2.8.0",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/pyjwt@2.8.0"}]},
    ]}))
    c = _by_name(S.parse_spdx(j))
    assert c["openssl"]["ecosystem"] == "deb" and c["openssl"]["crypto"]
    assert c["pyjwt"]["purl"] == "pkg:pypi/pyjwt@2.8.0" and c["pyjwt"]["crypto"]
    t = tmp_path / "sbom.spdx"
    t.write_text("SPDXVersion: SPDX-2.3\nPackageName: golang.org/x/crypto\nPackageVersion: v0.17.0\n"
                 "ExternalRef: PACKAGE-MANAGER purl pkg:golang/golang.org/x/crypto@v0.17.0\nPackageName: other\nPackageVersion: 1\n")
    c = _by_name(S.parse_spdx(t))
    assert c["golang.org/x/crypto"]["crypto"] and c["golang.org/x/crypto"]["version"] == "v0.17.0" and "other" in c


def test_python_locks(tmp_path):
    pl = tmp_path / "poetry.lock"
    pl.write_text('[[package]]\nname = "PyJWT"\nversion = "2.8.0"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n')
    c = _by_name(S.parse_poetry_lock(pl))
    assert c["pyjwt"]["version"] == "2.8.0" and c["pyjwt"]["crypto"] and not c["requests"]["crypto"]
    pf = tmp_path / "Pipfile.lock"
    pf.write_text(json.dumps({"_meta": {}, "default": {"cryptography": {"version": "==42.0.5"}}, "develop": {"pytest": {"version": "==8.0.0"}}}))
    c = _by_name(S.parse_pipfile_lock(pf))
    assert c["cryptography"]["version"] == "42.0.5" and c["pytest"]["scope"] == "dev"


def test_yarn_v1_and_berry(tmp_path):
    v1 = tmp_path / "yarn.lock"
    v1.write_text('# yarn lockfile v1\n\n"jsonwebtoken@^8.5.1", jsonwebtoken@~8:\n  version "8.5.1"\n  resolved "https://x"\n  dependencies:\n    jws "^3.2.2"\n\n'
                  '"@types/node@*":\n  version "20.1.0"\n')
    c = _by_name(S.parse_yarn_lock(v1))
    assert c["jsonwebtoken"]["version"] == "8.5.1" and c["jsonwebtoken"]["crypto"]
    assert c["@types/node"]["purl"] == "pkg:npm/%40types/node@20.1.0"
    berry = tmp_path / "yarn2.lock"
    berry.write_text('__metadata:\n  version: 6\n\n"jose@npm:^4.15.0":\n  version: 4.15.4\n  resolution: "jose@npm:4.15.4"\n')
    c = _by_name(S.parse_yarn_lock(berry))
    assert c["jose"]["version"] == "4.15.4" and "__metadata" not in c


def test_go_mod(tmp_path):
    p = tmp_path / "go.mod"
    p.write_text("module example.com/shop\n\ngo 1.22\n\nrequire github.com/golang-jwt/jwt/v5 v5.2.0\n\nrequire (\n"
                 "\tgolang.org/x/crypto v0.17.0\n\tgithub.com/stretchr/testify v1.8.4 // indirect\n)\n")
    c = _by_name(S.parse_go_mod(p))
    assert c["golang.org/x/crypto"]["crypto"] and c["golang.org/x/crypto"]["purl"] == "pkg:golang/golang.org/x/crypto@v0.17.0"
    assert c["github.com/golang-jwt/jwt/v5"]["crypto"]
    assert c["github.com/stretchr/testify"]["scope"] == "indirect" and not c["github.com/stretchr/testify"]["crypto"]


def test_dpkg_status(tmp_path):
    p = tmp_path / "status"
    p.write_text("Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\nDescription: x\n multi-line\n\n"
                 "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2+b2\n\n"
                 "Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1\n")
    c = _by_name(S.parse_dpkg_status(p))
    assert set(c) == {"libssl3", "bash"}
    assert c["libssl3"]["crypto"] and c["libssl3"]["source_package"] == "openssl"
    assert c["libssl3"]["purl"] == "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64" and not c["bash"]["crypto"]
