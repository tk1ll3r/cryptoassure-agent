"""`t3 targets init` drafting from an OpenAPI document, log sniffing, and the SARIF export."""
from __future__ import annotations

import json
from pathlib import Path

from t3agent.report import sarif as SR
from t3agent.targets import onboard as O
from t3agent.targets.profile import TargetProfile

FIX = Path(__file__).parent / "fixtures"


def test_draft_from_openapi_and_source(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print(1)\n")
    (tmp_path / "src" / "poetry.lock").write_text('[[package]]\nname = "pyjwt"\nversion = "2.8.0"\n')
    doc = json.loads((FIX / "productsim_openapi.json").read_text())
    prof, notes = O.draft_profile("shop", base_url="https://localhost:8085", openapi=doc, source=[str(tmp_path / "src")])
    p = TargetProfile(**prof)  # the draft loads
    svc = p.service
    assert svc.health_path == "/healthz" and svc.auth.type == "login" and svc.auth.login.path == "/api/login"
    assert svc.auth.login.body == {"username": "${SHOP_USER}", "password": "${SHOP_PASS}"} and svc.auth.login.token.path == "access_token"
    assert svc.jwt.protected.path == "/api/me" and svc.jwt.jwks_url == "/.well-known/jwks.json"
    kinds = {s.material_type: s for s in svc.samplers}
    assert set(kinds) == {"csrf", "reset_token", "api_key"}
    assert kinds["csrf"].fresh_client and not kinds["csrf"].request.auth and kinds["api_key"].request.auth
    assert [s.type for s in p.sbom] == ["poetry_lock"] and p.source.languages == ["python"]
    assert any("'data'" in n for n in notes) and any("SHOP_USER" in n for n in notes)
    assert {"SR-01", "SR-04", "CR-04"} <= set(p.assurance.required)


def test_classify_field():
    assert O.classify_field("csrf_token", "/api/login") == "csrf"
    assert O.classify_field("debug_token", "/api/password-reset") == "reset_token"
    assert O.classify_field("api_key", "/api/keys") == "api_key"
    assert O.classify_field("access_token", "/api/login") is None
    assert O.classify_field("nonce", "/v1/encrypt") == "nonce"


def test_sniff_logs(tmp_path):
    ct = tmp_path / "ct.json"
    ct.write_text(json.dumps({"Records": [{"eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "userIdentity": {}}]}))
    k8s = tmp_path / "k8s.log"
    k8s.write_text(json.dumps({"apiVersion": "audit.k8s.io/v1", "auditID": "1", "verb": "get"}) + "\n")
    aud = tmp_path / "audit.log"
    aud.write_text("type=SYSCALL msg=audit(1.0:1): syscall=257\n")
    gen = tmp_path / "app.jsonl"
    gen.write_text(json.dumps({"ts": 1, "actor": "a", "op": "x", "status": "ok", "client_ip": "1.2.3.4"}) + "\n")
    txt = tmp_path / "app.log"
    txt.write_text("2026-01-01 INFO started\n")
    assert O.sniff_log(str(ct))["type"] == "cloudtrail_json"
    assert O.sniff_log(str(k8s))["type"] == "k8s_audit"
    assert O.sniff_log(str(aud))["type"] == "auditd_raw"
    g = O.sniff_log(str(gen))
    assert g["type"] == "generic_jsonl" and g["mapping"] == {"ts": "ts", "principal": "actor", "action": "op", "result": "status", "source_ip": "client_ip"}
    assert O.sniff_log(str(txt))["type"] == "text"


def test_sarif_structure(monkeypatch, tmp_path):
    src = tmp_path / "repo"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "tokens.py").write_text("x\n" * 30)
    findings = [
        {"finding_id": "R1:F001", "weakness": "weak_prng", "title": "Weak PRNG", "description": "random.getrandbits", "severity": "high", "confidence": "high",
         "cwe": {"id": "CWE-338", "name": "Use of Cryptographically Weak PRNG"}, "location": {"file": str(src / "pkg" / "tokens.py"), "line": 12, "snippet": "random.getrandbits(128)"},
         "detectors": ["t3.py.weak-prng-bytes", "DT-SAMPLE-APIKEY"], "evidence_ids": ["R1:E1"], "requirement_ids": ["SR-01"], "cves": [], "status": "open", "extra": {}},
        {"finding_id": "R1:F002", "weakness": "truncated_output", "title": "Too short", "description": "32 bits", "severity": "medium", "confidence": "high",
         "cwe": {"id": "CWE-331"}, "location": {"file": "POST https://shop/api/reset #reset"}, "detectors": ["DT-SAMPLE-RESET"], "evidence_ids": ["R1:E2"],
         "requirement_ids": [], "cves": [], "status": "open", "extra": {"likely_code": [{"finding_id": "R1:F001", "location": f"{src / 'pkg' / 'tokens.py'}:20", "weakness": "weak_prng"}]}},
    ]
    run = {"manifest": {"run_id": "R1", "target_id": "shop", "status": "done", "created_at": "a", "finished_at": "b", "gate": {"verdict": "FAIL", "reasons": ["x"]},
                        "target_info": {"environment": "staging"}}, "findings": findings}
    monkeypatch.setattr(SR, "load_run", lambda run_id: run)
    monkeypatch.setattr(SR, "_source_roots", lambda t: [src.resolve()])
    d = SR.build_sarif("R1")
    assert d["version"] == "2.1.0" and d["$schema"].endswith("sarif-2.1.0.json")
    r = d["runs"][0]
    rules = {x["id"]: x for x in r["tool"]["driver"]["rules"]}
    assert rules["t3/weak_prng"]["properties"]["security-severity"] == "8.0" and "external/cwe/cwe-338" in rules["t3/weak_prng"]["properties"]["tags"]
    a, b = r["results"]
    loc = a["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "pkg/tokens.py", "uriBaseId": "SRCROOT"} and loc["region"]["startLine"] == 12
    assert a["level"] == "error" and r["tool"]["driver"]["rules"][a["ruleIndex"]]["id"] == a["ruleId"]
    assert b["level"] == "warning" and b["locations"][0]["physicalLocation"]["region"]["startLine"] == 20 and b["relatedLocations"]
    assert b["locations"][0]["logicalLocations"][0]["name"].startswith("POST https://shop")
    assert r["originalUriBaseIds"]["SRCROOT"]["uri"].startswith("file://") and r["invocations"][0]["properties"]["gate"] == "FAIL"
    assert a["partialFingerprints"]["t3FindingHash/v1"] == SR.fingerprint(findings[0])
