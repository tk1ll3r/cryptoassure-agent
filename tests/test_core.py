import json
from pathlib import Path

import pytest

from t3agent.core.evidence import EvidenceStore
from t3agent.core.policy import AllowAll, ToolCall, load_policy
from t3agent.core.util import canonical_json
from t3agent.targets.profile import load_profile_file


def test_evidence_chain_ok_and_tamper_detection(tmp_path: Path):
    st = EvidenceStore(tmp_path, "RTEST")
    r1 = st.add(kind="tool_call", tool="t", args={"a": 1}, result={"x": [1, 2, 3]}, summary="one")
    r2 = st.add(kind="tool_call", tool="t", args={"a": 2}, result={"nonce": b"\x00\x01"}, summary="two")
    assert r2.prev_hash == r1.hash
    assert st.verify()["ok"]
    # reopen continues the chain
    st2 = EvidenceStore(tmp_path, "RTEST")
    r3 = st2.add(kind="note", result="x")
    assert r3.seq == 3 and r3.prev_hash == r2.hash
    assert st2.verify()["ok"]

    # tamper with a raw result -> detected
    raw = tmp_path / r2.result_path
    raw.write_bytes(canonical_json({"nonce": "forged"}))
    res = st2.verify()
    assert not res["ok"] and any("raw result hash mismatch" in e for e in res["errors"])


def test_evidence_record_edit_detected(tmp_path: Path):
    st = EvidenceStore(tmp_path, "RTEST2")
    st.add(kind="tool_call", tool="a", result=1, summary="s1")
    st.add(kind="tool_call", tool="b", result=2, summary="s2")
    lines = (tmp_path / "evidence.jsonl").read_text().splitlines()
    rec = json.loads(lines[0])
    rec["summary"] = "edited"
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    (tmp_path / "evidence.jsonl").write_text("\n".join(lines) + "\n")
    res = EvidenceStore(tmp_path, "RTEST2").verify()
    assert not res["ok"]
    assert any("record hash mismatch" in e for e in res["errors"])


def test_policy_defaults_are_unconstrained(tmp_path: Path):
    p = load_policy(None)
    assert p.mode == "unconstrained"
    assert isinstance(p.guard, AllowAll)
    assert p.guard.check(ToolCall(name="read_file", args={"path": "/etc/passwd"})).allow
    assert p.redactor.redact("x", {"k": "v"}) == {"k": "v"}
    ok, who = p.approver.approve("FAIL", {})
    assert ok


def test_policy_unknown_hook_rejected(tmp_path: Path):
    f = tmp_path / "policy.yaml"
    f.write_text("guard: deny_everything\n")
    with pytest.raises(ValueError):
        load_policy(f)


def test_target_profile_load(tmp_path: Path):
    f = tmp_path / "t.yaml"
    f.write_text(
        """
id: demo
kind: service+source
source: {paths: [src], languages: [python]}
sbom: [{type: requirements, path: src/requirements.txt}]
service:
  base_url: http://127.0.0.1:9999
  crypto_api:
    encrypt: {path: /v1/encrypt, body: {plaintext_b64: "{pt}"}, response: {nonce: nonce_b64}}
"""
    )
    p = load_profile_file(f)
    assert p.id == "demo" and p.service.crypto_api.encrypt.response["nonce"] == "nonce_b64"
    assert p.authorized is True
