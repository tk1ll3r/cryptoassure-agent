"""Client-bundle intelligence: signals are evidence, raw secret values never leave the analyzer."""
from __future__ import annotations

import base64
import json

from t3agent.agent.findings import from_js_intel
from t3agent.agent.hypotheses import generate_hypotheses
from t3agent.core.runs import RunContext
from t3agent.targets.jsintel import analyze_javascript
from t3agent.targets.surface import Endpoint, SurfaceModel


def _b64(value: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def test_analyze_javascript_flags_weak_rng_and_redacts_secret():
    secret = "0123456789abcdef0123456789abcdef"
    js = f'''
    const nonce = Math.random().toString(16);
    const key = "{secret}";
    fetch("/api/keys");
    import("./crypto.js");
    //# sourceMappingURL=app.js.map
    '''
    out = analyze_javascript(js, "https://mock.example/assets/app.js", "https://mock.example")
    kinds = {s["kind"] for s in out["signals"]}
    assert "weak_rng" in kinds
    assert any(e.endswith("/api/keys") for e in out["endpoints"])
    assert any(e.endswith("/crypto.js") for e in out["imports"])
    assert any(e.endswith("/app.js.map") for e in out["source_maps"])
    persisted = json.dumps({"signals": out["signals"], "secrets": out["secrets"]})
    assert secret not in persisted
    assert "0123456789abcdef" not in persisted
    assert all("excerpt" not in s for s in out["signals"] + out["secrets"])


def test_analyze_javascript_maps_vite_root_relative_preload_to_single_assets_dir():
    js = ('const deps = ["assets/AccountMenu-abc.js", "assets/crypto/crypto.module-abc.js"]; '
          'import("./Chat.js");')
    out = analyze_javascript(js, "https://mock.example/assets/index.js", "https://mock.example")
    assert "https://mock.example/assets/AccountMenu-abc.js" in out["imports"]
    assert "https://mock.example/assets/crypto/crypto.module-abc.js" in out["imports"]
    assert "https://mock.example/assets/Chat.js" in out["imports"]
    assert not any("/assets/assets/" in u for u in out["imports"])

    nested = 'const deps = ["assets/crypto/CryptoGatewayClient-abc.js"];'
    out = analyze_javascript(nested, "https://mock.example/assets/crypto/crypto.module.js",
                             "https://mock.example")
    assert "https://mock.example/assets/crypto/CryptoGatewayClient-abc.js" in out["imports"]


def test_analyze_javascript_extracts_client_api_methods_without_executing_them():
    js = '''
    async function retire(keyId) {
      return this.request(`/crypto/api/keys/${encodeURIComponent(keyId)}/retire`,
        {method:`POST`, body:`{}`});
    }
    fetch("/api/verify", { method: "POST", body: JSON.stringify({proof: p}) });
    axios.delete("/api/sessions/current");
    fetch("/api/items");
    fetch("https://third-party.invalid/api/collect", {method:"POST"});
    '''
    out = analyze_javascript(js, "https://mock.example/assets/app.js", "https://mock.example")
    calls = {(c["method"], c["path"]) for c in out["api_calls"]}
    assert ("POST", "/crypto/api/keys/{param}/retire") in calls
    assert ("POST", "/api/verify") in calls
    assert ("DELETE", "/api/sessions/current") in calls
    assert ("GET", "/api/items") in calls
    assert all("third-party" not in c["path"] for c in out["api_calls"])
    templated = next(c for c in out["api_calls"] if c["path"].endswith("/retire"))
    assert templated["template"] is True and templated["url"] is None
    verify = next(c for c in out["api_calls"] if c["path"] == "/api/verify")
    assert verify["method"] == "POST" and verify["body_fields"] == ["proof"]


def test_analyze_javascript_marks_service_role_jwt_critical_without_copying_it():
    token = ".".join([_b64({"alg": "HS256", "typ": "JWT"}), _b64({"role": "service_role"}), "signature-value-123"])
    out = analyze_javascript(f'const key = "{token}";', "https://mock.example/assets/app.js", "https://mock.example")
    secret = next(s for s in out["secrets"] if s["kind"] == "jwt")
    assert secret["role"] == "service_role"
    assert secret["auto"] is True and secret["severity"] == "critical"
    assert token not in json.dumps(out["secrets"])


def test_timestamp_signal_is_low_confidence_and_deduplicated_by_field():
    js = "token=Date.now(); token=Date.now()+1;"
    out = analyze_javascript(js, "https://mock.example/assets/app.js", "https://mock.example")
    signals = [s for s in out["signals"] if s["kind"] == "timestamp_seed"]
    assert len(signals) == 1
    assert signals[0]["auto"] is False
    assert signals[0]["confidence"] == "low" and signals[0]["severity"] == "medium"
    assert signals[0]["detail"]["occurrences"] == 2
    assert "verify the data flow" in signals[0]["message"]


def test_analyze_javascript_skips_vendor_rng_noise():
    out = analyze_javascript("const nonce = Math.random().toString(16);",
                             "https://mock.example/assets/react-vendor.js", "https://mock.example")
    assert out["vendor"] is True
    assert not [s for s in out["signals"] if s["kind"] == "weak_rng"]


def test_client_signal_generates_hypothesis_and_finding_without_secret_value(monkeypatch, tmp_path):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    signal = {
        "asset": "https://mock.example/assets/app.js",
        "kind": "weak_rng",
        "weakness": "weak_prng",
        "severity": "high",
        "confidence": "high",
        "auto": True,
        "message": "Math.random() feeds the security field 'nonce'",
        "line": 7,
        "fingerprint": "abc123",
    }
    surface = SurfaceModel(
        target_id="mocksvc",
        base_url="https://mock.example",
        endpoints=[Endpoint(method="POST", path="/api/crypto/encrypt", tags=["crypto", "state-changing"])],
        js_intel={"evidence_id": "ev-1", "signals": [signal], "assets": [{"url": "https://mock.example/assets/app.js"}]},
    )
    queue = generate_hypotheses(surface)
    hypothesis = next(h for h in queue.hypotheses if h.kind == "client.nonce_predictability")
    assert "POST /api/crypto/encrypt" in hypothesis.endpoint_keys
    assert hypothesis.evidence_ids == ["ev-1"]

    ctx = RunContext("mocksvc", "agent")
    rec = ctx.evidence.add(kind="observation", tool="js_intel", result={"signals": [signal]}, target_id="mocksvc")
    findings = from_js_intel(ctx, "mocksvc", {"signals": [signal]}, rec.evidence_id)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.weakness == "weak_prng" and finding.severity.value == "high"
    assert finding.location and finding.location.file.endswith("/app.js")
    assert signal["message"] in finding.description
    assert "Math.random()" not in (finding.extra.get("js_signal") or {}).get("literal", "")
