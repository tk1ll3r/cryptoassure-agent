from t3agent.agent import findings as F
from t3agent.agent import gate as G
from t3agent.agent.verifier import fuse
from t3agent.core.models import Location
from t3agent.core.runs import RunContext


def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("T3_EVIDENCE_DIR", str(tmp_path))
    from t3agent.core import config

    config.get_settings.cache_clear()
    return RunContext("cryptovault-flawed", "test")


def test_static_dynamic_correlation_and_consequence(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    e1 = ctx.evidence.add(kind="tool_call", tool="semgrep", summary="static", result={"x": 1}).evidence_id
    e2 = ctx.evidence.add(kind="observation", tool="dynamic:DT-JWT-UNSIGNED", summary="dyn", result={"y": 1}).evidence_id
    e3 = ctx.evidence.add(kind="observation", tool="dynamic:DT-JWT-EXPIRED", summary="dyn", result={"z": 1}).evidence_id
    static = F.make_finding(ctx, weakness="jwt_no_verify", title="jwt off", target_id="t", evidence_ids=[e1], detectors=["rule"], location=Location(file="tokens.py", line=28), confidence="medium")
    dup = F.make_finding(ctx, weakness="jwt_no_verify", title="jwt off", target_id="t", evidence_ids=[e1], detectors=["rule2"], location=Location(file="tokens.py", line=28))
    dyn = F.make_finding(ctx, weakness="jwt_no_verify", title="unsigned accepted", target_id="t", evidence_ids=[e2], detectors=["DT-JWT-UNSIGNED"], extra={"dynamic": {"test_id": "DT-JWT-UNSIGNED", "summary": "accepted"}})
    conseq = F.make_finding(ctx, weakness="jwt_expired_accepted", title="expired accepted", target_id="t", evidence_ids=[e3], detectors=["DT-JWT-EXPIRED"], extra={"dynamic": {"test_id": "DT-JWT-EXPIRED", "summary": "accepted"}})
    out, rep = fuse(ctx, [static, dup, dyn, conseq], [])
    assert len(out) == 1
    f = out[0]
    assert f.confidence == "high" and f.grounding == "supported"
    assert set(f.evidence_ids) == {e1, e2, e3}
    assert rep["deduplicated"] == 1 and rep["dynamic_confirmations"] and rep["consequences_merged"]
    assert f.cwe.id == "CWE-347"


def test_contradiction_and_unsupported(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    e1 = ctx.evidence.add(kind="tool_call", tool="semgrep", summary="s", result={}).evidence_id
    f1 = F.make_finding(ctx, weakness="counter_reset", title="counter", target_id="t", evidence_ids=[e1], detectors=["r"], location=Location(file="a.py", line=3), confidence="high")
    f2 = F.make_finding(ctx, weakness="hardcoded_key", title="key", target_id="t", evidence_ids=["bogus:E9999"], detectors=["r"], location=Location(file="b.py", line=1), confidence="high")
    out, rep = fuse(ctx, [f1, f2], [{"test_id": "DT-NONCE-RESTART", "status": "PASS", "summary": "no reuse", "evidence_id": "x"}])
    by = {f.weakness: f for f in out}
    assert by["counter_reset"].confidence == "medium" and rep["contradictions"]
    assert by["hardcoded_key"].grounding == "unsupported" and by["hardcoded_key"].confidence == "low"
    v = G.evaluate(out)
    # counter_reset critical/medium-confidence still blocks; the unsupported one does not
    assert v.verdict == "FAIL" and by["counter_reset"].finding_id in v.blocking_findings and by["hardcoded_key"].finding_id not in v.blocking_findings


def test_candidate_finding_does_not_fail_the_gate(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    e1 = ctx.evidence.add(kind="tool_call", tool="semgrep", summary="s", result={}).evidence_id
    candidate = F.make_finding(ctx, weakness="weak_prng", title="agent claim", target_id="t", evidence_ids=[e1],
                               detectors=["llm:test"], location=Location(file="DHE.py", line=6), confidence="high",
                               verification="candidate")
    confirmed = F.make_finding(ctx, weakness="hardcoded_key", title="detector", target_id="t", evidence_ids=[e1],
                               detectors=["rule"], location=Location(file="DHE.py", line=7), confidence="high")
    out, _ = fuse(ctx, [candidate, confirmed], [])
    verdict = G.evaluate(out)
    assert verdict.verdict == "FAIL"
    assert candidate.finding_id not in verdict.blocking_findings
    assert confirmed.finding_id in verdict.blocking_findings
    passed = G.evaluate([candidate])
    assert passed.verdict == "PASS"
    assert any("candidate" in r for r in passed.reasons)


def test_gate_demo_context_is_conditional(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    e1 = ctx.evidence.add(kind="tool_call", tool="semgrep", summary="s", result={}).evidence_id
    f = F.make_finding(ctx, weakness="weak_prng", title="rand", target_id="t", evidence_ids=[e1], detectors=["r"], location=Location(file="DHE.py", line=6), confidence="high", context="teaching_demo")
    out, _ = fuse(ctx, [f], [])
    assert G.evaluate(out).verdict == "CONDITIONAL"
    assert G.evaluate([]).verdict == "PASS"
    skipped = G.evaluate([], options={"no_dynamic": True})
    assert skipped.verdict == "CONDITIONAL"
    assert "explicitly skipped" in skipped.reasons[0]
    assert G.evaluate([], dynamic_results=[{"test_id": "DT-X", "status": "ERROR"}]).verdict == "CONDITIONAL"
