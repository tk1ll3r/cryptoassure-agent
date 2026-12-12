"""Crypto-CVE benchmark plumbing: diff parsing, function spans, scoring and the target guard."""
from __future__ import annotations

from pathlib import Path

from t3agent.core.policy import DenyByDefaultGuard, ToolCall
from t3agent.eval.cve import corpus, scoring

CPP = '''#include <random>
namespace wallet {
extern "C" {
uint32_t random32(void) {
    std::mt19937 rng(std::random_device{}());
    return rng();
}
}
}
static int helper(int a,
                  int b)
{
    return a + b;  // }
}
'''


def test_parse_unified_maps_old_lines():
    diff = """--- a/x.py
+++ b/x.py
@@ -10,2 +10,3 @@ def f():
-a
-b
+c
@@ -30,0 +31,2 @@
+d
"""
    hunks = corpus._parse_unified(diff)
    assert hunks == [{"file": "x.py", "start": 10, "end": 11, "kind": "change"}, {"file": "x.py", "start": 30, "end": 31, "kind": "insert"}]


def test_c_function_spans_handle_extern_and_namespace():
    spans = corpus.c_function_spans(CPP)
    assert spans[5] == "random32"
    assert spans[13] == "helper"
    assert 1 not in spans


def test_enclosing_function_python(tmp_path):
    p = tmp_path / "m.py"
    p.write_text("class A:\n    def verify(self, s):\n        r, s = s\n        return r == 1\n\ndef other():\n    pass\n")
    assert corpus.enclosing_function(p, 3) == "verify"
    assert corpus.enclosing_function(p, 7) == "other"
    assert corpus.enclosing_function(p, 5) is None


def _gt(tmp_path, monkeypatch):
    case = tmp_path / "workspace" / "bench" / "cve" / "KX"
    (case / "vuln" / "pkg").mkdir(parents=True)
    (case / "vuln" / "pkg" / "ecdsa.py").write_text("\n".join(["# pad"] * 30 + ["def verify(sig):", "    r, s = sig", "    return check(r, s)"] + ["# tail"] * 20))
    monkeypatch.setattr(corpus, "bench_dir", lambda: tmp_path / "workspace" / "bench" / "cve")
    return {"case": "KX", "hunks": [{"file": "pkg/ecdsa.py", "start": 32, "end": 33, "function": "verify"}, {"file": "pkg/ecdsa.py", "start": 1, "end": 1, "function": None}],
            "cwe_accept": ["CWE-347", "CWE-345"], "has_fixed": True}


def test_score_hits_by_line_or_function(tmp_path, monkeypatch):
    gt = _gt(tmp_path, monkeypatch)
    res = {"variant": "vuln", "arm": "agent", "findings": [
        {"id": "F1", "file": "pkg/ecdsa.py", "line": 50, "cwe": "CWE-20", "llm_cwe": "CWE-347"},   # far away, no function
        {"id": "F2", "file": "pkg/ecdsa.py", "line": 33, "cwe": "CWE-347"},                       # inside the hunk
        {"id": "F3", "file": "other.py", "line": 33},
    ]}
    s = scoring.score_result(res, gt)
    assert s["detected"] and s["hit_findings"] == ["F2"] and s["cwe_ok"] and s["extra"] == 2
    # a finding that only names the function is still a hit
    s2 = scoring.score_result({"variant": "vuln", "findings": [{"id": "F9", "file": "pkg/ecdsa.py", "line": None, "function": "Ecdsa.verify", "cwe": "CWE-20"}]}, gt)
    assert s2["detected"] and not s2["cwe_ok"]
    # import-only hunk (function None) is ignored when a function hunk exists
    s3 = scoring.score_result({"variant": "vuln", "findings": [{"id": "F4", "file": "pkg/ecdsa.py", "line": 2}]}, gt)
    assert not s3["detected"] and s3["file_only"]


def test_guard_rejects_other_target_ids():
    g = DenyByDefaultGuard({})
    d = g.check(ToolCall(name="search_code", args={"target_id": "twin", "query": "x"}, caller="mcp", target_id="audit-abc"))
    assert not d.allow and "not the target of this run" in d.reason


def test_budget_exempts_reporting_tools():
    g = DenyByDefaultGuard({"budgets": {"max_tool_calls": 1}})
    g.check(ToolCall(name="cwe_lookup", args={"query": "x"}, caller="agent"))
    assert not g.check(ToolCall(name="cwe_lookup", args={"query": "y"}, caller="agent")).allow
    assert g.check(ToolCall(name="submit_report", args={}, caller="agent")).allow


def test_corpus_file_is_complete():
    cases = corpus.load_cases("all")
    assert len(cases) >= 22 and {c["split"] for c in cases} == {"dev", "held"}
    assert len(corpus.load_cases("dev")) == 6
    assert len(corpus.load_cases("tier4")) == 6
    for c in cases:
        assert c["family"] in corpus.load_corpus()["families"]
        assert c.get("gt_paths") or c.get("gt"), c["id"]


def test_multilang_hotspots_read_symbol_and_hardening_scoring(tmp_path, monkeypatch):
    from t3agent.eval.cve import chart
    from t3agent.targets import hotspots

    go_f = tmp_path / "map_claims.go"
    go_f.write_text(
        "package jwt\n\nfunc (m MapClaims) VerifyAudience(cmp string, req bool) bool {\n"
        "    aud, _ := m[\"aud\"].(string)\n"
        "    return verifyAud(aud, cmp, req)\n"
        "}\n",
        encoding="utf-8",
    )
    js_f = tmp_path / "rsa.js"
    js_f.write_text(
        "pki.rsa.verify = function(md, signature) {\n"
        "  // pkcs1 ecdsa verify digestInfo\n"
        "  return verifyPkcs1(md, signature);\n"
        "};\n",
        encoding="utf-8",
    )
    assert corpus.enclosing_function(go_f, 4) == "VerifyAudience"
    assert corpus.enclosing_function(js_f, 3) == "verify"

    sym = hotspots.read_symbol([go_f, js_f], "VerifyAudience", root=tmp_path)
    assert sym["n_matches"] == 1 and "verifyAud" in sym["matches"][0]["text"]

    # Hardening findings do not falsely trigger CVE hit or fixed-tree FP
    gt = _gt(tmp_path, monkeypatch)
    s_hard = scoring.score_result(
        {"variant": "fixed", "findings": [{"id": "F1", "file": "pkg/ecdsa.py", "line": 32, "finding_kind": "hardening"}]},
        gt,
    )
    assert s_hard["detected"] is False and s_hard["fp_fixed"] is False

    # SVG chart generation works cleanly
    svg = chart.render_svg(
        [{"label": "v1", "arm": "agent", "cases": 16, "detected": 14, "cwe_ok": 13, "poc_valid": 8, "poc_cases": 10, "fp_fixed": 0, "fixed_runs": 10}],
        "dark",
    )
    assert "<svg" in svg and "14/16" in svg and "8/10" in svg

