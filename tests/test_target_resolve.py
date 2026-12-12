"""Targets named in a prompt: parsing, safety checks and ad-hoc profile creation."""
from __future__ import annotations

from pathlib import Path

import pytest

from t3agent.core.config import get_settings
from t3agent.targets.resolve import adhoc_id, materialize, parse_target_refs, resolve_prompt


def kinds(text):
    return [(r.kind, r.spec) for r in parse_target_refs(text)]


def test_repo_refs_with_ref_forms():
    refs = parse_target_refs("audit github.com/starkbank/ecdsa-python@v2.0.0 and https://github.com/jpadilla/pyjwt/tree/2.3.0.")
    assert [(r.kind, r.url, r.ref) for r in refs] == [
        ("repo", "https://github.com/starkbank/ecdsa-python.git", "v2.0.0"),
        ("repo", "https://github.com/jpadilla/pyjwt.git", "2.3.0"),
    ]
    assert refs[0].label == "starkbank/ecdsa-python@v2.0.0"


def test_generic_git_url():
    refs = parse_target_refs("clone https://git.example.org/team/lib.git@abc1234 please")
    assert refs[0].kind == "repo" and refs[0].ref == "abc1234" and refs[0].url == "https://git.example.org/team/lib.git"


def test_web_target_needs_scope_ack_unless_local():
    refs = parse_target_refs("scan https://staging.shop.example/api/v1 and http://localhost:9999/x")
    assert refs[0].kind == "web" and refs[0].spec == "https://staging.shop.example" and refs[0].needs_scope_ack
    assert refs[1].kind == "web" and not refs[1].needs_scope_ack


def test_lab_url_maps_to_existing_profile():
    s = get_settings()
    port = s.port("cryptovault_secure")
    refs = parse_target_refs(f"check http://{s.lab.host}:{port}/health")
    assert refs and refs[0].kind == "known" and refs[0].known_id == "cryptovault-secure"


def test_mentions_and_unknown_mentions():
    refs = parse_target_refs("@productsim-flawed vs @definitely-not-a-target, mail a@b.com")
    assert [(r.kind, r.spec) for r in refs] == [("known", "productsim-flawed"), ("invalid", "definitely-not-a-target")]


def test_paths_slash_commands_and_bad_schemes(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    refs = parse_target_refs(f"/compact then audit {d} and /no/such/dir/here, not file:///etc/passwd or javascript:alert(1)")
    got = [(r.kind, r.error) for r in refs]
    assert ("path", None) in got
    assert ("invalid", "folder not found") in got
    assert sum(1 for k, e in got if e == "unsupported URL scheme") == 2
    assert not any(r.spec.endswith("compact") for r in refs)


def test_adhoc_ids_are_stable_and_safe():
    r = parse_target_refs("github.com/Some.Org/Repo_Name@V1/../x")[0]
    tid = adhoc_id(r)
    assert tid.startswith("repo-") and "/" not in tid and ".." not in tid


def test_web_profile_written_unauthorized_until_ack(tmp_path, monkeypatch):
    monkeypatch.setenv("T3_ROOT", str(tmp_path))
    get_settings.cache_clear()
    try:
        (tmp_path / "configs" / "targets").mkdir(parents=True)
        out = resolve_prompt("probe https://api.example.test/v1", fetch=False)
        assert out["targets"] == [] and out["needs_ack"] and out["needs_ack"][0]["spec"] == "https://api.example.test"
        out = resolve_prompt("probe https://api.example.test/v1", scope_ack=["api.example.test"], fetch=False)
        assert out["targets"] == ["web-api-example-test"]
        from t3agent.targets.profile import get_target

        prof = get_target("web-api-example-test")
        assert prof.authorized and prof.service.base_url == "https://api.example.test" and prof.environment == "staging"
        assert (tmp_path / "workspace" / "targets" / "web-api-example-test.yaml").exists()
    finally:
        get_settings.cache_clear()


def test_local_folder_profile(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "configs" / "targets").mkdir(parents=True)
    proj = tmp_path / "mycode"
    proj.mkdir()
    (proj / "a.py").write_text("import random\n")
    monkeypatch.setenv("T3_ROOT", str(root))
    get_settings.cache_clear()
    try:
        out = resolve_prompt(f"audit {proj}", fetch=False)
        assert out["targets"] == ["local-mycode"]
        assert (root / "configs" / "targets" / "local-mycode.yaml").exists()
        # the same folder named again resolves to the existing profile
        assert resolve_prompt(f"again {proj}", fetch=False)["targets"] == ["local-mycode"]
    finally:
        get_settings.cache_clear()


def test_explicit_specs_win_over_prompt():
    out = resolve_prompt("ignore github.com/a/b", explicit=["productsim-flawed"], fetch=False)
    assert out["targets"] == ["productsim-flawed"]
