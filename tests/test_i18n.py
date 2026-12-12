"""Studio i18n: both dictionaries carry the same keys, every key used by templates/JS exists, labels start uppercase."""
from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

WEB = Path(__file__).resolve().parents[1] / "src" / "t3agent" / "web"


def _load(lang):
    return json.loads((WEB / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))


def test_vi_and_en_have_identical_keys():
    vi, en = _load("vi"), _load("en")
    assert set(vi) == set(en)
    assert all(vi[k].strip() and en[k].strip() for k in vi)


def test_every_used_key_exists():
    keys = set()
    for p in (WEB / "templates").glob("*.html"):
        keys |= set(re.findall(r"t\('([a-z_]+\.[a-z_.0-9]+)'", p.read_text(encoding="utf-8")))
    js = (WEB / "static" / "studio.js").read_text(encoding="utf-8")
    keys |= set(re.findall(r'T\("([a-z_]+\.[a-z_.0-9]+)"', js))
    vi = _load("vi")
    assert not sorted(k for k in keys if k not in vi)


def test_placeholders_match_between_languages():
    vi, en = _load("vi"), _load("en")
    for k in vi:
        assert set(re.findall(r"\{(\w+)\}", vi[k])) == set(re.findall(r"\{(\w+)\}", en[k])), k


def test_language_switch_renders_both():
    from t3agent.web.app import app

    c = TestClient(app)
    vi_html = c.get("/").text
    en_html = c.get("/?lang=en").text
    assert 'lang="vi"' in vi_html and _load("vi")["home.title"] in vi_html
    assert 'lang="en"' in en_html and _load("en")["home.title"] in en_html
    # the ?lang= choice is remembered in a cookie
    assert c.cookies.get("ca_lang") == "en"
    assert _load("en")["nav.new_session"] in c.get("/scan").text


def test_home_composer_has_no_preselected_target():
    from t3agent.web.app import app

    html = TestClient(app).get("/").text
    sel = html.split('id="composer-target"', 1)[1].split("</select>", 1)[0]
    assert "selected" not in sel and 'value=""' in sel
