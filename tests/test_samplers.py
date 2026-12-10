"""Sampler verdicts on synthetic value streams (the HTTP collection step is replaced)."""
from __future__ import annotations

import os
import random
import time

import pytest

from t3agent.targets.profile import Sampler
from t3agent.tools.dynamic import samplers as S


class Env:
    def __init__(self):
        self.params, self.cache, self.restarts = {}, {}, 0

    def lifecycle(self, action):
        self.restarts += 1


def _sp(**kw):
    base = {"id": "x", "material_type": "session", "request": {"method": "GET", "path": "/"}, "extract": {"from": "json", "path": "v"}, "count": 200}
    return Sampler(**{**base, **kw})


def _samples(values, *, date=None, pts=None, cts=None):
    now = time.time()
    return [{"i": i, "phase": "run", "status": 200, "text": v.hex(), "bytes": v, "encoding": "hex", "date": date or now, "t": now,
             "pt": pts[i] if pts else None, "ct": cts[i] if cts else None} for i, v in enumerate(values)]


def _run(monkeypatch, sp, values_by_phase):
    calls = iter(values_by_phase)
    monkeypatch.setattr(S, "collect", lambda env, sp_, n, phase: next(calls))
    env = Env()
    return S.run_sampler(env, sp), env


def test_urandom_tokens_pass(monkeypatch):
    r, _ = _run(monkeypatch, _sp(), [_samples([os.urandom(16) for _ in range(200)])])
    assert r.status == "PASS", r.summary


def test_short_tokens_fail(monkeypatch):
    r, _ = _run(monkeypatch, _sp(material_type="reset_token"), [_samples([os.urandom(4) for _ in range(200)])])
    assert r.status == "FAIL" and [i["weakness"] for i in r.issues] == ["truncated_output"]


def test_mt19937_api_keys_are_cloned(monkeypatch):
    rng = random.Random(1234)
    vals = [rng.getrandbits(128).to_bytes(16, "big") for _ in range(200)]
    r, _ = _run(monkeypatch, _sp(material_type="api_key"), [_samples(vals)])
    assert r.status == "FAIL" and any(i["weakness"] == "weak_prng" for i in r.issues)
    assert r.observations["prediction"]["mt19937"]["predictable"]


def test_clock_seeded_session_ids(monkeypatch):
    t = int(time.time()) - 30
    vals = [random.Random(t + k // 20).getrandbits(128).to_bytes(16, "big") for k in range(60)]
    r, _ = _run(monkeypatch, _sp(count=60), [_samples(vals, date=t + 1)])
    assert r.status == "FAIL" and any(i["weakness"] == "timestamp_seed" for i in r.issues)


def test_counter_tokens_are_predictable_but_counter_nonces_only_noted(monkeypatch):
    vals = [(1000 + k).to_bytes(16, "big") for k in range(100)]
    r, _ = _run(monkeypatch, _sp(material_type="csrf", count=100), [_samples(vals)])
    assert any(i["weakness"] == "predictable_sequence" for i in r.issues)
    nonces = [k.to_bytes(12, "big") for k in range(100)]
    r, _ = _run(monkeypatch, _sp(material_type="nonce", count=100), [_samples(nonces)])
    assert r.status == "PASS" and "counter" in r.observations["note"]


def test_repeated_nonce_with_keystream_proof(monkeypatch):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aead, key_nonces = AESGCM(os.urandom(32)), [os.urandom(12) for _ in range(50)]
    nonces = key_nonces + key_nonces[:3]
    pts = [f"message-{i:04d}-{os.urandom(4).hex()}".encode() for i in range(len(nonces))]
    cts = [aead.encrypt(n, p, None) for n, p in zip(nonces, pts)]
    r, _ = _run(monkeypatch, _sp(material_type="nonce", count=len(nonces)), [_samples(nonces, pts=pts, cts=cts)])
    assert r.status == "FAIL" and r.issues[0]["weakness"] == "nonce_reuse"
    assert all(d["recovered_matches"] for d in r.observations["keystream_reuse_demos"])


@pytest.mark.parametrize("reset", [True, False])
def test_restart_compares_two_fresh_boots(monkeypatch, reset):
    def boot():
        return _samples([k.to_bytes(12, "big") for k in range(20)]) if reset else _samples([os.urandom(12) for _ in range(20)])
    before = _samples([(500 + k).to_bytes(12, "big") for k in range(20)])  # the previous boot's first values were never seen
    calls = iter([before, boot(), boot()])
    monkeypatch.setattr(S, "collect", lambda env, sp_, n, phase: next(calls))
    env = Env()
    r = S.run_sampler_restart(env, _sp(material_type="nonce", count=20, restart_check=True))
    assert env.restarts == 2
    if reset:
        assert r.status == "FAIL" and r.issues[0]["weakness"] == "counter_reset" and r.observations["same_position_in_both_boots"] == 20
    else:
        assert r.status == "PASS"
