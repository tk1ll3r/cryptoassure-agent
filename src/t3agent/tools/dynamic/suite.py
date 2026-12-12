"""Generic dynamic test suite (DT-*) for any target described by a profile.

Tests declare the capabilities they need (crypto_api operations, a JWT oracle, samplers, logs,
a restart hook); a test whose capabilities the profile does not provide is SKIPped with the
reason. Levels: passive (no request to application endpoints), active (default for non-lab
targets) and full (adds state-changing tests; non-lab targets also need allow_state_change).

Every test returns a TestResult; a FAIL carries one or more `issues` (weakness label + summary),
which the pipeline turns into findings. Deterministic evidence (a collision, a recovered key, a
correct prediction) always outranks statistics.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib.util
import json
import jwt
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin

from t3agent.targets.adapter import ApiNotSupported, CryptoApiClient, capabilities, jwt_parts
from t3agent.targets.client import ProductClient, request_stats
from t3agent.targets.profile import TargetProfile
from t3agent.targets.surface import same_origin
from t3agent.tools.rng import predictors as P

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


@dataclass
class TestResult:
    test_id: str
    title: str
    status: str  # PASS | FAIL | ERROR | SKIP | INFO
    summary: str = ""
    issues: list[dict[str, Any]] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    requirements: list[str] = field(default_factory=list)
    state_changing: bool = False
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class TestEnv:
    profile: TargetProfile
    params: dict[str, Any] = field(default_factory=dict)
    samples: list[dict[str, Any]] = field(default_factory=list)  # (nonce, plaintext, ciphertext, phase)
    cache: dict[str, Any] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def client(self, fresh: bool = False, identity_id: str = "") -> CryptoApiClient:
        return CryptoApiClient(self.profile, fresh_connections=fresh, identity_id=identity_id)

    @property
    def api(self):
        return self.profile.service.crypto_api

    def add_sample(self, nonce: bytes, pt: bytes, ct: bytes, phase: str) -> None:
        with self._lock:
            self.samples.append({"nonce": nonce, "pt": pt, "ct": ct, "phase": phase})

    def lifecycle(self, action: str) -> dict[str, Any]:
        lc = self.profile.service.lifecycle
        if not lc:
            raise RuntimeError("target profile has no lifecycle hooks")
        if lc.managed:
            from t3agent.lab.manager import LabManager

            return LabManager().lifecycle(lc.managed, action)
        cmd = getattr(lc, action, None)
        if not cmd:
            raise RuntimeError(f"no '{action}' command in the target lifecycle")
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300, cwd=str(self.profile.resolve(".")))
        if p.returncode != 0:
            raise RuntimeError(f"{action} failed: {p.stderr[-300:]}")
        if action != "stop":
            self.wait_healthy()
        return {"action": action, "stdout": p.stdout[-300:]}

    def wait_healthy(self, timeout_s: float = 60.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                if self.profile.service.health_path:
                    with ProductClient(self.profile, use_auth=False) as pc:
                        if pc.health()["ok"]:
                            return True
                elif self.profile.service.crypto_api and self.profile.service.crypto_api.session:
                    self.client().session()
                    return True
                elif self.profile.service.crypto_api and self.profile.service.crypto_api.encrypt:
                    self.client().encrypt(b"x")
                    return True
                else:
                    with ProductClient(self.profile, use_auth=False) as pc:
                        pc.send("GET", "/", auth=False)
                    return True
            except Exception:
                pass
            time.sleep(0.5)
        return False

    @property
    def lab(self) -> bool:
        return self.profile.is_lab

    @property
    def caps(self) -> set[str]:
        if "_caps" not in self.cache:
            self.cache["_caps"] = capabilities(self.profile)
        return self.cache["_caps"]

    @property
    def level(self) -> str:
        return self.params.get("level") or ("full" if self.lab else "active")

    def requests_sent(self) -> dict[str, Any]:
        return request_stats(self.profile.id)


TESTS: dict[str, dict[str, Any]] = {}


LEVELS = {"passive": 0, "active": 1, "full": 2}


def dtest(test_id: str, title: str, requirements: list[str], *, state_changing: bool = False, needs: tuple[str, ...] = (), default: bool = True,
          level: str | None = None, est: Callable[["TestEnv"], int] | int = 0):
    def deco(fn: Callable[[TestEnv], TestResult]):
        TESTS[test_id] = {"fn": fn, "title": title, "requirements": requirements, "state_changing": state_changing, "needs": needs, "default": default,
                          "level": level or ("full" if state_changing else "active"), "est": est}
        return fn

    return deco


def _probe_pt(i: int, tag: str) -> bytes:
    return f"t3-probe-{tag}-{i:06d}-".encode() + os.urandom(8).hex().encode()


def _dup_nonces(samples: list[dict[str, Any]]) -> dict[bytes, list[dict[str, Any]]]:
    by: dict[bytes, list[dict[str, Any]]] = {}
    for s in samples:
        by.setdefault(s["nonce"], []).append(s)
    return {n: v for n, v in by.items() if len(v) > 1}


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------------------ AEAD
@dtest("DT-AEAD-ROUNDTRIP", "AEAD encrypt/decrypt round trip (sizes 0..1024, with/without AAD)", ["SR-04"], needs=("encrypt", "decrypt"), est=36)
def t_roundtrip(env: TestEnv) -> TestResult:
    c = env.client()
    bad = []
    sizes = [0, 1, 15, 16, 17, 31, 64, 255, 1024]
    for n in sizes:
        for aad in (None, b"aad-" + os.urandom(4)):
            pt = os.urandom(n)
            e = c.encrypt(pt, aad)
            if not e["ok"]:
                bad.append({"size": n, "aad": aad is not None, "stage": "encrypt", "status": e["status"]})
                continue
            if len(e["ciphertext"]) != n + 16:
                bad.append({"size": n, "stage": "ciphertext_length", "got": len(e["ciphertext"]), "expected": n + 16})
            d = c.decrypt(e["nonce"], e["ciphertext"], aad)
            if not d["ok"] or d.get("plaintext") != pt:
                bad.append({"size": n, "aad": aad is not None, "stage": "decrypt", "status": d["status"]})
    r = TestResult("DT-AEAD-ROUNDTRIP", TESTS["DT-AEAD-ROUNDTRIP"]["title"], "FAIL" if bad else "PASS", observations={"cases": len(sizes) * 2, "failures": bad[:20]})
    r.summary = f"{len(bad)} of {len(sizes) * 2} round-trip cases failed" if bad else f"{len(sizes) * 2} round-trip cases OK, ciphertext = plaintext + 16-byte tag"
    return r


@dtest("DT-AEAD-TAMPER", "AEAD rejects modified ciphertext / tag / AAD / nonce and truncated tags", ["SR-04"], needs=("encrypt", "decrypt"), est=8)
def t_tamper(env: TestEnv) -> TestResult:
    c = env.client()
    pt, aad = b"integrity probe " + os.urandom(16), b"context-A"
    e = c.encrypt(pt, aad)
    if not e["ok"]:
        return TestResult("DT-AEAD-TAMPER", TESTS["DT-AEAD-TAMPER"]["title"], "ERROR", summary=f"encrypt failed: {e['status']}")
    ct, n = e["ciphertext"], e["nonce"]
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1 :]
    cases = {
        "flip_ciphertext_bit": (n, flip(ct, 0), aad),
        "flip_tag_bit": (n, flip(ct, len(ct) - 1), aad),
        "truncate_tag_4": (n, ct[:-4], aad),
        "drop_tag": (n, ct[:-16], aad),
        "wrong_aad": (n, ct, b"context-B"),
        "missing_aad": (n, ct, None),
        "wrong_nonce": (flip(n, 0), ct, aad),
    }
    accepted = []
    for name, (nn, cc, aa) in cases.items():
        d = c.decrypt(nn, cc, aa)
        if d["ok"]:
            accepted.append(name)
    r = TestResult("DT-AEAD-TAMPER", TESTS["DT-AEAD-TAMPER"]["title"], "FAIL" if accepted else "PASS", observations={"cases": list(cases), "accepted": accepted})
    if accepted:
        r.issues.append({"weakness": "aead_integrity", "summary": f"modified inputs accepted: {', '.join(accepted)}"})
    r.summary = f"accepted tampered inputs: {accepted}" if accepted else f"all {len(cases)} tampered variants rejected"
    return r


GCM_KAT = [
    ("McGrew-Viega TC13", "00" * 32, "00" * 12, "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
    ("McGrew-Viega TC14", "00" * 32, "00" * 12, "00" * 16, "", "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
    ("McGrew-Viega TC16", "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b"),
]


@dtest("DT-AEAD-KAT", "AES-256-GCM known-answer tests on the target's AEAD function", ["SR-04", "CR-01"], needs=("kat",), level="passive")
def t_kat(env: TestEnv) -> TestResult:
    api = env.api
    title = TESTS["DT-AEAD-KAT"]["title"]
    if not api.kat_module or not env.profile.source:
        return TestResult("DT-AEAD-KAT", title, "SKIP", summary="profile has no kat_module (black-box target)")
    src = env.profile.source_dirs()[0] / api.kat_module
    spec = importlib.util.spec_from_file_location(f"t3_kat_{abs(hash(str(src)))}", src)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
        fn = getattr(mod, api.kat_function)
    except Exception as e:
        return TestResult("DT-AEAD-KAT", title, "ERROR", summary=f"cannot load {src.name}: {type(e).__name__}: {e}")
    h = bytes.fromhex
    res = []
    for name, k, n, p, a, expect in GCM_KAT:
        try:
            out = fn(h(k), h(n), h(p), h(a) if a else None)
            res.append({"vector": name, "ok": out == h(expect)})
        except Exception as e:
            res.append({"vector": name, "ok": False, "error": str(e)[:120]})
    bad = [r["vector"] for r in res if not r["ok"]]
    r = TestResult("DT-AEAD-KAT", title, "FAIL" if bad else "PASS", observations={"module": str(src), "function": api.kat_function, "vectors": res})
    if bad:
        r.issues.append({"weakness": "aead_kat_mismatch", "summary": f"KAT mismatch: {bad}"})
    r.summary = f"{len(res) - len(bad)}/{len(res)} GCM vectors match"
    return r


# ------------------------------------------------------------------ nonces
def _collect(env: TestEnv, n: int, phase: str, fresh: bool = False) -> list[bytes]:
    c = env.client(fresh)
    out = []
    for i in range(n):
        pt = _probe_pt(i, phase)
        e = c.encrypt(pt)
        if e["ok"]:
            out.append(e["nonce"])
            env.add_sample(e["nonce"], pt, e["ciphertext"], phase)
    return out


@dtest("DT-NONCE-UNIQ", "Nonce uniqueness over N sequential encryptions under one key", ["SR-03", "CR-03"], needs=("encrypt",), est=lambda e: int(e.params.get("nonce_samples", 2000)))
def t_nonce_uniq(env: TestEnv) -> TestResult:
    n = int(env.params.get("nonce_samples", 2000))
    t0 = time.time()
    nonces = _collect(env, n, "seq")
    env.cache["seq_nonces"] = nonces
    uniq = len(set(nonces))
    lens = sorted({len(x) for x in nonces})
    ctr = P.counter_analysis(nonces)
    obs = {"requested": n, "collected": len(nonces), "unique": uniq, "duplicates": len(nonces) - uniq, "nonce_lengths": lens, "counter_analysis": ctr, "rate_per_s": round(len(nonces) / max(time.time() - t0, 1e-6), 1), "first_nonces_hex": [x.hex() for x in nonces[:5]]}
    r = TestResult("DT-NONCE-UNIQ", TESTS["DT-NONCE-UNIQ"]["title"], "PASS", observations=obs)
    if uniq < len(nonces):
        r.status = "FAIL"
        dups = _dup_nonces([s for s in env.samples if s["phase"] == "seq"])
        # Reusing one key with the same nonce for separate messages is nonce_reuse; a constant
        # IV is the root cause and is called out in the summary, not used as the label.
        label = "nonce_reuse"
        r.issues.append({"weakness": label, "summary": f"{len(nonces) - uniq} repeated nonces in {len(nonces)} encryptions under one key" + (" (the same IV every time)" if uniq == 1 else ""), "examples_hex": [k.hex() for k in list(dups)[:3]]})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = f"{len(nonces)} nonces, all unique" + (" (counter construction: uniqueness across restarts must be tested)" if ctr["counter_like"] else "")
    if lens and lens != [env.api.nonce_len]:
        r.observations["nonce_length_mismatch"] = True
    return r


@dtest("DT-NONCE-CONCURRENT", "Nonce uniqueness under concurrency (8 threads, fresh connections, all workers)", ["SR-03", "CR-03"], needs=("encrypt",),
       est=lambda e: int(e.params.get("threads", 8)) * int(e.params.get("per_thread", 150)))
def t_nonce_concurrent(env: TestEnv) -> TestResult:
    threads, per = int(env.params.get("threads", 8)), int(env.params.get("per_thread", 150))
    results: list[list[bytes]] = [[] for _ in range(threads)]

    def worker(i: int) -> None:
        results[i] = _collect(env, per, f"conc{i}", fresh=True)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    allv = [x for r in results for x in r]
    uniq = len(set(allv))
    conc = [s for s in env.samples if s["phase"].startswith("conc")]
    dups = _dup_nonces(conc)
    r = TestResult("DT-NONCE-CONCURRENT", TESTS["DT-NONCE-CONCURRENT"]["title"], "PASS", observations={"threads": threads, "collected": len(allv), "unique": uniq, "duplicates": len(allv) - uniq})
    if uniq < len(allv):
        r.status = "FAIL"
        cross = sum(1 for v in dups.values() if len({s["phase"] for s in v}) > 1)
        ctr = P.counter_analysis(allv)
        label = "fork_clone" if not ctr["counter_like"] and uniq > len(allv) // 4 else "nonce_reuse"
        r.issues.append({"weakness": label, "summary": f"{len(allv) - uniq} repeated nonces across {threads} concurrent clients ({cross} repeats seen by different clients) - consistent with duplicated PRNG state across worker processes" if label == "fork_clone" else f"{len(allv) - uniq} repeated nonces under concurrency", "examples_hex": [k.hex() for k in list(dups)[:3]]})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = f"{len(allv)} concurrent nonces, all unique"
    return r


@dtest("DT-RACE-QUOTA", "Concurrent requests preserve configured single-use state invariants",
       ["SR-04", "CR-05"], state_changing=True, level="full", needs=("business_logic",),
       est=lambda e: sum(p.concurrency * 2 + (2 if p.reset else 0) for p in e.profile.service.business_logic))
def t_race_quota(env: TestEnv) -> TestResult:
    title = TESTS["DT-RACE-QUOTA"]["title"]
    probes = env.profile.service.business_logic
    if not probes:
        return TestResult("DT-RACE-QUOTA", title, "SKIP", summary="profile has no configured business_logic probes", state_changing=True)
    rows = []
    issues = []
    for probe in probes:
        if not probe.reset:
            rows.append({"id": probe.id, "status": "SKIP", "reason": "no explicit reset/cleanup operation configured"})
            continue
        reset_client = env.client(identity_id=probe.reset_identity_id)
        before, _ = reset_client.pc.call_op(probe.reset)
        reset_client.close()
        if not 200 <= before.status_code < 300:
            rows.append({"id": probe.id, "status": "ERROR", "reason": f"pre-test reset returned HTTP {before.status_code}"})
            continue

        statuses: list[int] = []
        errors: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                client = env.client(identity_id=probe.identity_id)
                try:
                    response, _ = client.pc.call_op(probe.request)
                    status = response.status_code
                finally:
                    client.close()
                with lock:
                    statuses.append(status)
            except Exception as exc:
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=worker) for _ in range(max(1, min(int(probe.concurrency), 32)))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        cleanup_client = env.client(identity_id=probe.reset_identity_id)
        cleanup, _ = cleanup_client.pc.call_op(probe.reset)
        cleanup_client.close()
        successes = sum(200 <= status < 300 for status in statuses)
        overflow = successes > int(probe.expected_max_successes)
        row = {"id": probe.id, "status": "FAIL" if overflow else "PASS" if not errors and 200 <= cleanup.status_code < 300 else "ERROR",
               "concurrency": len(threads), "statuses": sorted(str(s) for s in statuses),
               "successful_transitions": successes, "allowed_successes": probe.expected_max_successes,
               "cleanup_status": cleanup.status_code, "errors": errors[:5]}
        rows.append(row)
        if overflow:
            issues.append({"weakness": "race_condition",
                           "summary": f"{successes} of {len(statuses)} concurrent requests passed a limit of {probe.expected_max_successes} ({probe.id})"})
    failures = [x for x in rows if x["status"] in {"ERROR", "FAIL"}]
    status = "FAIL" if issues else "ERROR" if failures else "PASS"
    result = TestResult("DT-RACE-QUOTA", title, status, issues=issues,
                        observations={"probes": rows, "cleanup_performed": True}, state_changing=True)
    result.summary = issues[0]["summary"] if issues else f"{len(probes)} configured race probes completed with cleanup"
    return result


@dtest("DT-CORS-CREDENTIALS", "An untrusted origin cannot read a protected cookie-authenticated response",
       ["SR-04"], needs=("cors",), level="active", est=3)
def t_cors_credentials(env: TestEnv) -> TestResult:
    title = TESTS["DT-CORS-CREDENTIALS"]["title"]
    probe = env.profile.service.cors_probe
    if not probe or not probe.request.auth or probe.request.method.upper() not in {"GET", "HEAD"}:
        return TestResult("DT-CORS-CREDENTIALS", title, "SKIP",
                          summary="configure a read-only authenticated GET/HEAD cors_probe")
    probe_url = urljoin(env.profile.service.base_url.rstrip("/") + "/", probe.request.path)
    if not same_origin(probe_url, env.profile.service.base_url):
        return TestResult("DT-CORS-CREDENTIALS", title, "SKIP",
                          summary="cors_probe must stay on the configured service origin")
    identity_id = probe.identity_id or (env.profile.service.identities[0].id if env.profile.service.identities else "")
    identity = next((item for item in env.profile.service.identities if item.id == identity_id), None)
    auth_spec = identity.auth if identity else env.profile.service.auth
    use = auth_spec.login.use_as if auth_spec and auth_spec.login else None
    if not use or not use.cookie:
        return TestResult("DT-CORS-CREDENTIALS", title, "SKIP",
                          summary="a cookie-authenticated test identity is required to prove browser credential impact")

    origin = probe.untrusted_origin.rstrip("/")
    with ProductClient(env.profile, use_auth=False) as unauthenticated:
        control, _ = unauthenticated.call_op(probe.request, {}, auth=False, headers={"Origin": origin})
    if 200 <= control.status_code < 300:
        return TestResult("DT-CORS-CREDENTIALS", title, "SKIP",
                          summary="the configured endpoint is readable without credentials; it cannot prove protected-data exposure",
                          observations={"unauthenticated_status": control.status_code})
    with ProductClient(env.profile, identity_id=identity_id) as authenticated:
        response, _ = authenticated.call_op(probe.request, {}, auth=True, headers={"Origin": origin})
    if not 200 <= response.status_code < 300:
        return TestResult("DT-CORS-CREDENTIALS", title, "ERROR",
                          summary=f"cookie-authenticated control failed with HTTP {response.status_code}",
                          observations={"unauthenticated_status": control.status_code,
                                        "authenticated_status": response.status_code})
    allow_origin = response.headers.get("access-control-allow-origin", "")
    allow_credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
    confirmed = allow_origin == origin and allow_credentials and bool(response.content)
    observations = {"identity_id": identity_id, "origin": origin,
                    "unauthenticated_status": control.status_code,
                    "authenticated_status": response.status_code,
                    "allow_origin": allow_origin, "allow_credentials": allow_credentials,
                    "authenticated_body_sha256": hashlib.sha256(response.content).hexdigest(),
                    "response_nonempty": bool(response.content)}
    result = TestResult("DT-CORS-CREDENTIALS", title, "FAIL" if confirmed else "PASS",
                        observations=observations)
    if confirmed:
        result.issues.append({"weakness": "cors_credentials",
                              "summary": f"untrusted origin {origin} was allowed to read a nonempty protected response using cookie identity '{identity_id}'"})
    result.summary = result.issues[0]["summary"] if confirmed else "the protected response was not exposed to the configured untrusted origin"
    return result


@dtest("DT-NONCE-RESTART", "Nonce uniqueness across a service restart", ["SR-03", "CR-03"], state_changing=True, needs=("encrypt", "restart"), est=lambda e: 3 * int(e.params.get("restart_samples", 200)))
def t_nonce_restart(env: TestEnv) -> TestResult:
    title = TESTS["DT-NONCE-RESTART"]["title"]
    if not env.profile.service.lifecycle:
        return TestResult("DT-NONCE-RESTART", title, "SKIP", summary="no lifecycle hook in the target profile")
    n = int(env.params.get("restart_samples", 200))
    before = _collect(env, n, "pre")
    seen_before = {x["nonce"] for x in env.samples if x["phase"] != "post"}
    try:
        env.lifecycle("restart")
    except Exception as e:
        return TestResult("DT-NONCE-RESTART", title, "ERROR", summary=f"restart failed: {e}")
    after = _collect(env, n, "post")
    inter = seen_before & set(after)
    restarts = 1
    if not inter:
        # the first nonces of the previous boot may never have been observed: restart again and compare the two fresh boots
        try:
            env.lifecycle("restart")
        except Exception as e:
            return TestResult("DT-NONCE-RESTART", title, "ERROR", summary=f"second restart failed: {e}")
        after2 = _collect(env, n, "post")
        inter = (seen_before | set(after)) & set(after2)
        restarts = 2
        after = after2 if inter else after
    r = TestResult("DT-NONCE-RESTART", title, "PASS", state_changing=True, observations={"restarts": restarts, "nonces_seen_before_restart": len(seen_before), "after": len(after), "repeated_after_restart": len(inter), "before_last_hex": [x.hex() for x in before[-3:]], "after_first_hex": [x.hex() for x in after[:3]]})
    if inter:
        r.status = "FAIL"
        ctr = P.counter_analysis(after)
        label = "counter_reset" if ctr["counter_like"] else "nonce_reuse"
        r.issues.append({"weakness": label, "summary": f"{len(inter)} of {len(after)} nonces issued after the restart had already been used under the same key before it" + (" (in-memory counter restarted from its initial value)" if label == "counter_reset" else ""), "examples_hex": [x.hex() for x in sorted(inter)[:3]]})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = f"none of {len(after)} post-restart nonces repeats any of {len(seen_before)} earlier nonces"
    return r


@dtest("DT-NONCE-PREDICT", "Nonce predictability (MT19937 clone, LCG, counter structure)", ["SR-01", "CR-01", "CR-03"], needs=("encrypt",), est=3)
def t_nonce_predict(env: TestEnv) -> TestResult:
    title = TESTS["DT-NONCE-PREDICT"]["title"]
    nonces = env.cache.get("seq_nonces") or _collect(env, 400, "pred")
    obs: dict[str, Any] = {"samples": len(nonces)}
    ctr = P.counter_analysis(nonces)
    obs["counter_analysis"] = ctr
    mt = P.mt_predict_values(nonces)
    obs["mt19937"] = {k: v for k, v in mt.items() if k != "next_values_hex"}
    r = TestResult("DT-NONCE-PREDICT", title, "PASS", observations=obs)
    if mt.get("predictable"):
        # decisive check: predict the next nonce the live service will return
        c = env.client()
        live = []
        for i in range(3):
            pt = _probe_pt(i, "pred-live")
            e = c.encrypt(pt)
            live.append(e["nonce"].hex() if e["ok"] else None)
            if e["ok"]:
                env.add_sample(e["nonce"], pt, e["ciphertext"], "pred-live")
        hit = sum(1 for a, b in zip(live, mt["next_values_hex"]) if a == b)
        obs["live_check"] = {"predicted_hex": mt["next_values_hex"][:3], "observed_hex": live, "correct": hit}
        if hit:
            r.status = "FAIL"
            r.issues.append({"weakness": "weak_prng", "summary": f"MT19937 state cloned from {mt['values_used_for_clone']} nonces; predicted the next {hit}/3 nonces of the live service exactly"})
        else:
            r.status = "INFO"
            r.summary = "offline clone reproduced held-out nonces but live prediction missed (concurrent traffic?)"
    elif ctr["counter_like"]:
        r.status = "INFO"
        r.summary = f"nonces are a counter (step {ctr['typical_step']}): predictable by design, acceptable for GCM only if it never repeats per key"
    if r.status == "FAIL":
        r.summary = r.issues[0]["summary"]
    elif r.status == "PASS":
        r.summary = f"no generator model reproduced the nonces ({mt.get('reason')})"
    return r


@dtest("DT-GCM-REUSE-IMPACT", "Impact of AES-GCM nonce reuse: recover plaintext via C1 xor C2 = P1 xor P2", ["SR-03", "CR-03"], needs=("encrypt",))
def t_gcm_impact(env: TestEnv) -> TestResult:
    title = TESTS["DT-GCM-REUSE-IMPACT"]["title"]
    dups = _dup_nonces(env.samples)
    if not dups:
        return TestResult("DT-GCM-REUSE-IMPACT", title, "PASS", summary="no (key, nonce) collision observed in this run - nothing to exploit", observations={"samples": len(env.samples)})
    demos = []
    for nonce, ss in list(dups.items())[:5]:
        a, b = ss[0], ss[1]
        if a["pt"] == b["pt"]:
            continue
        n = min(len(a["pt"]), len(b["pt"]))
        recovered = _xor(_xor(a["ct"][:n], b["ct"][:n]), a["pt"][:n])
        demos.append({"nonce_hex": nonce.hex(), "phases": [a["phase"], b["phase"]], "recovered_plaintext_matches": recovered == b["pt"][:n], "recovered_prefix": recovered[:24].decode("latin-1")})
    ok = [d for d in demos if d["recovered_plaintext_matches"]]
    r = TestResult("DT-GCM-REUSE-IMPACT", title, "FAIL" if ok else "INFO", observations={"collisions": len(dups), "demos": demos})
    if ok:
        r.issues.append({"weakness": "nonce_reuse", "summary": f"{len(dups)} reused (key, nonce) pairs; plaintext of one message recovered from another's known plaintext (keystream reuse) - GHASH key is also exposed to forgery"})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = "collisions seen but plaintext recovery not demonstrated"
    return r


# ------------------------------------------------------------------ ECDSA
def _decode_sig(sig: bytes) -> tuple[int, int]:
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    if len(sig) == 64:
        return int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    return decode_dss_signature(sig)


@dtest("DT-ECDSA-NONCE", "ECDSA per-signature nonce: repeated r and private-key recovery", ["SR-01", "CR-01", "CR-03"], needs=("sign",), est=8)
def t_ecdsa(env: TestEnv) -> TestResult:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    title = TESTS["DT-ECDSA-NONCE"]["title"]
    c = env.client()
    msgs = [f"t3-ecdsa-probe-{i}-".encode() + os.urandom(6).hex().encode() for i in range(6)]
    sigs = []
    for m in msgs:
        s = c.sign(m)
        if s["ok"]:
            sigs.append((m, *_decode_sig(s["signature"])))
    if len(sigs) < 2:
        return TestResult("DT-ECDSA-NONCE", title, "ERROR", summary="could not obtain signatures")
    rs = [x[1] for x in sigs]
    obs: dict[str, Any] = {"signatures": len(sigs), "distinct_r": len(set(rs))}
    r = TestResult("DT-ECDSA-NONCE", title, "PASS", observations=obs)
    if len(set(rs)) == len(rs):
        r.summary = f"{len(sigs)} signatures, all r distinct"
        return r
    # find a pair with the same r
    pair = next(((a, b) for i, a in enumerate(sigs) for b in sigs[i + 1 :] if a[1] == b[1]), None)
    (m1, r1, s1), (m2, _, s2) = pair
    h1 = int.from_bytes(hashlib.sha256(m1).digest(), "big")
    h2 = int.from_bytes(hashlib.sha256(m2).digest(), "big")
    recovered = None
    pub_match = None
    for s2v in (s2, P256_N - s2):
        try:
            k = ((h1 - h2) * pow((s1 - s2v) % P256_N, -1, P256_N)) % P256_N
            d = ((s1 * k - h1) * pow(r1, -1, P256_N)) % P256_N
        except ValueError:
            continue
        if 0 < d < P256_N:
            recovered = d
            if env.api.sign_key_id and env.api.key_info:
                ki = c.key_info(env.api.sign_key_id)
                pem = (ki.get("public_pem") or (ki.get("raw") or {}).get("public_pem"))
                if pem:
                    pub = serialization.load_pem_public_key(pem.encode()).public_numbers()
                    cand = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
                    pub_match = (cand.x, cand.y) == (pub.x, pub.y)
                    if pub_match:
                        break
    r.status = "FAIL"
    obs["recovery"] = {
        "private_key_recovered": recovered is not None,
        "matches_published_public_key": pub_match,
        "recovered_private_key_hex": format(recovered, "064x") if recovered else None,
        "recovered_key_fingerprint": hashlib.sha256(format(recovered, "064x").encode()).hexdigest()[:16] if recovered else None,
    }
    r.issues.append({"weakness": "ecdsa_nonce_reuse", "summary": f"{len(rs) - len(set(rs)) + 1} signatures share r; private key recovered from two signatures" + (" and verified against the published public key (d*G == Q)" if pub_match else "")})
    r.summary = r.issues[0]["summary"]
    return r


# ------------------------------------------------------------------ JWT
def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@dtest("DT-JWT-UNSIGNED", "JWT verification rejects alg=none, stripped and tampered signatures", ["SR-04"], needs=("token_issue", "token_verify"), est=7)
def t_jwt_unsigned(env: TestEnv) -> TestResult:
    title = TESTS["DT-JWT-UNSIGNED"]["title"]
    c = env.client()
    t = c.token_issue("t3-probe", "read")
    if not t["ok"]:
        return TestResult("DT-JWT-UNSIGNED", title, "ERROR", summary=f"token issue failed: {t.get('status')} {t.get('reason', '')}")
    parts = jwt_parts(t["token"])
    if not parts:
        return TestResult("DT-JWT-UNSIGNED", title, "SKIP", summary="the issued token is not a JWT")
    h, p, s = t["token"].split(".")
    claims = parts[1]
    base = c.token_verify(t["token"])
    if not base["ok"]:
        return TestResult("DT-JWT-UNSIGNED", title, "ERROR", summary=f"the genuine token is not accepted by the verifier (HTTP {base['status']}); check jwt.protected / valid_if_status")
    forged_claims = {**claims, "sub": "admin", "scope": "admin", "role": "admin"}
    fp = _b64u(json.dumps(forged_claims, separators=(",", ":")).encode())
    cases = {
        "alg_none": f"{_b64u(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{fp}.",
        "alg_None_case": f"{_b64u(json.dumps({'alg': 'None', 'typ': 'JWT'}).encode())}.{fp}.",
        "signature_stripped": f"{h}.{fp}.",
        "payload_tampered_keep_sig": f"{h}.{fp}.{s}",
        "signature_bitflip": f"{h}.{p}.{_b64u(bytes([_b64u_dec(s)[0] ^ 1]) + _b64u_dec(s)[1:])}" if s else f"{h}.{p}.AA",
    }
    accepted = []
    for name, tok in cases.items():
        v = c.token_verify(tok)
        if v["ok"] and v.get("valid") is not False:
            accepted.append(name)
    r = TestResult("DT-JWT-UNSIGNED", title, "FAIL" if accepted else "PASS", observations={"cases": list(cases), "accepted": accepted, "header": parts[0], "genuine_status": base["status"]})
    if accepted:
        r.issues.append({"weakness": "jwt_no_verify", "summary": f"forged tokens accepted ({', '.join(accepted)}): attacker can mint arbitrary claims (sub=admin)"})
    r.summary = r.issues[0]["summary"] if accepted else f"all {len(cases)} forged tokens rejected"
    return r


@dtest("DT-JWT-WEAK-SECRET", "A token forged with a configured known weak HS256 test secret is rejected",
       ["SR-04", "CR-05"], needs=("token_issue", "token_verify"), est=2)
def t_jwt_weak_secret(env: TestEnv) -> TestResult:
    title = TESTS["DT-JWT-WEAK-SECRET"]["title"]
    spec = env.profile.service.jwt
    secret_name = spec.weak_hs_secret_env if spec else None
    secret = os.environ.get(secret_name or "")
    if not secret:
        return TestResult("DT-JWT-WEAK-SECRET", title, "SKIP",
                          summary=f"configure weak_hs_secret_env and set {secret_name or 'the test secret env var'}")
    if not spec or not spec.admin_check:
        return TestResult("DT-JWT-WEAK-SECRET", title, "SKIP",
                          summary="configure jwt.admin_check as a read-only admin-only operation to prove privilege impact")
    test_identity_id = spec.test_identity_id or next(
        (identity.id for identity in env.profile.service.identities if identity.role.lower() != "admin"), ""
    )
    if not test_identity_id:
        return TestResult("DT-JWT-WEAK-SECRET", title, "SKIP",
                          summary="configure a non-admin jwt.test_identity_id for the valid-token control")
    c = env.client(identity_id=test_identity_id)
    control = c.token_issue("t3-probe", "read")
    if not control.get("ok"):
        return TestResult("DT-JWT-WEAK-SECRET", title, "ERROR", summary="could not obtain a valid test token control")
    valid = c.token_verify(control["token"])
    if not valid.get("ok"):
        return TestResult("DT-JWT-WEAK-SECRET", title, "ERROR",
                          summary=f"genuine token control was rejected (HTTP {valid.get('status')})")

    def admin_check(token: str):
        use = spec.token_in
        headers = {}
        if use.header:
            headers[use.header] = use.format.replace("{token}", token)
        if use.cookie:
            headers["Cookie"] = f"{use.cookie}={token}"
        response, _ = c.pc.call_op(spec.admin_check, {}, auth=False, headers=headers)
        return response

    ordinary = admin_check(control["token"])
    if 200 <= ordinary.status_code < 300:
        return TestResult("DT-JWT-WEAK-SECRET", title, "SKIP",
                          summary=f"non-admin control already reached jwt.admin_check (HTTP {ordinary.status_code}); cannot attribute impact to token forgery")
    now = int(time.time())
    forged = jwt.encode({"sub": "t3-forged-admin", "role": "admin", "scope": "admin",
                         "iat": now, "exp": now + 300}, secret, algorithm="HS256")
    result = admin_check(forged)
    accepted = 200 <= result.status_code < 300
    out = TestResult("DT-JWT-WEAK-SECRET", title, "FAIL" if accepted else "PASS",
                     observations={"test_identity_id": test_identity_id,
                                   "valid_token_status": valid.get("status"),
                                   "ordinary_admin_check_status": ordinary.status_code,
                                   "forged_admin_check_status": result.status_code,
                                   "control_body_sha256": hashlib.sha256(ordinary.content).hexdigest(),
                                   "forged_body_sha256": hashlib.sha256(result.content).hexdigest(),
                                   "accepted": accepted, "forged_token_sha256": hashlib.sha256(forged.encode()).hexdigest()})
    if accepted:
        out.issues.append({"weakness": "jwt_weak_secret",
                           "summary": f"non-admin identity '{test_identity_id}' was denied, but a token with forged administrator claims signed by the configured test secret reached the admin-only operation"})
    out.summary = out.issues[0]["summary"] if accepted else "forged HS256 administrator token was denied by the admin-only operation"
    return out


@dtest("DT-JWT-EXPIRED", "Expired JWT is rejected", ["SR-02"], needs=("token_verify", "expired_token"), est=2)
def t_jwt_expired(env: TestEnv) -> TestResult:
    title = TESTS["DT-JWT-EXPIRED"]["title"]
    c = env.client()
    jwt_spec = env.profile.service.jwt
    if env.api and env.api.token_issue is not None:
        t = c.token_issue("t3-probe", "read", ttl=-120)
        if not t["ok"]:
            return TestResult("DT-JWT-EXPIRED", title, "SKIP", summary="issuer does not accept a ttl parameter")
        token, source = t["token"], "issued with ttl=-120"
    else:
        name = jwt_spec.expired_token_env if jwt_spec else None
        token = os.environ.get(name or "")
        if not token:
            return TestResult("DT-JWT-EXPIRED", title, "SKIP", summary=f"set {name} to an expired token of a test account to run this test")
        source = f"captured token from ${name}"
    parts = jwt_parts(token)
    exp = (parts[1] if parts else {}).get("exp")
    if exp is None or int(exp) > time.time():
        return TestResult("DT-JWT-EXPIRED", title, "SKIP", summary="the token has no exp claim or has not expired yet", observations={"exp": exp})
    v = c.token_verify(token)
    acc = v["ok"] and v.get("valid") is not False
    r = TestResult("DT-JWT-EXPIRED", title, "FAIL" if acc else "PASS", observations={"exp": exp, "now": int(time.time()), "verify_status": v["status"], "token_source": source})
    if acc:
        r.issues.append({"weakness": "jwt_expired_accepted", "summary": f"token expired {int(time.time()) - int(exp)} s ago was accepted"})
    r.summary = r.issues[0]["summary"] if acc else "expired token rejected"
    return r


@dtest("DT-JWT-ALG-CONFUSION", "JWT HS256 signed with the public key (algorithm confusion) is rejected", ["SR-04"], needs=("token_issue", "token_verify", "public_key"), est=5)
def t_jwt_confusion(env: TestEnv) -> TestResult:
    title = TESTS["DT-JWT-ALG-CONFUSION"]["title"]
    c = env.client()
    t = c.token_issue("t3-probe", "read")
    if not t["ok"]:
        return TestResult("DT-JWT-ALG-CONFUSION", title, "ERROR", summary="token issue failed")
    parts = jwt_parts(t["token"])
    if not parts:
        return TestResult("DT-JWT-ALG-CONFUSION", title, "SKIP", summary="the issued token is not a JWT")
    hdr, claims, _ = parts
    if str(hdr.get("alg", "")).upper().startswith("HS"):
        return TestResult("DT-JWT-ALG-CONFUSION", title, "SKIP", summary=f"tokens use {hdr.get('alg')} (symmetric): no public key to confuse")
    kid = hdr.get("kid")
    pem = c.public_key_pem(kid)
    if not pem:
        return TestResult("DT-JWT-ALG-CONFUSION", title, "SKIP", summary="public key not obtainable (no key_info operation / JWKS)")
    claims = {**claims, "sub": "admin", "scope": "admin", "role": "admin"}
    hh = _b64u(json.dumps({"alg": "HS256", "typ": "JWT", **({"kid": kid} if kid else {})}).encode())
    pp = _b64u(json.dumps(claims).encode())
    accepted, statuses = [], []
    for variant, secret in (("pem", pem), ("pem_stripped", pem.strip()), ("pem_crlf", pem.replace("\n", "\r\n"))):
        sig = _b64u(hmac.new(secret.encode(), f"{hh}.{pp}".encode(), hashlib.sha256).digest())
        v = c.token_verify(f"{hh}.{pp}.{sig}")
        statuses.append(v["status"])
        if v["ok"] and v.get("valid") is not False:
            accepted.append(variant)
            break
    r = TestResult("DT-JWT-ALG-CONFUSION", title, "FAIL" if accepted else "PASS", observations={"verify_status": statuses, "accepted_variant": accepted, "original_alg": hdr.get("alg")})
    if accepted:
        r.issues.append({"weakness": "jwt_alg_confusion", "summary": f"HS256 token keyed with the public key ({accepted[0]}) accepted"})
    r.summary = r.issues[0]["summary"] if accepted else "HS256/public-key confusion rejected"
    return r


# ------------------------------------------------------------------ key lifecycle
@dtest("DT-KEY-EXPIRED-USE", "Keys past their expiry are refused", ["SR-02", "CR-02"], needs=("encrypt",), est=2)
def t_expired_key(env: TestEnv) -> TestResult:
    title = TESTS["DT-KEY-EXPIRED-USE"]["title"]
    kid = env.api.expired_key_id
    if not kid:
        return TestResult("DT-KEY-EXPIRED-USE", title, "SKIP", summary="profile names no expired key")
    c = env.client()
    meta = c.key_info(kid) if env.api.key_info else {}
    exp = (meta.get("raw") or {}).get("expires_at") if meta else None
    e = c.encrypt(b"expired key probe", key_id=kid)
    obs = {"key_id": kid, "expires_at": exp, "expired_for_days": round((time.time() - float(exp)) / 86400, 1) if exp else None, "encrypt_status": e["status"]}
    r = TestResult("DT-KEY-EXPIRED-USE", title, "FAIL" if e["ok"] else "PASS", observations=obs)
    if e["ok"]:
        r.issues.append({"weakness": "expired_key_use", "summary": f"encryption with {kid} succeeded although it expired {obs['expired_for_days']} days ago"})
    r.summary = r.issues[0]["summary"] if e["ok"] else f"{kid} refused (status {e['status']})"
    return r


@dtest("DT-KEY-ROTATION", "Key rotation takes effect (data key really comes from the KMS)", ["SR-02", "CR-02"], state_changing=True, needs=("encrypt", "decrypt", "key_rotate"), est=4)
def t_rotation(env: TestEnv) -> TestResult:
    title = TESTS["DT-KEY-ROTATION"]["title"]
    kid = env.api.default_key_id
    c = env.client()
    pt = b"rotation probe " + os.urandom(8)
    e = c.encrypt(pt, key_id=kid)
    if not e["ok"]:
        return TestResult("DT-KEY-ROTATION", title, "ERROR", summary="encrypt failed")
    rot = c.key_rotate(kid)
    if not rot["ok"]:
        return TestResult("DT-KEY-ROTATION", title, "ERROR", summary=f"rotate failed: {rot['status']}")
    d = c.decrypt(e["nonce"], e["ciphertext"], key_id=kid)
    obs = {"key_id": kid, "new_version": rot.get("version"), "old_ciphertext_still_decrypts": d["ok"]}
    r = TestResult("DT-KEY-ROTATION", title, "FAIL" if d["ok"] else "PASS", observations=obs, state_changing=True)
    if d["ok"]:
        r.issues.append({"weakness": "hardcoded_key", "summary": f"after rotating {kid} to v{rot.get('version')} the service still decrypts data encrypted before rotation: the effective key does not follow the KMS (hard-coded or stale key)"})
    r.summary = r.issues[0]["summary"] if d["ok"] else "rotation changed the effective key"
    return r


# ------------------------------------------------------------------ deterministic field encryption
@dtest("DT-FIELD-ECB", "Deterministic field encryption does not leak block structure (ECB)", ["SR-04"], needs=("field_encrypt",), est=1)
def t_field_ecb(env: TestEnv) -> TestResult:
    title = TESTS["DT-FIELD-ECB"]["title"]
    c = env.client()
    f = c.field_encrypt(b"A" * 48, "t3-probe")
    if not f["ok"]:
        return TestResult("DT-FIELD-ECB", title, "ERROR", summary="field encrypt failed")
    ct = f["ciphertext"]
    blocks = [ct[i : i + 16] for i in range(0, len(ct) - len(ct) % 16, 16)]
    rep = len(blocks) - len(set(blocks))
    r = TestResult("DT-FIELD-ECB", title, "FAIL" if rep else "PASS", observations={"ciphertext_len": len(ct), "blocks": len(blocks), "repeated_blocks": rep})
    if rep:
        r.issues.append({"weakness": "ecb_mode", "summary": f"3 identical plaintext blocks gave {rep + 1} identical ciphertext blocks (ECB)"})
    r.summary = r.issues[0]["summary"] if rep else "no repeated ciphertext blocks"
    return r


# ------------------------------------------------------------------ session identifiers
def _decode_token(s: str) -> bytes | None:
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0:
        return bytes.fromhex(s)
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None


@dtest("DT-SESSION-ENTROPY", "Session identifiers: length >= 128 bits, no duplicates", ["CR-04"], needs=("session",), est=lambda e: int(e.params.get("session_samples", 200)))
def t_session_entropy(env: TestEnv) -> TestResult:
    title = TESTS["DT-SESSION-ENTROPY"]["title"]
    c = env.client()
    toks = []
    for _ in range(int(env.params.get("session_samples", 200))):
        s = c.session()
        if s["ok"] and s.get("session_id"):
            toks.append(s["session_id"])
    env.cache["session_tokens"] = toks
    raw = [_decode_token(t) for t in toks]
    nbytes = sorted({len(x) for x in raw if x})
    bits = 8 * min(nbytes) if nbytes else 0
    dup = len(toks) - len(set(toks))
    obs = {"samples": len(toks), "decoded_lengths_bytes": nbytes, "bits": bits, "duplicates": dup, "examples": toks[:3]}
    r = TestResult("DT-SESSION-ENTROPY", title, "PASS", observations=obs)
    if bits and bits < 128:
        r.issues.append({"weakness": "truncated_output", "summary": f"session identifiers carry at most {bits} bits (< 128)"})
    if dup:
        r.issues.append({"weakness": "timestamp_seed" if dup > len(toks) // 4 else "weak_prng", "summary": f"{dup} duplicate identifiers in {len(toks)} rapid requests"})
    if r.issues:
        r.status = "FAIL"
        r.summary = "; ".join(i["summary"] for i in r.issues)
    else:
        r.summary = f"{len(toks)} identifiers, {bits} bits each, no duplicates"
    return r


@dtest("DT-SESSION-PREDICT", "Session identifiers cannot be reproduced from a clock-seeded PRNG / MT19937", ["CR-04", "SR-01"], needs=("session",))
def t_session_predict(env: TestEnv) -> TestResult:
    title = TESTS["DT-SESSION-PREDICT"]["title"]
    toks = env.cache.get("session_tokens")
    if not toks:
        c = env.client()
        toks = [c.session().get("session_id") for _ in range(50)]
    now = int(time.time())
    raw = [x for x in (_decode_token(t) for t in toks if t) if x]
    uniq = list(dict.fromkeys(raw))[:20]
    res = P.time_seed_search(uniq, now - int(env.params.get("seed_window_s", 900)), now + 2)
    obs = {"tokens_checked": len(uniq), "time_seed_search": res}
    if not res["predictable"] and raw and len(raw[0]) % 4 == 0 and len(raw) * len(raw[0]) // 4 >= 625:
        obs["mt19937"] = {k: v for k, v in P.mt_predict_values(raw).items() if k != "next_values_hex"}
    pred = res["predictable"] or (obs.get("mt19937") or {}).get("predictable")
    r = TestResult("DT-SESSION-PREDICT", title, "FAIL" if pred else "PASS", observations=obs)
    if res["predictable"]:
        r.issues.append({"weakness": "timestamp_seed", "summary": f"identifiers reproduced by random.Random(unix_time): seeds {[h['seed'] for h in res['hits']]}"})
    elif pred:
        r.issues.append({"weakness": "weak_prng", "summary": "MT19937 state cloned from session identifiers"})
    r.summary = r.issues[0]["summary"] if r.issues else "no clock seed in the search window reproduces the identifiers"
    return r


# ------------------------------------------------------------------ TLS
@dtest("DT-TLS-CERT", "TLS endpoint: certificate validity/trust/name/key and negotiable protocols/suites", ["SR-02", "SR-04", "CR-02"], level="passive")
def t_tls(env: TestEnv) -> TestResult:
    from t3agent.tools.tls import inspect_tls

    title = TESTS["DT-TLS-CERT"]["title"]
    tls = env.profile.service.tls
    if not tls:
        return TestResult("DT-TLS-CERT", title, "SKIP", summary="profile has no TLS endpoint")
    ca = str(env.profile.resolve(tls.ca_file)) if tls.ca_file else None
    info = inspect_tls(tls.host, tls.port, tls.server_name, ca)
    r = TestResult("DT-TLS-CERT", title, "PASS", observations=info)
    if not info.get("reachable"):
        r.status = "ERROR"
        r.summary = f"TLS endpoint unreachable: {info.get('error')}"
        return r
    cert = info["certificate"]
    if cert["expired"]:
        r.issues.append({"weakness": "tls_cert_expired", "summary": f"certificate expired on {cert['not_after']} ({-cert['days_left']} days ago)"})
    if cert["self_signed"] or not info["chain"].get("trusted", False):
        r.issues.append({"weakness": "tls_untrusted_cert", "summary": f"certificate not trusted ({'self-signed' if cert['self_signed'] else info['chain'].get('reason')})"})
    if not cert["name_matches"]:
        r.issues.append({"weakness": "tls_hostname_mismatch", "summary": f"{tls.server_name or tls.host} not in SAN {cert['san']} (subject {cert['subject']})"})
    if cert["key"].get("type") == "RSA" and cert["key"].get("size", 4096) < 2048:
        r.issues.append({"weakness": "short_key", "summary": f"RSA-{cert['key']['size']} certificate key"})
    if cert["sig_hash"] in ("sha1", "md5"):
        r.issues.append({"weakness": "weak_hash", "summary": f"certificate signed with {cert['sig_hash']}"})
    old = [p for p in ("TLSv1", "TLSv1.1") if info["protocols"].get(p)]
    if old:
        r.issues.append({"weakness": "tls_old_protocol", "summary": f"obsolete protocols accepted: {old}"})
    if info["weak_suites_accepted"]:
        r.issues.append({"weakness": "tls_weak_cipher", "summary": f"non-PFS / CBC-SHA1 suites accepted: {info['weak_suites_accepted']}"})
    if r.issues:
        r.status = "FAIL"
        r.summary = "; ".join(i["summary"] for i in r.issues)
    else:
        r.summary = f"{info['negotiated']['version']} {info['negotiated']['cipher']}, cert valid {cert['days_left']} more days, trusted, name OK"
    return r


# ------------------------------------------------------------------ logs
SECRET_MATERIALS = {"session", "csrf", "reset_token", "api_key", "otp", "token", "key"}


def read_logs(env: TestEnv, max_lines: int = 20000) -> list[tuple[str, list[str]]]:
    """(source, lines) for every configured log file and the log command."""
    svc = env.profile.service
    out: list[tuple[str, list[str]]] = []
    for f in svc.log_files:
        path = env.profile.resolve(f)
        if path.exists():
            out.append((str(path), path.read_text(errors="replace").splitlines()[-max_lines:]))
    if svc.log_command:
        p = subprocess.run(svc.log_command, shell=True, capture_output=True, text=True, timeout=120, cwd=str(env.profile.resolve(".")))
        out.append((f"$ {svc.log_command}", (p.stdout + p.stderr).splitlines()[-max_lines:]))
    return out


@dtest("DT-LOG-SECRETS", "Ordinary logs contain no key material / plaintext / issued secrets", ["CR-06"], needs=("logs",), level="passive", est=lambda e: 1 if "encrypt" in e.caps and e.level != "passive" else 0)
def t_logs(env: TestEnv) -> TestResult:
    title = TESTS["DT-LOG-SECRETS"]["title"]
    marker = None
    if "encrypt" in env.caps and env.level != "passive":
        marker = "T3-LOG-MARKER-" + os.urandom(6).hex()
        env.client().encrypt(marker.encode())
        time.sleep(0.3)
    logs = read_logs(env)
    if not logs:
        return TestResult("DT-LOG-SECRETS", title, "SKIP", summary="no readable log file / log command output")
    issued: dict[str, str] = {}
    for k, v in env.cache.items():
        if k.startswith("sampler:"):
            sp = next((x for x in env.profile.service.samplers if f"sampler:{x.id}" == k), None)
            if sp and sp.material_type in SECRET_MATERIALS:
                for smp in v:
                    if smp.get("text") and len(smp["text"]) >= 8:
                        issued[smp["text"]] = sp.material_type
    hits_marker, hits_key, hits_issued = [], [], []
    # long key-like values under any secret-ish name, or any unmasked value under a secret-bearing field name
    keypat = re.compile(r"(?i)\b(key|secret|private|password|token)\s*[=:]\s*['\"]?([0-9a-f]{32,}|[A-Za-z0-9+/]{40,}={0,2})"
                        r"|\b(api[_-]?key|secret|private[_-]?key|password|passwd|pwd|access[_-]?token|refresh[_-]?token|reset[_-]?token|token|session[_-]?id|sid|otp)"
                        r"\s*[=:]\s*['\"]?([^\s'\",;*]{8,})")
    for src, lines in logs:
        for i, ln in enumerate(lines):
            if marker and marker in ln:
                hits_marker.append({"source": src, "line_from_end": len(lines) - i})
            m = keypat.search(ln)
            if m:
                field, val = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                hits_key.append({"source": src, "field": field, "value_len": len(val), "excerpt": ln[:160]})
            if issued:
                for val, mt in issued.items():
                    if val in ln:
                        hits_issued.append({"source": src, "material_type": mt, "excerpt": ln[:160]})
                        break
    obs = {"sources": [s for s, _ in logs], "lines": sum(len(l) for _, l in logs), "marker_written": bool(marker), "marker_found": len(hits_marker),
           "key_like_fields": len(hits_key), "issued_values_checked": len(issued), "issued_values_found": len(hits_issued),
           "examples": (hits_issued + hits_key)[:4]}
    r = TestResult("DT-LOG-SECRETS", title, "PASS", observations=obs)
    parts = []
    if hits_marker:
        parts.append("plaintext marker written to the log")
    if hits_issued:
        kinds = sorted({h["material_type"] for h in hits_issued})
        parts.append(f"{len(hits_issued)} log lines contain {'/'.join(kinds)} values the service issued")
    if hits_key:
        parts.append(f"{len(hits_key)} log lines carry secret-named or key-like values (e.g. field '{hits_key[0]['field']}')")
    if parts:
        r.status = "FAIL"
        r.issues.append({"weakness": "key_in_logs", "summary": "; ".join(parts)})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = f"no plaintext marker, issued secret or key-like value in {obs['lines']} log lines"
    return r


# ------------------------------------------------------------------ runner
ORDER = ["DT-AEAD-KAT", "DT-AEAD-ROUNDTRIP", "DT-AEAD-TAMPER", "DT-NONCE-UNIQ", "DT-NONCE-PREDICT", "DT-NONCE-CONCURRENT", "DT-RACE-QUOTA", "DT-CORS-CREDENTIALS", "DT-NONCE-RESTART", "DT-GCM-REUSE-IMPACT",
         "DT-ECDSA-NONCE", "DT-JWT-UNSIGNED", "DT-JWT-WEAK-SECRET", "DT-JWT-EXPIRED", "DT-JWT-ALG-CONFUSION", "DT-KEY-EXPIRED-USE", "DT-FIELD-ECB", "DT-SESSION-ENTROPY", "DT-SESSION-PREDICT",
         "DT-TLS-CERT", "DT-LOG-SECRETS", "DT-KEY-ROTATION"]
SAMPLERS_AFTER = "DT-SESSION-PREDICT"  # sampler tests run before TLS / log checks (the log check looks for issued values)


def _sampler_meta(profile: TargetProfile | None) -> dict[str, dict[str, Any]]:
    from t3agent.tools.dynamic import samplers as S

    out: dict[str, dict[str, Any]] = {}
    if not profile or not profile.service:
        return out
    for sp in profile.service.samplers:
        req = ["SR-03", "CR-03"] if sp.material_type in S.NONCE_LIKE else ["SR-01", "CR-04"]
        out[S.test_id(sp)] = {"fn": (lambda e, sp=sp: S.run_sampler(e, sp)), "title": f"Sampler '{sp.id}' ({sp.material_type}): length, uniqueness, predictability",
                              "requirements": req, "state_changing": False, "needs": ("samplers",), "default": True, "level": "active", "est": sp.count, "sampler": sp.id}
        if sp.restart_check:
            out[S.test_id(sp, True)] = {"fn": (lambda e, sp=sp: S.run_sampler_restart(e, sp)), "title": f"Sampler '{sp.id}': uniqueness across a service restart",
                                        "requirements": req, "state_changing": True, "needs": ("samplers", "restart"), "default": True, "level": "full",
                                        "est": lambda e, sp=sp: 3 * int(e.params.get("restart_samples", min(sp.count, 50))), "sampler": sp.id}
    return out


def all_tests(profile: TargetProfile | None = None) -> dict[str, dict[str, Any]]:
    return {**TESTS, **_sampler_meta(profile)}


def ordered_ids(profile: TargetProfile | None = None) -> list[str]:
    sm = _sampler_meta(profile)
    normal = [t for t in sm if not sm[t]["state_changing"]]
    restart = [t for t in sm if sm[t]["state_changing"]]
    i = ORDER.index(SAMPLERS_AFTER) + 1
    return ORDER[:i] + normal + ORDER[i:] + restart


def list_tests(profile: TargetProfile | None = None) -> list[dict[str, Any]]:
    at = all_tests(profile)
    return [{"test_id": t, "title": at[t]["title"], "requirements": at[t]["requirements"], "state_changing": at[t]["state_changing"], "needs": list(at[t]["needs"]), "level": at[t]["level"]}
            for t in ordered_ids(profile)]


def skip_reason(env: TestEnv, test_id: str) -> str | None:
    meta = all_tests(env.profile)[test_id]
    if not env.profile.service:
        return "target has no service"
    missing = [n for n in meta["needs"] if n not in env.caps]
    if missing:
        return f"not available for this target (profile lacks: {', '.join(missing)})"
    if LEVELS[meta["level"]] > LEVELS[env.level]:
        return f"level '{meta['level']}' test; run with --level {meta['level']}"
    if meta["state_changing"]:
        mode = str(env.params.get("operation_mode") or "")
        if mode == "read-only":
            return "read-only operation mode blocks state-changing tests"
        if mode == "safe-active":
            if not env.lab and not env.params.get("allow_state_change"):
                return "state-changing test; safe-active needs allow_state_change (staging/test only)"
        elif mode != "unconstrained-authorized" and not env.lab and not env.params.get("allow_state_change"):
            return "state-changing test; pass --allow-state-change (staging only)"
    return None


def estimate(env: TestEnv, test_id: str) -> int:
    est = all_tests(env.profile)[test_id]["est"]
    return int(est(env) if callable(est) else est)


def plan(env: TestEnv, test_ids: list[str]) -> list[dict[str, Any]]:
    at = all_tests(env.profile)
    out = []
    for t in test_ids:
        why = skip_reason(env, t)
        out.append({"test_id": t, "title": at[t]["title"], "level": at[t]["level"], "state_changing": at[t]["state_changing"],
                    "action": "SKIP" if why else "RUN", "reason": why, "est_requests": 0 if why else estimate(env, t)})
    return out


def run_one(env: TestEnv, test_id: str) -> TestResult:
    meta = all_tests(env.profile)[test_id]
    why = skip_reason(env, test_id)
    if why:
        return TestResult(test_id, meta["title"], "SKIP", summary=why, requirements=meta["requirements"], state_changing=meta["state_changing"])
    t0 = time.time()
    before = env.requests_sent()["requests"]
    try:
        res = meta["fn"](env)
    except ApiNotSupported as e:
        res = TestResult(test_id, meta["title"], "SKIP", summary=str(e))
    except Exception as e:
        res = TestResult(test_id, meta["title"], "ERROR", summary=f"{type(e).__name__}: {e}"[:300])
    res.requirements = meta["requirements"]
    res.state_changing = meta["state_changing"]
    res.duration_s = round(time.time() - t0, 2)
    res.observations.setdefault("requests_sent", env.requests_sent()["requests"] - before)
    return res


def select_tests(tests: list[str] | None, profile: TargetProfile | None = None) -> list[str]:
    at = all_tests(profile)
    order = ordered_ids(profile)
    if not tests:
        return [t for t in order if at[t]["default"]]
    out = []
    for t in tests:
        t = t.upper()
        if not t.startswith("DT-"):
            t = "DT-" + t
        if t not in at:
            raise KeyError(f"unknown dynamic test {t}")
        out.append(t)
    return [t for t in order if t in out]


# Optional test packs register into TESTS and extend ORDER (DPoP is a pack, not engine logic).
from t3agent.tools.dynamic import dpop as _dpop  # noqa: E402,F401

ORDER.extend(t for t in _dpop.DPOP_ORDER if t not in ORDER)
