"""Samplers: collect many values of one security-relevant quantity from a product (session ids,
CSRF / reset tokens, API keys, OTPs, nonces / IVs inside ciphertext blobs) and decide whether
they are long enough, unique and unpredictable.

Decisive evidence first: a duplicate nonce under one key, a reproduced value (clock seed,
cloned MT19937, recovered LCG / java.util.Random state) or a counter. Bit statistics are only
reported as a secondary observation (Track A adds the full SP 800-22 / 800-90B battery).
"""
from __future__ import annotations

import math
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any

from t3agent.targets.client import ProductClient, std_params
from t3agent.targets.extract import charset_bits, extract
from t3agent.targets.profile import Sampler
from t3agent.tools.rng import predictors as P

if TYPE_CHECKING:
    from t3agent.tools.dynamic.suite import TestEnv, TestResult

DEFAULT_MIN_BITS = {"session": 128, "csrf": 128, "reset_token": 128, "api_key": 128, "token": 128, "key": 128, "salt": 64,
                    "otp": 0, "id": 0, "nonce": 0, "iv": 0, "other": 0}
NONCE_LIKE = {"nonce", "iv"}


def test_id(sp: Sampler, restart: bool = False) -> str:
    return f"DT-SAMPLE-{sp.id.upper()}" + ("-RESTART" if restart else "")


def sampler_ref(sp: Sampler) -> dict[str, Any]:
    return {"id": sp.id, "material_type": sp.material_type, "method": sp.request.method.upper(), "path": sp.request.path}


def _date(r) -> float | None:
    d = r.headers.get("Date")
    if not d:
        return None
    try:
        return parsedate_to_datetime(d).timestamp()
    except (TypeError, ValueError):
        return None


def collect(env: "TestEnv", sp: Sampler, n: int, phase: str) -> list[dict[str, Any]]:
    prof = env.profile
    workers = max(1, min(sp.concurrency, prof.service.max_concurrency or sp.concurrency))
    shared: ProductClient | None = None if sp.fresh_client else ProductClient(prof)

    def one(i: int) -> dict[str, Any]:
        c = ProductClient(prof, fresh=True) if sp.fresh_client else (shared if workers == 1 else ProductClient(prof))
        try:
            p = std_params(i)
            r, _ = c.call_op(sp.request, p)
            ex = extract(r, sp.extract)
            ct = extract(r, sp.ciphertext) if sp.ciphertext else None
            pt = str(p.get(sp.plaintext_param)).encode() if sp.plaintext_param and p.get(sp.plaintext_param) is not None else None
            return {"i": i, "phase": phase, "status": r.status_code, "text": ex["text"] if ex else None, "bytes": ex["bytes"] if ex else None,
                    "encoding": ex["encoding"] if ex else None, "date": _date(r), "t": time.time(), "pt": pt, "ct": ct["bytes"] if ct else None}
        except Exception as e:  # transport errors are counted, not fatal
            return {"i": i, "phase": phase, "status": None, "error": f"{type(e).__name__}: {e}"[:200], "text": None, "bytes": None, "date": None, "t": time.time(), "pt": None, "ct": None}
        finally:
            if c is not shared:
                c.close()

    try:
        if workers == 1:
            return [one(i) for i in range(n)]
        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(one, range(n)))
    finally:
        if shared:
            shared.close()


def _key(s: dict[str, Any]) -> Any:
    return s["bytes"] if s["bytes"] is not None else s["text"]


def _dups(samples: list[dict[str, Any]]) -> dict[Any, list[dict[str, Any]]]:
    by: dict[Any, list[dict[str, Any]]] = {}
    for s in samples:
        by.setdefault(_key(s), []).append(s)
    return {k: v for k, v in by.items() if len(v) > 1}


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _keystream_proof(groups: dict[Any, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    demos = []
    for k, ss in list(groups.items())[:5]:
        a, b = ss[0], ss[1]
        if not (a["pt"] and b["pt"] and a["ct"] and b["ct"]) or a["pt"] == b["pt"]:
            continue
        n = min(len(a["pt"]), len(b["pt"]), len(a["ct"]), len(b["ct"]))
        rec = _xor(_xor(a["ct"][:n], b["ct"][:n]), a["pt"][:n])
        demos.append({"nonce_hex": k.hex() if isinstance(k, bytes) else str(k), "recovered_matches": rec == b["pt"][:n], "recovered_prefix": rec[:24].decode("latin-1")})
    return demos


def _monobit_p(raws: list[bytes]) -> float | None:
    data = b"".join(raws)
    nbits = len(data) * 8
    if nbits < 2000:
        return None
    ones = sum(bin(x).count("1") for x in data)
    s = abs(2 * ones - nbits) / math.sqrt(nbits)
    return math.erfc(s / math.sqrt(2))


def _predict(samples: list[dict[str, Any]], sp: Sampler, env: "TestEnv") -> dict[str, Any]:
    """Try every generator model on the binary values (in collection order)."""
    raws = [s["bytes"] for s in samples if s["bytes"] is not None]
    out: dict[str, Any] = {}
    if not raws:
        return out
    nb = len(raws[0])
    same_len = all(len(b) == nb for b in raws)
    # clock-seeded Python PRNG: per-request seeding (window = server Date headers) or seeding at boot (recent window)
    dates = [s["date"] or s["t"] for s in samples if (s["date"] or s["t"])]
    now = int(time.time())
    back = int(env.params.get("seed_window_s", 900))
    windows = [(int(min(dates)) - 3, int(max(dates)) + 3)] if dates else []
    windows.append((now - back, now + 2))
    uniq = list(dict.fromkeys(raws))[:20]
    hits: list[dict[str, Any]] = []
    for lo, hi in windows:
        res = P.time_seed_search(uniq, lo, hi)
        if res["predictable"]:
            hits = res["hits"]
            out["time_seed"] = {"window": [lo, hi], "hits": hits}
            break
    if not hits:
        out["time_seed"] = {"windows": windows, "hits": []}
    if same_len and nb % 4 == 0 and sp.concurrency <= 1 and len(raws) * nb // 4 >= 625:
        mt = P.mt_predict_values(raws)
        out["mt19937"] = {k: v for k, v in mt.items() if k != "next_values_hex"}
        if mt.get("predictable"):
            out["mt19937"]["next_values_hex"] = mt["next_values_hex"][:3]
    if same_len and nb in (4, 8) and len(raws) >= 4:
        ints = [int.from_bytes(b, "big") for b in raws[:60]]
        lcg = P.lcg_detect(ints)
        out["lcg"] = lcg
        words = P.words_from_values(raws[:4], "be")
        if len(words) >= 2:
            out["java_random"] = {k: v for k, v in P.java_recover(words[0], words[1]).items() if k in ("predictable", "generator", "reason")}
    if same_len:
        out["counter"] = P.counter_analysis(raws[:500])
    return out


def run_sampler(env: "TestEnv", sp: Sampler) -> "TestResult":
    from t3agent.tools.dynamic.suite import TestResult

    tid = test_id(sp)
    title = f"Sampler '{sp.id}' ({sp.material_type}): length, uniqueness and predictability of {sp.count} values"
    n = int(env.params.get("sampler_counts", {}).get(sp.id, sp.count)) if isinstance(env.params.get("sampler_counts"), dict) else sp.count
    samples = collect(env, sp, n, "run")
    env.cache.setdefault(f"sampler:{sp.id}", []).extend(samples)
    got = [s for s in samples if s["text"] is not None]
    errors = [s for s in samples if s["text"] is None]
    obs: dict[str, Any] = {"sampler": sampler_ref(sp), "requested": n, "collected": len(got), "failed": len(errors),
                           "statuses": dict(Counter(str(s["status"]) for s in samples)),
                           "first_errors": [s.get("error") or f"HTTP {s['status']} / value not found" for s in errors[:3]]}
    if len(got) < max(2, n // 2):
        return TestResult(tid, title, "ERROR", summary=f"only {len(got)} of {n} requests returned a value at the configured location", observations=obs)
    raws = [s["bytes"] for s in got if s["bytes"] is not None]
    binary = len(raws) == len(got)
    texts = [s["text"] for s in got]
    bits = 8 * min(len(b) for b in raws) if binary else charset_bits(texts)
    min_bits = sp.min_bits if sp.min_bits is not None else DEFAULT_MIN_BITS.get(sp.material_type, 0)
    obs.update({"encoding": got[0]["encoding"], "lengths": sorted({len(b) for b in raws}) if binary else sorted({len(t) for t in texts}),
                "bits_upper_bound": round(bits, 1), "min_bits_policy": min_bits,
                "values": [(s["bytes"].hex() if s["bytes"] is not None else s["text"]) for s in got]})
    issues: list[dict[str, Any]] = []
    nonce_like = sp.material_type in NONCE_LIKE

    if min_bits and bits < min_bits:
        issues.append({"weakness": "truncated_output", "summary": f"{sp.material_type} values carry at most {bits:.0f} bits (< {min_bits})"})
    if nonce_like and sp.expected_bytes and binary and any(len(b) != sp.expected_bytes for b in raws):
        obs["unexpected_lengths"] = sorted({len(b) for b in raws if len(b) != sp.expected_bytes})

    groups = _dups(got)
    obs["duplicates"] = sum(len(v) - 1 for v in groups.values())
    if groups:
        ex = [{"value": (k.hex() if isinstance(k, bytes) else k), "count": len(v), "requests": [s["i"] for s in v][:6]} for k, v in list(groups.items())[:5]]
        obs["duplicate_examples"] = ex
        if nonce_like:
            demos = _keystream_proof(groups)
            obs["keystream_reuse_demos"] = demos
            proof = any(d["recovered_matches"] for d in demos)
            issues.append({"weakness": "nonce_reuse", "summary": f"{obs['duplicates']} repeated {sp.material_type}s in {len(got)} encryptions under key scope '{sp.key_scope or 'default'}'"
                           + ("; plaintext recovered from another message's known plaintext (keystream reuse)" if proof else "")})
        else:
            expected = len(got) ** 2 / 2 ** (bits + 1) if bits < 1000 else 0.0
            obs["expected_birthday_collisions"] = expected
            if obs["duplicates"] > max(1.0, 10 * expected):
                issues.append({"weakness": "weak_prng", "summary": f"{obs['duplicates']} duplicate {sp.material_type} values in {len(got)} requests (birthday bound for {bits:.0f} bits: {expected:.2g})"})

    pred = _predict(got, sp, env) if binary else {}
    obs["prediction"] = pred
    if pred.get("time_seed", {}).get("hits"):
        seeds = [h["seed"] for h in pred["time_seed"]["hits"]]
        issues = [i for i in issues if i["weakness"] != "weak_prng"]
        issues.append({"weakness": "timestamp_seed", "summary": f"{sp.material_type} values reproduced by random.Random(unix_time) for seeds {seeds[:5]}"})
    elif (pred.get("mt19937") or {}).get("predictable"):
        issues = [i for i in issues if i["weakness"] != "weak_prng"]
        issues.append({"weakness": "weak_prng", "summary": f"MT19937 state cloned from {pred['mt19937']['values_used_for_clone']} {sp.material_type} values; next values predicted and verified on {pred['mt19937']['verified_words']} words"})
    elif (pred.get("lcg") or {}).get("predictable") or (pred.get("java_random") or {}).get("predictable"):
        g = "LCG" if (pred.get("lcg") or {}).get("predictable") else "java.util.Random"
        issues.append({"weakness": "weak_prng", "summary": f"{sp.material_type} values follow a {g}; internal state recovered"})
    counter = pred.get("counter") or {}
    if counter.get("counter_like"):
        if nonce_like:
            obs["note"] = "deterministic (counter) nonces: safe only if the counter survives restarts and is never shared by two processes; run the -RESTART test"
        elif not any(i["weakness"] in ("timestamp_seed", "weak_prng") for i in issues):
            issues.append({"weakness": "predictable_sequence", "summary": f"{sp.material_type} values increase by a constant step ({counter.get('typical_step')}): the next value can be guessed"})
    p = _monobit_p(raws) if binary else None
    if p is not None:
        obs["monobit_p"] = round(p, 6)

    status = "FAIL" if issues else "PASS"
    r = TestResult(tid, title, status, observations=obs)
    r.issues = issues
    r.summary = "; ".join(i["summary"] for i in issues) if issues else (
        f"{len(got)} values, {bits:.0f} bits, no duplicates, no generator model reproduced them" + (" (counter nonces: check restarts)" if obs.get("note") else ""))
    return r


def run_sampler_restart(env: "TestEnv", sp: Sampler) -> "TestResult":
    """Values must not repeat across restarts. The values a fresh boot issues first are compared with
    everything seen before; if nothing repeats (the previous boot's first values may never have been
    observed), a second restart is made and the two fresh boots are compared position by position:
    a generator whose state is lost on restart issues the same sequence both times."""
    from t3agent.tools.dynamic.suite import TestResult

    tid = test_id(sp, restart=True)
    title = f"Sampler '{sp.id}': values stay unique across a service restart"
    k = int(env.params.get("restart_samples", min(sp.count, 50)))
    nonce_like = sp.material_type in NONCE_LIKE
    before = collect(env, sp, k, "before_restart")
    earlier = env.cache.get(f"sampler:{sp.id}", []) + before
    env.lifecycle("restart")
    after1 = collect(env, sp, k, "after_restart_1")
    seen = {_key(s) for s in earlier if s["text"] is not None}
    rep = [s for s in after1 if s["text"] is not None and _key(s) in seen]
    after2: list[dict[str, Any]] = []
    if not rep or not nonce_like:  # tokens: the second boot also tells a fixed seed from a low-entropy boot seed
        env.lifecycle("restart")
        after2 = collect(env, sp, k, "after_restart_2")
        seen |= {_key(s) for s in after1 if s["text"] is not None}
        rep += [s for s in after2 if s["text"] is not None and _key(s) in seen]
    env.cache.setdefault(f"sampler:{sp.id}", []).extend(before + after1 + after2)
    a1 = [_key(s) for s in after1 if s["text"] is not None]
    a2 = [_key(s) for s in after2 if s["text"] is not None]
    aligned = sum(1 for x, y in zip(a1, a2) if x == y)
    fmt = lambda s: s["bytes"].hex() if s["bytes"] is not None else s["text"]  # noqa: E731
    obs = {"sampler": sampler_ref(sp), "restarts": 2 if after2 else 1, "before": len(before), "after_restart_1": len(after1), "after_restart_2": len(after2),
           "repeated_after_restart": len(rep), "same_position_in_both_boots": aligned,
           "first_after_restart_1": [fmt(s) for s in after1[:3] if s["text"] is not None], "first_after_restart_2": [fmt(s) for s in after2[:3] if s["text"] is not None],
           "examples": [fmt(s) for s in rep[:5]]}
    r = TestResult(tid, title, "PASS", observations=obs, state_changing=True)
    if rep:
        r.status = "FAIL"
        if nonce_like:
            obs["keystream_reuse_demos"] = _keystream_proof(_dups(earlier + after1 + after2))
            ctr = P.counter_analysis([s["bytes"] for s in after1 if s["bytes"] is not None][:200])
            label = "counter_reset" if ctr.get("counter_like") else "nonce_reuse"
            r.issues.append({"weakness": label, "summary": f"{len(rep)} {sp.material_type}s issued after a restart had already been used under the same key"
                             + (" (in-memory counter restarts from its initial value)" if label == "counter_reset" else ""), "examples_hex": obs["examples"][:3]})
        else:
            fixed = after2 and aligned >= max(1, len(a2) // 2)
            r.issues.append({"weakness": "fixed_seed" if fixed else "low_entropy_boot",
                             "summary": f"{len(rep)} {sp.material_type} values repeat after a restart" + (f"; both fresh boots issued the same sequence ({aligned}/{len(a2)} positions)" if fixed else "")})
        r.summary = r.issues[0]["summary"]
    else:
        r.summary = f"no value issued after {obs['restarts']} restart(s) repeats any earlier value ({len(seen)} compared)"
    return r
