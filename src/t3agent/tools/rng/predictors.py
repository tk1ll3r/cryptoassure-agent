"""Predictors: decisive evidence that a generator is predictable.

* MT19937 (Python `random`, C++ std::mt19937): untemper 624 consecutive 32-bit outputs,
  clone the state, predict the following outputs.
* LCG x' = a*x + c mod m with known m (solve a, c from consecutive outputs).
* java.util.Random: recover the 48-bit seed from two consecutive nextInt() outputs.
* clock-seeded Python PRNG: brute force seeds in a time window.
* counters: values that increase by a constant step (and resets).
A statistical test can only say "looks non-random"; a correct prediction proves it.
"""
from __future__ import annotations

import random
from typing import Any, Callable, Iterable

MASK32 = 0xFFFFFFFF


# ------------------------------------------------------------------ MT19937
def untemper(y: int) -> int:
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    r = y
    for _ in range(5):
        r = y ^ ((r << 7) & 0x9D2C5680)
    y = r & MASK32
    r = y
    for _ in range(3):
        r = y ^ (r >> 11)
    return r & MASK32


def mt_clone(outputs32: list[int]) -> random.Random:
    """Clone a Python/MT19937 generator from 624 consecutive 32-bit outputs."""
    if len(outputs32) < 624:
        raise ValueError("need 624 consecutive 32-bit outputs")
    state = [untemper(o) for o in outputs32[:624]]
    r = random.Random()
    r.setstate((3, tuple(state + [624]), None))
    return r


def words_from_values(values: list[bytes], order: str) -> list[int]:
    """Split each value into 32-bit words in the order the generator produced them.

    order: 'py_be'  python getrandbits(k).to_bytes(n, 'big')   -> last 4 bytes were generated first
           'py_le'  python randbytes(n) / getrandbits().to_bytes(n, 'little')
           'be'     words generated first-to-last, big-endian bytes (e.g. C++ mt19937 written BE)
           'le'     words generated first-to-last, little-endian bytes
    """
    out: list[int] = []
    for v in values:
        if len(v) % 4:
            raise ValueError("value length is not a multiple of 32 bits")
        chunks = [v[i : i + 4] for i in range(0, len(v), 4)]
        if order == "py_be":
            out += [int.from_bytes(c, "big") for c in reversed(chunks)]
        elif order == "py_le":
            out += [int.from_bytes(c, "little") for c in chunks]
        elif order == "be":
            out += [int.from_bytes(c, "big") for c in chunks]
        elif order == "le":
            out += [int.from_bytes(c, "little") for c in chunks]
        else:
            raise ValueError(order)
    return out


def values_from_words(words: list[int], nbytes: int, order: str) -> bytes:
    if order == "py_be":
        return b"".join(w.to_bytes(4, "big") for w in reversed(words))
    if order == "py_le":
        return b"".join(w.to_bytes(4, "little") for w in words)
    if order == "be":
        return b"".join(w.to_bytes(4, "big") for w in words)
    return b"".join(w.to_bytes(4, "little") for w in words)


def mt_predict_values(values: list[bytes], holdout: int | None = None) -> dict[str, Any]:
    """Try to clone MT19937 from observed byte values; verify on held-out values.

    Returns {'predictable': bool, 'order': ..., 'verified': n, 'next_values_hex': [...]}.
    """
    if not values:
        return {"predictable": False, "reason": "no values"}
    if len(set(values)) == 1:
        # A constant stream is a fixed nonce, not a generator state; cloning MT19937 from an
        # all-zero seed would "predict" the constant and misreport it as a weak PRNG.
        return {"predictable": False, "reason": "values are constant (fixed nonce, not PRNG output)"}
    nbytes = len(values[0])
    if nbytes % 4 or any(len(v) != nbytes for v in values):
        return {"predictable": False, "reason": "values are not equal multiples of 32 bits"}
    wpv = nbytes // 4
    need = -(-624 // wpv)  # values needed to cover 624 words
    if len(values) < need + 1:
        return {"predictable": False, "reason": f"need at least {need + 1} values, have {len(values)}"}
    holdout = holdout if holdout is not None else min(len(values) - need, 20)
    best: dict[str, Any] = {"predictable": False, "reason": "no word order reproduced the held-out values"}
    for order in ("py_be", "py_le", "be", "le"):
        words = words_from_values(values, order)
        try:
            gen = mt_clone(words[:624])
        except ValueError:
            continue
        # words 624.. must be reproduced
        tail = words[624:]
        ok = 0
        for w in tail:
            if gen.getrandbits(32) != w:
                break
            ok += 1
        if ok == len(tail) and ok >= min(holdout * wpv, len(tail)) and ok > 0:
            # observed values end on a word boundary, so the clone is aligned with the next value
            nxt = []
            for _ in range(5):
                ws = [gen.getrandbits(32) for _ in range(wpv)]
                nxt.append(values_from_words(ws, nbytes, order).hex())
            return {
                "predictable": True,
                "generator": "MT19937",
                "order": order,
                "verified_words": ok,
                "values_used_for_clone": need,
                "next_values_hex": nxt,
            }
    return best


def mt_predict_from_words(words: list[int]) -> dict[str, Any]:
    if len(words) < 625:
        return {"predictable": False, "reason": f"need >= 625 words, have {len(words)}"}
    gen = mt_clone(words[:624])
    ok = 0
    for w in words[624:]:
        if gen.getrandbits(32) != w:
            break
        ok += 1
    return {"predictable": ok == len(words) - 624, "verified_words": ok, "next_word": gen.getrandbits(32) if ok == len(words) - 624 else None}


# ------------------------------------------------------------------ LCG
def lcg_solve(xs: list[int], m: int) -> dict[str, Any]:
    """Recover (a, c) of x_{n+1} = a*x_n + c (mod m) and verify on the rest of the sequence."""
    if len(xs) < 4:
        return {"predictable": False, "reason": "need >= 4 outputs"}
    for i in range(len(xs) - 3):
        x0, x1, x2 = xs[i], xs[i + 1], xs[i + 2]
        d0, d1 = (x1 - x0) % m, (x2 - x1) % m
        try:
            inv = pow(d0, -1, m)
        except ValueError:
            continue
        a = (d1 * inv) % m
        c = (x1 - a * x0) % m
        if all((a * xs[j] + c) % m == xs[j + 1] for j in range(len(xs) - 1)):
            return {"predictable": True, "generator": "LCG", "m": m, "a": a, "c": c, "next": (a * xs[-1] + c) % m}
    return {"predictable": False, "reason": f"no (a,c) mod {m} fits"}


def lcg_detect(xs: list[int]) -> dict[str, Any]:
    for m in (2**31 - 1, 2**31, 2**32, 2**48, 2**64):
        if max(xs, default=0) >= m:
            continue
        r = lcg_solve(xs, m)
        if r["predictable"]:
            return r
    return {"predictable": False, "reason": "no LCG with a standard modulus fits"}


# ------------------------------------------------------------------ java.util.Random
J_MULT, J_ADD, J_MASK = 0x5DEECE66D, 0xB, (1 << 48) - 1


def _to_signed32(x: int) -> int:
    x &= MASK32
    return x - (1 << 32) if x & 0x80000000 else x


def java_recover(out1: int, out2: int) -> dict[str, Any]:
    """Recover the internal 48-bit seed from two consecutive nextInt() outputs (2^16 search)."""
    o1, o2 = out1 & MASK32, out2 & MASK32
    for low in range(1 << 16):
        seed = (o1 << 16) | low
        nxt = (seed * J_MULT + J_ADD) & J_MASK
        if (nxt >> 16) == o2:
            s = nxt
            preds = []
            for _ in range(5):
                s = (s * J_MULT + J_ADD) & J_MASK
                preds.append(_to_signed32(s >> 16))
            return {"predictable": True, "generator": "java.util.Random", "internal_seed": nxt, "next_ints": preds}
    return {"predictable": False, "reason": "no 48-bit state matches"}


# ------------------------------------------------------------------ clock-seeded Python PRNG
def _py_candidates(seed: int, nbytes: int) -> list[bytes]:
    out = []
    r = random.Random(seed)
    out.append(r.getrandbits(nbytes * 8).to_bytes(nbytes, "big"))
    r = random.Random(seed)
    out.append(r.getrandbits(nbytes * 8).to_bytes(nbytes, "little"))
    r = random.Random(seed)
    out.append(r.randbytes(nbytes))
    return out


def time_seed_search(values: list[bytes], t_lo: int, t_hi: int, extra: Callable[[int, int], Iterable[bytes]] | None = None) -> dict[str, Any]:
    """Find seeds s in [t_lo, t_hi] such that a fresh random.Random(s) reproduces an observed value."""
    if not values:
        return {"predictable": False, "reason": "no values"}
    targets = {v: i for i, v in enumerate(values)}
    nbytes = len(values[0])
    hits = []
    for s in range(t_lo, t_hi + 1):
        cands = _py_candidates(s, nbytes)
        if extra:
            cands += list(extra(s, nbytes))
        for c in cands:
            if c in targets:
                hits.append({"seed": s, "value_index": targets[c]})
                break
        if len(hits) >= 5:
            break
    return {"predictable": bool(hits), "generator": "python random seeded with unix time" if hits else None, "hits": hits, "window": [t_lo, t_hi]}


# ------------------------------------------------------------------ counters
def counter_analysis(values: list[bytes]) -> dict[str, Any]:
    ints = [int.from_bytes(v, "big") for v in values]
    if len(ints) < 3:
        return {"counter_like": False}
    diffs = [b - a for a, b in zip(ints, ints[1:])]
    pos = [d for d in diffs if d > 0]
    small = [d for d in pos if d <= 1024]
    resets = [i + 1 for i, d in enumerate(diffs) if d <= 0]
    frac_small = len(small) / len(diffs)
    return {
        "counter_like": frac_small >= 0.9,
        "fraction_small_positive_steps": round(frac_small, 4),
        "typical_step": max(set(small), key=small.count) if small else None,
        "resets_at": resets[:20],
        "min": ints and min(ints),
        "max": ints and max(ints),
    }
