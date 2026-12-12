import random

from t3agent.tools.rng import predictors as P


def test_untemper_roundtrip():
    r = random.Random(1234)
    st = r.getstate()[1]
    # tempering of state word 0 after one twist equals the first output; check untemper(temper(x)) == x
    def temper(y):
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & 0xFFFFFFFF
    for x in [0, 1, 0xFFFFFFFF, 0x12345678, st[5], st[100]]:
        assert P.untemper(temper(x)) == x


def test_mt_clone_predicts_python_random_nonces():
    r = random.Random(2026)
    nonces = [r.getrandbits(96).to_bytes(12, "big") for _ in range(260)]
    res = P.mt_predict_values(nonces[:240])
    assert res["predictable"] and res["order"] == "py_be"
    assert res["next_values_hex"][0] == nonces[240].hex()
    assert res["next_values_hex"][1] == nonces[241].hex()


def test_mt_not_predictable_for_urandom():
    import os

    res = P.mt_predict_values([os.urandom(12) for _ in range(240)])
    assert not res["predictable"]


def test_mt_not_predictable_for_constant_nonce():
    res = P.mt_predict_values([b"\x00" * 12 for _ in range(240)])
    assert not res["predictable"]


def test_lcg_solver():
    m, a, c = 2**31, 1103515245, 12345
    x, xs = 42, []
    for _ in range(10):
        x = (a * x + c) % m
        xs.append(x)
    res = P.lcg_detect(xs)
    assert res["predictable"] and res["a"] == a and res["c"] == c and res["m"] == m


def test_java_random_recovery():
    # java.util.Random(42).nextInt() x3 computed with the reference LCG
    seed = (42 ^ P.J_MULT) & P.J_MASK
    outs = []
    for _ in range(3):
        seed = (seed * P.J_MULT + P.J_ADD) & P.J_MASK
        outs.append(P._to_signed32(seed >> 16))
    assert outs[0] == -1170105035  # known first value of new Random(42).nextInt()
    res = P.java_recover(outs[0], outs[1])
    assert res["predictable"] and res["next_ints"][0] == outs[2]


def test_time_seed_search():
    t = 1_765_000_000
    v = random.Random(t).getrandbits(32).to_bytes(4, "big")
    res = P.time_seed_search([v], t - 100, t + 5)
    assert res["predictable"] and res["hits"][0]["seed"] == t


def test_counter_analysis():
    vals = [i.to_bytes(12, "big") for i in list(range(1, 50)) + list(range(1, 20))]
    res = P.counter_analysis(vals)
    assert res["counter_like"] and res["typical_step"] == 1 and res["resets_at"] == [49]
