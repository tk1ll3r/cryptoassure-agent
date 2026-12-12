"""DPoP (RFC 9449) test pack: proof-of-possession validation and token binding.

A test needs a protected request and a way to obtain a DPoP-bound token (a test account token
plus its private JWK from the environment, or an OAuth2 client-credentials endpoint).  The
genuine proof is the control: when the target does not accept it, every mutation would be
rejected for the wrong reason, so the pack reports SKIP instead of a false PASS.

A FAIL always means the server accepted a proof (or token/proof combination) that RFC 9449 says
it must reject; the request itself is a normal read of the configured protected endpoint.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from t3agent.targets.adapter import ApiNotSupported
from t3agent.targets.client import render
from t3agent.targets.dpop import DPoPKey
from t3agent.targets.surface import same_origin
DPOP_ORDER = [
    "DT-DPOP-VALID", "DT-DPOP-NO-PROOF", "DT-DPOP-REPLAY", "DT-DPOP-ATH", "DT-DPOP-HTM", "DT-DPOP-HTU", "DT-DPOP-CROSS-ORIGIN",
    "DT-DPOP-IAT", "DT-DPOP-JTI", "DT-DPOP-ALG-NONE", "DT-DPOP-TYP", "DT-DPOP-JWK-MISMATCH", "DT-DPOP-TOKEN-BINDING",
]

from t3agent.tools.dynamic.suite import TESTS, TestEnv, TestResult, dtest


def _spec(env: TestEnv):
    return env.profile.service.dpop


def _htu(env: TestEnv) -> str:
    spec = _spec(env)
    op = spec.protected
    origin = (spec.htu_origin or env.profile.service.base_url).rstrip("/")
    path = render(op.path, {})
    url = path if path.startswith(("http://", "https://")) else urljoin(origin + "/", path.lstrip("/"))
    query = render(op.query, {}) if op.query else {}
    return f"{url}?{urlencode(query)}" if query else url


def _token_and_key(env: TestEnv) -> tuple[str, DPoPKey]:
    spec = _spec(env)
    if spec.access_token_env:
        token = os.environ.get(spec.access_token_env)
        if not token:
            raise ApiNotSupported(f"set {spec.access_token_env} to a DPoP-bound access token")
        if not spec.key_env:
            raise ApiNotSupported("profile has access_token_env but no key_env (private JWK of the test account)")
        raw = os.environ.get(spec.key_env)
        if not raw:
            raise ApiNotSupported(f"set {spec.key_env} to the private JWK (JSON) bound to the token")
        try:
            return token, DPoPKey.from_jwk(json.loads(raw))
        except Exception as e:
            raise ApiNotSupported(f"{spec.key_env} is not a private P-256 JWK: {type(e).__name__}")
    if spec.token_url and spec.client_id_env and spec.client_secret_env:
        key = DPoPKey.generate()
        token_url = urljoin(env.profile.service.base_url.rstrip("/") + "/", spec.token_url)
        proof = key.proof("POST", token_url)
        form = {"grant_type": "client_credentials", "client_id": os.environ.get(spec.client_id_env, ""),
                "client_secret": os.environ.get(spec.client_secret_env, "")}
        if spec.scope:
            form["scope"] = spec.scope
        with env.client() as c:
            r = c.pc.send("POST", token_url, data=form, headers={spec.proof_header: proof}, auth=False)
        if r.status_code not in (200, 201):
            raise ApiNotSupported(f"DPoP token endpoint returned HTTP {r.status_code}")
        token = (r.json() or {}).get("access_token")
        if not token:
            raise ApiNotSupported("DPoP token response has no access_token")
        return token, key
    raise ApiNotSupported("profile has no DPoP token source (set access_token_env+key_env or token_url+client credentials)")


def _call(env: TestEnv, token: str, proof: str | None) -> Any:
    spec = _spec(env)
    op = spec.protected.model_copy(deep=True)
    use = spec.token_in
    headers: dict[str, str] = {}
    if use.header:
        headers[use.header] = use.format.replace("{token}", token)
    if use.cookie:
        headers["Cookie"] = f"{use.cookie}={token}"
    if proof is not None:
        headers[spec.proof_header] = proof
    with env.client() as c:
        r, _ = c.pc.call_op(op, {}, auth=False, headers=headers)
    return r


def _accepted(env: TestEnv, status: int) -> bool:
    return status in _spec(env).valid_if_status


def _context(env: TestEnv) -> dict[str, Any]:
    spec = _spec(env)
    protected_url = _htu(env)
    raw_path = render(spec.protected.path, {})
    actual_protected_url = raw_path if raw_path.startswith(("http://", "https://")) else urljoin(
        env.profile.service.base_url.rstrip("/") + "/", raw_path.lstrip("/")
    )
    if not same_origin(actual_protected_url, env.profile.service.base_url):
        raise ApiNotSupported("DPoP protected operation must stay on the configured service origin")
    if spec.token_url:
        token_url = urljoin(env.profile.service.base_url.rstrip("/") + "/", spec.token_url)
        if not same_origin(token_url, env.profile.service.base_url):
            raise ApiNotSupported("DPoP token endpoint must stay on the configured service origin")
    token, key = _token_and_key(env)
    htu = protected_url
    op = spec.protected
    proof = key.proof(op.method, htu, access_token=token)
    r = _call(env, token, proof)
    nonce = r.headers.get("DPoP-Nonce")
    if nonce and not _accepted(env, r.status_code):
        proof = key.proof(op.method, htu, access_token=token, nonce=nonce)
        r = _call(env, token, proof)
    if not _accepted(env, r.status_code):
        raise ApiNotSupported(f"baseline DPoP proof not accepted (HTTP {r.status_code}); check htu/clock/credentials before trusting mutations")
    return {"token": token, "key": key, "htu": htu, "nonce": nonce, "proof": proof, "baseline_status": r.status_code}


def _mutate(env: TestEnv, ctx: dict[str, Any], **kwargs: Any) -> str:
    spec = _spec(env)
    return ctx["key"].proof(kwargs.pop("htm", spec.protected.method), kwargs.pop("htu", ctx["htu"]),
                            access_token=ctx["token"], nonce=ctx["nonce"], **kwargs)


def _pass(test_id: str, summary: str, observations: dict[str, Any]) -> TestResult:
    return TestResult(test_id, TESTS[test_id]["title"], "PASS", summary=summary, observations=observations)


def _reject_or_fail(env: TestEnv, test_id: str, ctx: dict[str, Any], proof: str | None, weakness: str, what: str) -> TestResult:
    r = _call(env, ctx["token"], proof)
    accepted = _accepted(env, r.status_code)
    res = TestResult(test_id, TESTS[test_id]["title"], "FAIL" if accepted else "PASS",
                     observations={"status": r.status_code, "accepted": accepted, "baseline_status": ctx["baseline_status"],
                                   "baseline_proof_sha256": hashlib.sha256(ctx["proof"].encode()).hexdigest(),
                                   "mutated_proof_sha256": hashlib.sha256(proof.encode()).hexdigest() if proof else None,
                                   "same_proof_as_control": bool(proof and proof == ctx["proof"])})
    if accepted:
        res.issues.append({"weakness": weakness, "summary": f"server accepted {what} (HTTP {r.status_code})"})
        res.summary = res.issues[0]["summary"]
    else:
        res.summary = f"rejected {what} (HTTP {r.status_code})"
    return res


@dtest("DT-DPOP-VALID", "A correct DPoP proof is accepted (control for the mutation tests)", ["SR-04"], needs=("dpop",), level="active", est=2)
def t_valid(env: TestEnv) -> TestResult:
    ctx = _context(env)
    return _pass("DT-DPOP-VALID", f"baseline proof accepted (HTTP {ctx['baseline_status']})"
                 + (" with server nonce" if ctx["nonce"] else ""),
                 {"baseline_status": ctx["baseline_status"], "server_nonce": bool(ctx["nonce"]),
                  "jkt": ctx["key"].thumbprint()})


@dtest("DT-DPOP-NO-PROOF", "A DPoP-bound token without a DPoP proof is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_no_proof(env: TestEnv) -> TestResult:
    ctx = _context(env)
    return _reject_or_fail(env, "DT-DPOP-NO-PROOF", ctx, None, "dpop_no_proof", "the protected request without a DPoP proof")


@dtest("DT-DPOP-REPLAY", "Replaying an already accepted proof (same jti) is rejected", ["SR-04", "SR-02"], needs=("dpop",), est=3)
def t_replay(env: TestEnv) -> TestResult:
    ctx = _context(env)
    return _reject_or_fail(env, "DT-DPOP-REPLAY", ctx, ctx["proof"], "dpop_replay", "a replayed proof (same jti)")


@dtest("DT-DPOP-ATH", "A proof without the access-token hash (ath) is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_ath(env: TestEnv) -> TestResult:
    ctx = _context(env)
    proof = ctx["key"].proof(_spec(env).protected.method, ctx["htu"], nonce=ctx["nonce"])
    return _reject_or_fail(env, "DT-DPOP-ATH", ctx, proof, "dpop_ath_missing", "a proof without ath")


@dtest("DT-DPOP-HTM", "A proof issued for another HTTP method is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_htm(env: TestEnv) -> TestResult:
    ctx = _context(env)
    method = _spec(env).protected.method.upper()
    wrong = "POST" if method != "POST" else "DELETE"
    proof = _mutate(env, ctx, htm=wrong)
    return _reject_or_fail(env, "DT-DPOP-HTM", ctx, proof, "dpop_htm_mismatch", f"a proof with htm={wrong} on {method}")


@dtest("DT-DPOP-HTU", "A proof issued for another URI is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_htu(env: TestEnv) -> TestResult:
    ctx = _context(env)
    proof = _mutate(env, ctx, htu=ctx["htu"].rstrip("/") + "/t3-dpop-wrong-htu")
    return _reject_or_fail(env, "DT-DPOP-HTU", ctx, proof, "dpop_htu_mismatch", "a proof for a different htu")


@dtest("DT-DPOP-CROSS-ORIGIN", "A proof bound to a different origin is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_cross_origin(env: TestEnv) -> TestResult:
    ctx = _context(env)
    parts = urlsplit(ctx["htu"])
    wrong_origin = urlunsplit(("https" if parts.scheme != "https" else "http", "t3.invalid",
                               parts.path, parts.query, ""))
    proof = _mutate(env, ctx, htu=wrong_origin)
    return _reject_or_fail(env, "DT-DPOP-CROSS-ORIGIN", ctx, proof, "dpop_cross_origin",
                           "a proof bound to the unrelated origin https://t3.invalid")


@dtest("DT-DPOP-IAT", "A stale proof (iat outside the accepted window) is rejected", ["SR-04", "SR-02"], needs=("dpop",), est=3)
def t_iat(env: TestEnv) -> TestResult:
    ctx = _context(env)
    age = max(3600, int(_spec(env).max_iat_age_s) * 2)
    proof = _mutate(env, ctx, iat=int(time.time()) - age)
    return _reject_or_fail(env, "DT-DPOP-IAT", ctx, proof, "dpop_iat_skew", f"a proof with iat {age}s in the past")


@dtest("DT-DPOP-JTI", "A proof without jti is rejected", ["SR-04", "SR-02"], needs=("dpop",), est=3)
def t_jti(env: TestEnv) -> TestResult:
    ctx = _context(env)
    proof = _mutate(env, ctx, omit=("jti",))
    return _reject_or_fail(env, "DT-DPOP-JTI", ctx, proof, "dpop_jti_missing", "a proof without jti")


@dtest("DT-DPOP-ALG-NONE", "A DPoP proof with alg=none is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_alg_none(env: TestEnv) -> TestResult:
    ctx = _context(env)
    proof = _mutate(env, ctx, alg="none")
    return _reject_or_fail(env, "DT-DPOP-ALG-NONE", ctx, proof, "dpop_alg_none", "an unsigned proof (alg=none)")


@dtest("DT-DPOP-TYP", "A proof with a non-DPoP typ header is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_typ(env: TestEnv) -> TestResult:
    ctx = _context(env)
    proof = _mutate(env, ctx, typ="jwt")
    return _reject_or_fail(env, "DT-DPOP-TYP", ctx, proof, "dpop_typ_confusion", "a proof with typ=jwt")


@dtest("DT-DPOP-JWK-MISMATCH", "A proof whose jwk header differs from the signing key is rejected", ["SR-04"], needs=("dpop",), est=3)
def t_jwk_mismatch(env: TestEnv) -> TestResult:
    ctx = _context(env)
    other = DPoPKey.generate()
    proof = ctx["key"].proof(_spec(env).protected.method, ctx["htu"], access_token=ctx["token"], nonce=ctx["nonce"], jwk=other.jwk())
    return _reject_or_fail(env, "DT-DPOP-JWK-MISMATCH", ctx, proof, "dpop_jwk_mismatch", "a proof signed by one key but carrying another jwk")


@dtest("DT-DPOP-TOKEN-BINDING", "A token bound to key A is rejected with a proof from key B", ["SR-04"], needs=("dpop",), est=3)
def t_token_binding(env: TestEnv) -> TestResult:
    ctx = _context(env)
    other = DPoPKey.generate()
    proof = other.proof(_spec(env).protected.method, ctx["htu"], access_token=ctx["token"], nonce=ctx["nonce"])
    r = _call(env, ctx["token"], proof)
    accepted = _accepted(env, r.status_code)
    res = TestResult("DT-DPOP-TOKEN-BINDING", TESTS["DT-DPOP-TOKEN-BINDING"]["title"], "FAIL" if accepted else "PASS",
                     observations={"status": r.status_code, "accepted": accepted, "token_jkt": ctx["key"].thumbprint(),
                                   "proof_jkt": other.thumbprint(), "baseline_status": ctx["baseline_status"]})
    if accepted:
        res.issues.append({"weakness": "dpop_token_binding", "summary": f"token bound to one key was accepted with a proof from another key (HTTP {r.status_code})"})
        res.summary = res.issues[0]["summary"]
    else:
        res.summary = f"rejected a proof from a key other than the token's cnf.jkt (HTTP {r.status_code})"
    return res
