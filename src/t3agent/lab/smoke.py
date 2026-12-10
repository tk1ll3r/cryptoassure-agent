"""Quick functional smoke test of a CryptoVault-like target through the generic adapter."""
from __future__ import annotations

import os
from typing import Any

from t3agent.targets.adapter import CryptoApiClient
from t3agent.targets.profile import TargetProfile


def smoke(profile: TargetProfile) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: Any = None) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    with CryptoApiClient(profile) as c:
        pt, aad = b"smoke-test plaintext " + os.urandom(4).hex().encode(), b"ctx"
        e = c.encrypt(pt, aad)
        check("encrypt", e["ok"] and isinstance(e.get("nonce"), bytes), {"status": e["status"], "nonce_len": len(e.get("nonce") or b"")})
        if e["ok"]:
            d = c.decrypt(e["nonce"], e["ciphertext"], aad)
            check("decrypt_roundtrip", d["ok"] and d.get("plaintext") == pt, {"status": d["status"]})
            bad = bytearray(e["ciphertext"])
            bad[0] ^= 1
            d2 = c.decrypt(e["nonce"], bytes(bad), aad)
            check("decrypt_rejects_tamper", not d2["ok"], {"status": d2["status"]})
        if c.supports("field_encrypt"):
            f = c.field_encrypt(b"4111111111111111", "card")
            ok = f["ok"]
            if ok and c.supports("field_decrypt"):
                fd = c.field_decrypt(f["ciphertext"], "card")
                ok = fd["ok"] and fd.get("plaintext") == b"4111111111111111"
            check("field_roundtrip", ok, {"status": f["status"]})
        s = c.sign(b"hello")
        if s["ok"]:
            v = c.verify(b"hello", s["signature"])
            v2 = c.verify(b"hellO", s["signature"])
            check("sign_verify", v.get("valid") is True and v2.get("valid") is False, {"valid": v.get("valid"), "valid_wrong_msg": v2.get("valid")})
        else:
            check("sign_verify", False, {"status": s["status"], "raw": s["raw"]})
        t = c.token_issue("alice", "read")
        if t["ok"]:
            tv = c.token_verify(t["token"])
            check("token_roundtrip", tv["ok"] and tv.get("valid") is True, {"status": tv["status"]})
        else:
            check("token_roundtrip", False, {"status": t["status"], "raw": t["raw"]})
        sid = c.session()
        check("session_id", sid["ok"] and bool(sid.get("session_id")), {"len": len(sid.get("session_id") or "")})
        api = profile.service.crypto_api
        if api.sign_key_id:
            ki = c.key_info(api.sign_key_id)
            check("key_info_public_only", ki["ok"] and "private_pem" not in (ki["raw"] or {}) and "material_hex" not in (ki["raw"] or {}), {"status": ki["status"]})
    return {"target": profile.id, "ok": all(x["ok"] for x in checks), "checks": checks}
