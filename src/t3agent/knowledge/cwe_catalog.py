"""CWE names for the crypto-relevant subset. Mapping-notes usage (Allowed / Allowed-with-Review /
Discouraged / Prohibited) is filled from the official CWE XML once `t3 data fetch` has run; until
then `usage` is None (unverified)."""
from __future__ import annotations

import functools
import json
from typing import Any

BUILTIN = {
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-203": "Observable Discrepancy",
    "CWE-208": "Observable Timing Discrepancy",
    "CWE-295": "Improper Certificate Validation",
    "CWE-296": "Improper Following of a Certificate's Chain of Trust",
    "CWE-297": "Improper Validation of Certificate with Host Mismatch",
    "CWE-298": "Improper Validation of Certificate Expiration",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-323": "Reusing a Nonce, Key Pair in Encryption",
    "CWE-324": "Use of a Key Past its Expiration Date",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-331": "Insufficient Entropy",
    "CWE-332": "Insufficient Entropy in PRNG",
    "CWE-334": "Small Space of Random Values",
    "CWE-335": "Incorrect Usage of Seeds in Pseudo-Random Number Generator (PRNG)",
    "CWE-336": "Same Seed in Pseudo-Random Number Generator (PRNG)",
    "CWE-337": "Predictable Seed in Pseudo-Random Number Generator (PRNG)",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    "CWE-340": "Generation of Predictable Numbers or Identifiers",
    "CWE-344": "Use of Invariant Value in Dynamically Changing Context",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-353": "Missing Support for Integrity Check",
    "CWE-354": "Improper Validation of Integrity Check Value",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File or Directory",
    "CWE-540": "Inclusion of Sensitive Information in Source Code",
    "CWE-613": "Insufficient Session Expiration",
    "CWE-672": "Operation on a Resource after Expiration or Release",
    "CWE-759": "Use of a One-Way Hash without a Salt",
    "CWE-760": "Use of a One-Way Hash with a Predictable Salt",
    "CWE-780": "Use of RSA Algorithm without OAEP",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-916": "Use of Password Hash With Insufficient Computational Effort",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1204": "Generation of Weak Initialization Vector (IV)",
    "CWE-1240": "Use of a Cryptographic Primitive with a Risky Implementation",
    "CWE-1241": "Use of Predictable Algorithm in Random Number Generator",
    "CWE-20": "Improper Input Validation",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-287": "Improper Authentication",
    "CWE-362": "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-843": "Access of Resource Using Incompatible Type ('Type Confusion')",
    "CWE-1284": "Improper Validation of Specified Quantity in Input",
    "CWE-1394": "Use of Default Cryptographic Key",
    "CWE-1395": "Dependency on Vulnerable Third-Party Component",
}


@functools.lru_cache(maxsize=1)
def _official() -> dict[str, dict[str, Any]]:
    """Parsed CWE catalog written by `t3 data fetch` (data/d3_vulnintel/cwe_catalog.json)."""
    from t3agent.core.config import get_settings

    p = get_settings().data_dir / "d3_vulnintel" / "cwe_catalog.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {}


def get(cwe_id: str | None) -> dict[str, Any] | None:
    if not cwe_id:
        return None
    cid = cwe_id.upper() if cwe_id.upper().startswith("CWE-") else f"CWE-{cwe_id}"
    off = _official().get(cid)
    if off:
        return {"id": cid, **off, "source": "cwe-xml"}
    if cid in BUILTIN:
        return {"id": cid, "name": BUILTIN[cid], "usage": None, "source": "builtin (mapping notes unverified)"}
    return {"id": cid, "name": None, "usage": None, "source": "unknown"}


def name(cwe_id: str | None) -> str | None:
    g = get(cwe_id)
    return g["name"] if g else None
