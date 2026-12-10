"""Print a token that expired an hour ago, signed with productsim's real key.

Testers of a real product usually keep an old token of a test account for the expiry test;
this helper plays that role for the fixture (lab only).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import jwt  # noqa: E402

import common as C  # noqa: E402

now = int(time.time())
claims = {"sub": "tester", "scope": "notes:rw", "iss": C.ISSUER, "aud": C.AUDIENCE, "iat": now - 4600, "exp": now - 3600, "jti": "expired-probe"}
print(jwt.encode(claims, C.SIGNING_KEY, algorithm="ES256", headers={"kid": C.KID}))
