"""
expired_token.py — builds a token with an "exp" claim set in the past,
signed with a KNOWN secret (you need the real secret for this one — it's
testing expiration enforcement specifically, not forging unknown-secret
access). If the server accepts it anyway, expiration isn't actually being
checked, even though the token structurally has one.
"""

import time
from core.encoder import encode_hs256


def build_expired_token(header: dict, payload: dict, secret: str, expired_by_seconds: int = 3600) -> str:
    payload = dict(payload)
    payload["exp"] = int(time.time()) - expired_by_seconds
    return encode_hs256(header, payload, secret)
