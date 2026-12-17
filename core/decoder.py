"""
decoder.py — parses a JWT's structure WITHOUT verifying its signature.

This is deliberately separate from verification: a security tool needs to
be able to look inside a token it doesn't (yet) have the secret for, the
same way a human tester pastes a token into jwt.io to read it before
attacking it.
"""

import base64
import json


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode(token: str) -> dict:
    """Returns {header, payload, signature_b64, raw_parts}. Raises ValueError
    if the token isn't even structurally a JWT (3 dot-separated parts)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"Not a valid JWT structure: expected 3 parts, got {len(parts)}")

    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as e:
        raise ValueError(f"Failed to decode header/payload: {e}")

    return {
        "header": header,
        "payload": payload,
        "signature_b64": signature_b64,
        "raw_parts": {"header_b64": header_b64, "payload_b64": payload_b64, "signature_b64": signature_b64},
    }


def pretty_print(token: str) -> str:
    decoded = decode(token)
    lines = [
        "HEADER:",
        json.dumps(decoded["header"], indent=2),
        "",
        "PAYLOAD:",
        json.dumps(decoded["payload"], indent=2),
        "",
        f"SIGNATURE (base64url, {len(decoded['signature_b64'])} chars): {decoded['signature_b64'][:40]}...",
    ]
    return "\n".join(lines)
