"""
Cross-validates core/encoder.py and core/decoder.py against the real,
trusted PyJWT library in both directions. Every attack module is built on
these two files, so if either has a bug, every attack result downstream
is unreliable regardless of how correct the attack logic itself looks.
"""

import jwt as pyjwt

from core import decoder, encoder


def test_decode_structural_error_on_wrong_part_count():
    try:
        decoder.decode("only.two")
        assert False, "expected ValueError"
    except ValueError as e:
        assert "3 parts" in str(e)


def test_decode_error_on_invalid_base64_json():
    try:
        decoder.decode("!!!.!!!.sig")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_encode_hs256_token_verified_by_pyjwt():
    """A token JWTKit builds must be accepted by the real PyJWT library."""
    header = {"typ": "JWT"}
    payload = {"user": "alice", "is_admin": False}
    token = encoder.encode_hs256(header, payload, "s3cret")

    decoded = pyjwt.decode(token, "s3cret", algorithms=["HS256"])
    assert decoded == payload


def test_pyjwt_token_decoded_by_jwtkit():
    """A token built by the real PyJWT library must round-trip through
    JWTKit's own decoder with the same header/payload."""
    token = pyjwt.encode({"user": "bob"}, "s3cret", algorithm="HS256")
    decoded = decoder.decode(token)
    assert decoded["payload"] == {"user": "bob"}
    assert decoded["header"]["alg"] == "HS256"


def test_verify_hs256_accepts_correct_secret():
    token = encoder.encode_hs256({}, {"a": 1}, "correct-secret")
    assert encoder.verify_hs256(token, "correct-secret") is True


def test_verify_hs256_rejects_wrong_secret():
    token = encoder.encode_hs256({}, {"a": 1}, "correct-secret")
    assert encoder.verify_hs256(token, "wrong-secret") is False


def test_verify_hs256_rejects_malformed_token():
    assert encoder.verify_hs256("not-a-jwt", "any-secret") is False


def test_encode_unsigned_has_empty_trailing_signature_segment():
    token = encoder.encode_unsigned({"alg": "none"}, {"user": "alice"})
    header_b64, payload_b64, sig_b64 = token.split(".")
    assert sig_b64 == ""
