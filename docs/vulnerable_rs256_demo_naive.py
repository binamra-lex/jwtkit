"""
vulnerable_rs256_demo_naive.py — same scenario as vulnerable_rs256_demo.py,
but the verification endpoint does its OWN raw HMAC check when it sees
alg=HS256, instead of calling PyJWT's jwt.decode(). This represents real
code seen in the wild: a hand-rolled JWT handler (common in languages/
frameworks with no equivalent of PyJWT's specific
"reject PEM-shaped HMAC keys" defense), or any implementation that didn't
happen to get that particular hardening.

This is NOT how you should implement JWT verification — it exists purely
to prove the algorithm confusion attack succeeds end-to-end against an
implementation that lacks PyJWT's specific protection, completing the
honest picture started in vulnerable_rs256_demo.py.
"""

from flask import Flask, request, jsonify
import json
import base64
import hmac
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

app = Flask(__name__)

_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_KEY_PEM = _private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption(),
).decode()
PUBLIC_KEY_PEM = _private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()


def _b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def issue_rs256_token(payload: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    signature = _private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def naive_verify(token: str) -> dict | None:
    """The vulnerable part: branches on the TOKEN's OWN claimed algorithm,
    with no library-level protection against a PEM-shaped HMAC key."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception:
        return None

    signing_input = f"{header_b64}.{payload_b64}".encode()

    if header.get("alg") == "RS256":
        public_key = _private_key.public_key()
        try:
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return payload
        except Exception:
            return None

    elif header.get("alg") == "HS256":
        # THE BUG: uses the RSA public key's PEM bytes as if it were a
        # symmetric HMAC secret, with no check on what kind of key this is.
        expected_sig = hmac.new(PUBLIC_KEY_PEM.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(expected_sig, signature):
            return payload
        return None

    return None


@app.route("/issue-token")
def issue_token():
    token = issue_rs256_token({"user": "alice", "is_admin": False})
    return jsonify({"token": token, "public_key_pem": PUBLIC_KEY_PEM})


@app.route("/admin-data")
def admin_data():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "unauthorized"}), 401
    payload = naive_verify(auth[7:])
    if payload is None:
        return jsonify({"error": "invalid token"}), 401
    if not payload.get("is_admin"):
        return jsonify({"error": "forbidden - admin only"}), 403
    return jsonify({"secret_admin_data": "the vault combination is 12345"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5051)
