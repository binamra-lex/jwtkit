"""
vulnerable_rs256_demo.py — a minimal Flask API demonstrating the exact
real-world bug the algorithm confusion attack targets.

The server signs tokens with RS256 (a real private key — only the server
should ever have this). Its verification code has the classic
vulnerability: it passes the PUBLIC key to jwt.decode() alongside
algorithms=["RS256", "HS256"] — meaning it lets the TOKEN's own header
decide which algorithm to use, instead of pinning exactly RS256. This is
a real pattern seen in production APIs, not a contrived toy bug.

This file exists purely to prove attacks/alg_confusion.py works against
something real, not just that it can build a forged token in isolation.
"""

from flask import Flask, request, jsonify
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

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


@app.route("/issue-token")
def issue_token():
    """Issues a normal, legitimately RS256-signed token for a low-priv user."""
    token = jwt.encode({"user": "alice", "is_admin": False}, PRIVATE_KEY_PEM, algorithm="RS256")
    return jsonify({"token": token, "public_key_pem": PUBLIC_KEY_PEM})


@app.route("/admin-data")
def admin_data():
    """The vulnerable verification: accepts RS256 OR HS256, using the
    public key as the verification 'key' either way. That's the bug —
    this line is the entire vulnerability."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "unauthorized"}), 401
    token = auth[7:]
    try:
        claims = jwt.decode(token, PUBLIC_KEY_PEM, algorithms=["RS256", "HS256"])  # <-- the bug
    except jwt.PyJWTError as e:
        return jsonify({"error": f"invalid token: {e}"}), 401

    if not claims.get("is_admin"):
        return jsonify({"error": "forbidden - admin only"}), 403
    return jsonify({"secret_admin_data": "the vault combination is 12345"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050)
