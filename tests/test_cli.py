"""
Exercises jwtkit.py as a subprocess — the way a user actually runs it —
rather than calling internal functions, to catch argparse wiring bugs and
make sure errors surface as clean messages, not raw tracebacks.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = [sys.executable, str(ROOT / "jwtkit.py")]


def run(*args):
    return subprocess.run(CLI + list(args), capture_output=True, text=True, cwd=ROOT)


def _token(secret="s3cret", payload=None):
    sys.path.insert(0, str(ROOT))
    from core import encoder
    return encoder.encode_hs256({}, payload or {"user": "alice", "is_admin": False}, secret)


def test_decode_malformed_token_fails_cleanly():
    result = run("decode", "not.a.jwt.token.at.all")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "3 parts" in result.stderr


def test_crack_missing_wordlist_fails_cleanly():
    result = run("crack", _token(), "--wordlist", "/tmp/definitely_does_not_exist.txt")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "File not found" in result.stderr


def test_confusion_missing_pubkey_file_fails_cleanly():
    result = run("confusion", _token(), "/tmp/definitely_does_not_exist.pem")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "File not found" in result.stderr


def test_confusion_set_bad_syntax_fails_cleanly(tmp_path):
    pubkey_file = tmp_path / "pub.pem"
    pubkey_file.write_text("-----BEGIN PUBLIC KEY-----\nirrelevant\n-----END PUBLIC KEY-----\n")
    result = run("confusion", _token(), str(pubkey_file), "--set", "garbage")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "KEY=VALUE" in result.stderr


def test_confusion_set_overrides_claim(tmp_path):
    pubkey_file = tmp_path / "pub.pem"
    pubkey_file.write_text("-----BEGIN PUBLIC KEY-----\nirrelevant\n-----END PUBLIC KEY-----\n")
    result = run("confusion", _token(payload={"user": "alice", "is_admin": False}),
                  str(pubkey_file), "--set", "is_admin=true")
    assert result.returncode == 0
    forged_line = [l for l in result.stdout.splitlines() if l.count(".") == 2][0].strip()

    sys.path.insert(0, str(ROOT))
    from core import decoder
    assert decoder.decode(forged_line)["payload"]["is_admin"] is True


def test_kid_set_overrides_claim():
    result = run("kid", _token(payload={"user": "alice", "is_admin": False}), "--set", "is_admin=true")
    assert result.returncode == 0

    sys.path.insert(0, str(ROOT))
    from core import decoder
    forged_lines = [l.strip() for l in result.stdout.splitlines() if l.strip().count(".") == 2]
    assert forged_lines, "expected at least one forged token in output"
    for line in forged_lines:
        assert decoder.decode(line)["payload"]["is_admin"] is True
