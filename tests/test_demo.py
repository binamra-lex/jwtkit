import subprocess
import sys
from pathlib import Path

import demo as demo_module

ROOT = Path(__file__).resolve().parent.parent


def test_run_demo_all_checks_pass_on_clean_code():
    results, seed = demo_module.run_demo()
    failed = [c for c in results if not c.passed]
    assert not failed, f"demo checks failed: {[(c.name, c.detail) for c in failed]}"
    assert len(results) == 6
    assert isinstance(seed, int)


def test_run_demo_is_randomized_across_calls():
    """Two unseeded runs should (overwhelmingly likely) pick different
    samples — this is the whole point of making it dynamic."""
    results_a, seed_a = demo_module.run_demo()
    results_b, seed_b = demo_module.run_demo()
    assert seed_a != seed_b
    details_a = [c.detail for c in results_a]
    details_b = [c.detail for c in results_b]
    assert details_a != details_b


def test_run_demo_same_seed_reproduces_identical_samples():
    results_a, seed_a = demo_module.run_demo(seed=1234)
    results_b, seed_b = demo_module.run_demo(seed=1234)
    assert seed_a == seed_b == 1234
    assert [c.detail for c in results_a] == [c.detail for c in results_b]
    assert all(c.passed for c in results_a)


def test_demo_cli_exits_zero_and_reports_six_of_six():
    result = subprocess.run([sys.executable, str(ROOT / "jwtkit.py"), "demo"],
                             capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0
    assert "/6 checks passed" in result.stdout
    assert "FAIL" not in result.stdout
    assert "Seed:" in result.stdout


def test_demo_cli_seed_flag_reproduces_output():
    result_a = subprocess.run([sys.executable, str(ROOT / "jwtkit.py"), "demo", "--seed", "999"],
                               capture_output=True, text=True, cwd=ROOT)
    result_b = subprocess.run([sys.executable, str(ROOT / "jwtkit.py"), "demo", "--seed", "999"],
                               capture_output=True, text=True, cwd=ROOT)
    assert result_a.returncode == 0
    assert result_a.stdout == result_b.stdout


def test_crack_wordlist_default_is_cwd_independent():
    """--wordlist's default used to be a relative path that only worked if
    you happened to run jwtkit.py from inside the repo. Confirms it now
    resolves relative to jwtkit.py itself, by running from a totally
    different working directory."""
    from core import encoder
    token = encoder.encode_hs256({}, {"user": "alice"}, "admin")  # a word in the bundled wordlist
    result = subprocess.run([sys.executable, str(ROOT / "jwtkit.py"), "crack", token],
                             capture_output=True, text=True, cwd=str(Path.home()))
    assert result.returncode == 0
    assert "SECRET FOUND: 'admin'" in result.stdout
