"""CR-010 regression: no hardcoded / guessable Flask SECRET_KEY fallback."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
KNOWN_DEFAULT = "cyberrange-dev-secret-change-me"


def test_source_has_no_hardcoded_secret():
    assert KNOWN_DEFAULT not in (ROOT / "app.py").read_text(encoding="utf-8")


def test_secret_key_is_random_when_env_missing():
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    code = "import app; print(app.app.config['SECRET_KEY'])"
    keys = {subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True,
                           text=True, check=True).stdout.strip() for _ in range(2)}
    assert len(keys) == 2, "fallback key must not be constant"
    assert all(len(k) >= 32 and k != KNOWN_DEFAULT for k in keys)
