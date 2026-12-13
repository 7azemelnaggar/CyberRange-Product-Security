"""CR-016 regression: debugger disabled, demo credentials hidden, security headers set."""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_debug_mode_disabled():
    assert "debug=True" not in (ROOT / "app.py").read_text(encoding="utf-8")


def test_demo_credentials_hidden_by_default(client):
    assert b"AdminPass!2026" not in client.get("/login").data


def test_security_headers(client):
    h = client.get("/login").headers
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert "script-src 'none'" in h["Content-Security-Policy"]
