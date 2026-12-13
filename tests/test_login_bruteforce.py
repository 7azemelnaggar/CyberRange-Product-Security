"""CR-017 regression: online password guessing is throttled."""
from app import _failed


def test_login_is_throttled_after_repeated_failures(client):
    _failed.clear()
    with client.session_transaction() as s:
        token = s.get("csrf", "")
    for i in range(10):
        r = client.post("/login", data={"csrf_token": token, "identity": "admin", "password": f"wrong{i}"})
        assert r.status_code == 200
    r = client.post("/login", data={"csrf_token": token, "identity": "admin", "password": "AdminPass!2026"})
    assert r.status_code == 429
    _failed.clear()
