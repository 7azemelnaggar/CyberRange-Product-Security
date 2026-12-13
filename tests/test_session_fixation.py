"""CR-018 regression: the session is regenerated on login (no fixation / stale role)."""
from app import _failed


def test_login_discards_pre_auth_session_state(client):
    _failed.clear()
    with client.session_transaction() as s:
        s["planted"] = "attacker-value"
        s["role"] = "admin"
        token = s.get("csrf", "")
    r = client.post("/login", data={"csrf_token": token, "identity": "maya", "password": "MayaPass!2026"})
    assert r.status_code == 302
    with client.session_transaction() as s:
        assert "planted" not in s
        assert "role" not in s          # role is always read from the DB, never trusted from the cookie
        assert s["user_id"]
