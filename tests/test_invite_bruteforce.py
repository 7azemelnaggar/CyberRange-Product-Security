"""CR-020 regression: team invite codes must not be brute-forceable."""
from app import _failed


def _login_as(client, test_app, username):
    from app import db
    with test_app.app_context():
        uid = db().execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
    with client.session_transaction() as s:
        s["user_id"] = uid
        return s.get("csrf", "")


def test_invite_code_guessing_is_throttled(client, test_app):
    _failed.clear()
    token = _login_as(client, test_app, "omar")   # omar is in team 2, attacks team 1
    for i in range(10):
        r = client.post("/team/join", data={"csrf_token": token, "team_id": 1, "invite_code": f"GUESS-{i}"})
        assert r.status_code == 302
    # Even the correct code is refused once the attempt budget is exhausted.
    r = client.post("/team/join", data={"csrf_token": token, "team_id": 1, "invite_code": "NULL-2026"})
    assert r.status_code == 429
    from app import db
    with test_app.app_context():
        assert db().execute("SELECT 1 FROM members WHERE team_id=1 AND user_id=3").fetchone() is None
    _failed.clear()


def test_valid_invite_still_works(client, test_app):
    _failed.clear()
    token = _login_as(client, test_app, "omar")
    r = client.post("/team/join", data={"csrf_token": token, "team_id": 1, "invite_code": "NULL-2026"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/team/1")
