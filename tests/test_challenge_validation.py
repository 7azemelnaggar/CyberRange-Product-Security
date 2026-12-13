"""CR-021 regression: challenge creation must validate points/title/flag server-side."""
import pytest


def _login_author(client, test_app):
    from app import db
    with test_app.app_context():
        uid = db().execute("SELECT id FROM users WHERE username='sara'").fetchone()["id"]
    with client.session_transaction() as s:
        s["user_id"] = uid
        return s.get("csrf", "")


def _count(test_app):
    from app import db
    with test_app.app_context():
        return db().execute("SELECT COUNT(*) FROM challenges").fetchone()[0]


@pytest.mark.parametrize("form", [
    {"title": "Neg", "points": "-5000", "flag": "flag{x}"},          # negative score manipulation
    {"title": "Huge", "points": "99999999", "flag": "flag{x}"},      # leaderboard inflation
    {"title": "", "points": "100", "flag": "flag{x}"},               # missing title
    {"title": "NoFlag", "points": "100", "flag": ""},                # unsolvable / empty flag
])
def test_invalid_challenge_is_rejected(client, test_app, form):
    token = _login_author(client, test_app)
    before = _count(test_app)
    r = client.post("/manage/new", data={"csrf_token": token, "category": "Web", **form})
    assert r.status_code == 400
    assert _count(test_app) == before


def test_valid_challenge_is_created(client, test_app):
    token = _login_author(client, test_app)
    before = _count(test_app)
    r = client.post("/manage/new", data={"csrf_token": token, "title": "Ok", "category": "Web",
                                          "points": "300", "flag": "flag{ok}"})
    assert r.status_code == 302
    assert _count(test_app) == before + 1
