"""CR-015 regression: state-changing requests require a valid CSRF token."""
from tests.helpers import login_as


def _email(test_app):
    from app import db
    with test_app.app_context():
        return db().execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]


def test_profile_update_without_token_rejected(client, test_app):
    login_as(client, test_app, "maya")
    before = _email(test_app)
    r = client.post("/profile", data={"email": "attacker@evil.test"})
    assert r.status_code == 400
    assert _email(test_app) == before


def test_profile_update_with_wrong_token_rejected(client, test_app):
    login_as(client, test_app, "maya")
    r = client.post("/profile", data={"email": "attacker@evil.test", "csrf_token": "forged"})
    assert r.status_code == 400


def test_logout_is_not_a_get(client, test_app):
    login_as(client, test_app, "maya")
    assert client.get("/logout").status_code == 405
