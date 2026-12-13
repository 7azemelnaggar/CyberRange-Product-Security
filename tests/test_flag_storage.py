"""CR-014 regression: correct flags are never stored or returned in plaintext."""
from tests.helpers import login_as


def test_correct_flag_not_persisted_or_exposed(client, test_app):
    token = login_as(client, test_app, "maya")
    client.post("/submit/1", data={"csrf_token": token, "flag": "flag{cookie_crumbs}"})
    from app import db
    with test_app.app_context():
        stored = [r[0] for r in db().execute("SELECT submitted_flag FROM submissions")]
    assert "flag{cookie_crumbs}" not in stored
    assert b"flag{cookie_crumbs}" not in client.get("/api/team/1/activity").data
