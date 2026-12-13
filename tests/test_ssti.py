"""CR-012 regression: user input must never be compiled as a Jinja2 template (SSTI -> RCE)."""
from tests.helpers import login_as


def test_search_query_is_not_evaluated(client, test_app):
    login_as(client, test_app, "maya")
    r = client.get("/search", query_string={"q": "{{ 7*191 }}"})
    assert r.status_code == 200
    assert b"1337" not in r.data


def test_search_cannot_reach_config(client, test_app):
    login_as(client, test_app, "maya")
    r = client.get("/search", query_string={"q": "{{ config.SECRET_KEY }}"})
    assert test_app.config["SECRET_KEY"].encode() not in r.data


def test_announcement_body_is_not_evaluated(client, test_app):
    from app import db
    with test_app.app_context():
        db().execute("INSERT INTO announcements(author_id,title,body) VALUES(1,'t','{{ 7*191 }}')")
        db().commit()
    login_as(client, test_app, "maya")
    r = client.get("/dashboard")
    assert b"1337" not in r.data and b"{{ 7*191 }}" in r.data
