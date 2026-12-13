"""CR-013 regression: unpublished challenges (ids 3 and 4) are invisible to players."""
from tests.helpers import login_as


def test_player_cannot_open_unpublished_challenge(client, test_app):
    login_as(client, test_app, "maya")
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/4").status_code == 404


def test_unpublished_not_listed_or_searchable(client, test_app):
    login_as(client, test_app, "maya")
    assert b"Team Spirit" not in client.get("/competition/1").data
    assert b"The Scorekeeper" not in client.get("/search", query_string={"q": "e"}).data


def test_player_cannot_submit_to_unpublished(client, test_app):
    token = login_as(client, test_app, "maya")
    r = client.post("/submit/3", data={"csrf_token": token, "flag": "flag{teams_need_boundaries}"})
    assert r.status_code == 404


def test_author_can_still_see_unpublished(client, test_app):
    login_as(client, test_app, "sara")
    assert client.get("/challenge/3").status_code == 200
