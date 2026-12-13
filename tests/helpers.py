def login_as(client, test_app, username):
    """Put `username` into the test client's session and return its CSRF token."""
    from app import db
    with test_app.app_context():
        uid = db().execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
    with client.session_transaction() as s:
        s["user_id"] = uid
        return s.get("csrf", "")
