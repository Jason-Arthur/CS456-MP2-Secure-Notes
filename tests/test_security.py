"""Automated checks for security requirements SR-1 .. SR-8.

Owner: Platform, Integration & Testing
Run with:  python -m pytest -v

Each test proves what the "Test" column in docs/SPECIFICATION.md asks for.
These are end-to-end tests: they use the real routes (notes.py, admin.py),
not throw-away probe routes.
"""
import re
import time

import pytest  # type: ignore[import-not-found]

from app import create_app
from app.db import SEED_USERS, get_db
from app.sessions import COOKIE_NAME

PASSWORDS = {name: password for name, password, _role in SEED_USERS}

# Seeded data (app/db.py): users user1 = 1, user2 = 2, admin = 3.
# user1 owns notes 1 and 2, user2 owns notes 3 and 4.
USER1_ID, USER2_ID = 1, 2
USER1_NOTE, USER2_NOTE = 1, 3
USER1_TITLES = ("Project Planning", "Research Notes")
USER2_TITLES = ("Meeting Preparation", "Development Checklist")

PROTECTED_GETS = ["/notes", f"/notes/{USER1_NOTE}", "/api/me", "/admin"]
REDIRECT = (302, 303)


@pytest.fixture
def app(tmp_path):
    return create_app({"DATABASE": str(tmp_path / "test.db"), "TESTING": True})


@pytest.fixture
def client(app):
    return app.test_client()


# --- helpers -----------------------------------------------------------------
def sid(client):
    cookie = client.get_cookie(COOKIE_NAME)
    return cookie.value if cookie else None


def use_sid(client, value):
    client.set_cookie(COOKIE_NAME, value)


def csrf(client, path="/login"):
    """Read the CSRF token from a form on `path`."""
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password=None):
    """GET /login to obtain the csrf_token, then POST the credentials."""
    return client.post("/login", data={
        "csrf_token": csrf(client),
        "username": username,
        "password": PASSWORDS[username] if password is None else password,
    })


def logged_in(app, username):
    client = app.test_client()
    assert login(client, username).status_code in REDIRECT
    return client


def note_row(app, note_id):
    with app.app_context():
        return get_db().execute(
            "SELECT title, body FROM notes WHERE id = ?", (note_id,)
        ).fetchone()


# SR-1 ---------------------------------------------------------------------
def test_sr1_session_ids_are_high_entropy_and_unique(app):
    """Collect 200 session IDs from fresh clients: no duplicates, each ≥ 32 random bytes."""
    ids = set()
    for _ in range(200):
        c = app.test_client()
        c.get("/")
        ids.add(sid(c))
    assert None not in ids
    assert len(ids) == 200
    # token_urlsafe(32): 32 random bytes encode to 43 base64url characters.
    assert all(len(i) >= 43 for i in ids)


# SR-2 ---------------------------------------------------------------------
def test_sr2_login_issues_new_id_and_kills_old_one(client):
    """Cookie before login != cookie after login; the old one now gets 401 on /notes."""
    client.get("/")
    pre_login = sid(client)
    assert login(client, "user1").status_code in REDIRECT
    assert sid(client) != pre_login
    use_sid(client, pre_login)
    assert client.get("/notes").status_code == 401


def test_sr2_attacker_planted_id_is_never_adopted(client):
    """Set sid to an attacker-chosen value, log in: the server issues a different ID."""
    planted = "attacker-chosen-session-id"
    use_sid(client, planted)
    assert login(client, "user1").status_code in REDIRECT
    assert sid(client) != planted
    use_sid(client, planted)
    assert client.get("/notes").status_code == 401


# SR-3 ---------------------------------------------------------------------
def test_sr3_cookie_flags(client):
    """Set-Cookie header contains HttpOnly and SameSite=Strict."""
    header = client.get("/").headers["Set-Cookie"]
    assert header.startswith(f"{COOKIE_NAME}=")
    assert "HttpOnly" in header
    assert "SameSite=Strict" in header
    assert "Path=/" in header


def test_sr3_session_id_not_in_urls(client):
    """The session token never appears in page bodies or Location headers."""
    resp = login(client, "user1")
    token = sid(client)
    assert token not in resp.headers.get("Location", "")
    for path in ["/", "/notes", f"/notes/{USER1_NOTE}", "/api/me"]:
        resp = client.get(path)
        assert token not in resp.get_data(as_text=True), path
        assert token not in resp.headers.get("Location", ""), path


# SR-4 ---------------------------------------------------------------------
@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_sr4_no_cookie_is_401(app, path):
    """Every protected GET route returns 401 without a cookie."""
    assert app.test_client().get(path).status_code == 401


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_sr4_random_cookie_is_401(client, path):
    """Every protected GET route returns 401 with a made-up cookie."""
    use_sid(client, "x" * 43)
    assert client.get(path).status_code == 401


# SR-5 ---------------------------------------------------------------------
def test_sr5_owner_can_view_edit_delete(client):
    """user1 can view, edit and delete their own note."""
    login(client, "user1")
    token = csrf(client, "/notes")
    assert client.get(f"/notes/{USER1_NOTE}").status_code == 200

    resp = client.post(f"/notes/{USER1_NOTE}/edit",
                       data={"title": "Edited", "body": "New body", "csrf_token": token})
    assert resp.status_code in REDIRECT
    assert "Edited" in client.get(f"/notes/{USER1_NOTE}").get_data(as_text=True)

    resp = client.post(f"/notes/{USER1_NOTE}/delete", data={"csrf_token": token})
    assert resp.status_code in REDIRECT
    assert client.get(f"/notes/{USER1_NOTE}").status_code == 404


def test_sr5_cross_user_access_is_403_and_changes_nothing(app):
    """user2 gets 403 viewing/editing/deleting user1's note, and the note is unchanged."""
    before = tuple(note_row(app, USER1_NOTE))

    user2 = logged_in(app, "user2")
    token = csrf(user2, "/notes")
    assert user2.get(f"/notes/{USER1_NOTE}").status_code == 403
    assert user2.post(f"/notes/{USER1_NOTE}/edit",
                      data={"title": "pwned", "body": "pwned", "csrf_token": token}).status_code == 403
    assert user2.post(f"/notes/{USER1_NOTE}/delete",
                      data={"csrf_token": token}).status_code == 403

    after = note_row(app, USER1_NOTE)
    assert after is not None
    assert tuple(after) == before


def test_sr5_list_shows_only_own_notes(client):
    """user2's /notes page lists none of user1's notes."""
    login(client, "user2")
    html = client.get("/notes").get_data(as_text=True)
    assert all(title in html for title in USER2_TITLES)
    assert not any(title in html for title in USER1_TITLES)


# SR-6 ---------------------------------------------------------------------
def test_sr6_admin_routes_by_role(app):
    """/admin: anonymous 401, user1 403 (also on admin POSTs), admin 200."""
    anon = app.test_client()
    assert anon.get("/admin").status_code == 401
    assert anon.post(f"/admin/notes/{USER2_NOTE}/delete").status_code == 401
    assert anon.post(f"/admin/users/{USER2_ID}/revoke-sessions").status_code == 401

    user1 = logged_in(app, "user1")
    token = csrf(user1, "/notes")  # a valid token for user1's own session
    assert user1.get("/admin").status_code == 403
    assert user1.get("/admin?role=admin", headers={"X-Role": "admin"}).status_code == 403
    assert user1.post(f"/admin/notes/{USER2_NOTE}/delete",
                      data={"csrf_token": token, "role": "admin"}).status_code == 403
    assert user1.post(f"/admin/users/{USER2_ID}/revoke-sessions",
                      data={"csrf_token": token}).status_code == 403
    assert note_row(app, USER2_NOTE) is not None

    admin = logged_in(app, "admin")
    assert admin.get("/admin").status_code == 200


def test_sr6_admin_can_revoke_sessions(app):
    """After admin revokes user1's sessions, user1's cookie gets 401."""
    user1 = logged_in(app, "user1")
    assert user1.get("/notes").status_code == 200

    admin = logged_in(app, "admin")
    resp = admin.post(f"/admin/users/{USER1_ID}/revoke-sessions",
                      data={"csrf_token": csrf(admin, "/admin")})
    assert resp.status_code in REDIRECT
    assert user1.get("/notes").status_code == 401
    assert admin.get("/admin").status_code == 200  # the admin stays logged in


# SR-7 ---------------------------------------------------------------------
def test_sr7_logout_destroys_server_session(client):
    """Copy the cookie, log out, replay it: 401."""
    login(client, "user1")
    stolen = sid(client)
    resp = client.post("/logout", data={"csrf_token": csrf(client, "/notes")})
    assert resp.status_code in REDIRECT
    assert f"{COOKIE_NAME}=;" in resp.headers["Set-Cookie"]  # cookie cleared
    use_sid(client, stolen)
    assert client.get("/notes").status_code == 401


# SR-8 ---------------------------------------------------------------------
def test_sr8_idle_timeout(tmp_path):
    """With IDLE_TIMEOUT_SECONDS=1, a session unused for 2 s gets 401."""
    app = create_app({"DATABASE": str(tmp_path / "idle.db"), "IDLE_TIMEOUT_SECONDS": 1})
    c = logged_in(app, "user1")
    assert c.get("/notes").status_code == 200
    time.sleep(2.1)
    assert c.get("/notes").status_code == 401


def test_sr8_absolute_timeout_despite_activity(tmp_path):
    """With ABSOLUTE_TIMEOUT_SECONDS=2, a session in constant use still expires."""
    app = create_app({
        "DATABASE": str(tmp_path / "abs.db"),
        "IDLE_TIMEOUT_SECONDS": 60,
        "ABSOLUTE_TIMEOUT_SECONDS": 2,
    })
    c = logged_in(app, "user1")
    for _ in range(3):
        assert c.get("/notes").status_code == 200
        time.sleep(0.5)
    time.sleep(1.6)
    assert c.get("/notes").status_code == 401


# Extra hardening ------------------------------------------------------------
def test_csrf_token_required_for_state_changes(client):
    """A POST without csrf_token returns 400 and changes nothing."""
    login(client, "user1")
    assert client.post(f"/notes/{USER1_NOTE}/delete").status_code == 400
    assert client.post(f"/notes/{USER1_NOTE}/delete",
                       data={"csrf_token": "wrong"}).status_code == 400
    assert client.get(f"/notes/{USER1_NOTE}").status_code == 200


def test_login_error_is_generic(client):
    """Wrong username and wrong password give the same 401 message."""
    token = csrf(client)
    bad_user = client.post("/login", data={"username": "nobody", "password": "x", "csrf_token": token})
    bad_pass = client.post("/login", data={"username": "user1", "password": "x", "csrf_token": token})
    assert bad_user.status_code == bad_pass.status_code == 401
    assert "Invalid username or password." in bad_user.get_data(as_text=True)
    assert "Invalid username or password." in bad_pass.get_data(as_text=True)
    assert sid(client) is not None and client.get("/notes").status_code == 401
