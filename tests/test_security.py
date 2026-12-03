"""Automated checks for security requirements SR-1 .. SR-8.

Owner: Platform, Integration & Testing
Run with:  python -m pytest -v

Each test below says what it must prove (see the "Test" column in
docs/SPECIFICATION.md). Replace each pytest.skip with the real test.
Use Flask's test client: app.test_client(), client.get_cookie("sid"),
client.set_cookie("sid", value).
"""
import pytest

# Seeded note IDs: decide these with Authentication & Session Lifecycle
# (e.g. user1 owns 1 and 2, user2 owns 3 and 4).


@pytest.fixture
def app(tmp_path):
    """TODO: return create_app({"DATABASE": str(tmp_path / "test.db")})."""
    pytest.skip("TODO")


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username):
    """TODO: GET /login to obtain the csrf_token, then POST the credentials."""
    raise NotImplementedError


# SR-1 ---------------------------------------------------------------------
def test_sr1_session_ids_are_high_entropy_and_unique(app):
    """Collect 200 session IDs from fresh clients: no duplicates, each ≥ 32 random bytes."""
    pytest.skip("TODO")


# SR-2 ---------------------------------------------------------------------
def test_sr2_login_issues_new_id_and_kills_old_one(client):
    """Cookie before login != cookie after login; the old one now gets 401 on /notes."""
    pytest.skip("TODO")


def test_sr2_attacker_planted_id_is_never_adopted(client):
    """Set sid to an attacker-chosen value, log in: the server issues a different ID."""
    pytest.skip("TODO")


# SR-3 ---------------------------------------------------------------------
def test_sr3_cookie_flags(client):
    """Set-Cookie header contains HttpOnly and SameSite=Strict."""
    pytest.skip("TODO")


def test_sr3_session_id_not_in_urls(client):
    """The session token never appears in page bodies or Location headers."""
    pytest.skip("TODO")


# SR-4 ---------------------------------------------------------------------
def test_sr4_no_cookie_is_401(app):
    """Every protected GET route returns 401 without a cookie."""
    pytest.skip("TODO")


def test_sr4_random_cookie_is_401(client):
    """Every protected GET route returns 401 with a made-up cookie."""
    pytest.skip("TODO")


# SR-5 ---------------------------------------------------------------------
def test_sr5_owner_can_view_edit_delete(client):
    """user1 can view, edit and delete their own note."""
    pytest.skip("TODO")


def test_sr5_cross_user_access_is_403_and_changes_nothing(app):
    """user2 gets 403 viewing/editing/deleting user1's note, and the note is unchanged."""
    pytest.skip("TODO")


def test_sr5_list_shows_only_own_notes(client):
    """user2's /notes page lists none of user1's notes."""
    pytest.skip("TODO")


# SR-6 ---------------------------------------------------------------------
def test_sr6_admin_routes_by_role(app):
    """/admin: anonymous 401, user1 403 (also on admin POSTs), admin 200."""
    pytest.skip("TODO")


def test_sr6_admin_can_revoke_sessions(app):
    """After admin revokes user1's sessions, user1's cookie gets 401."""
    pytest.skip("TODO")


# SR-7 ---------------------------------------------------------------------
def test_sr7_logout_destroys_server_session(client):
    """Copy the cookie, log out, replay it: 401."""
    pytest.skip("TODO")


# SR-8 ---------------------------------------------------------------------
def test_sr8_idle_timeout(tmp_path):
    """With IDLE_TIMEOUT_SECONDS=1, a session unused for 2 s gets 401."""
    pytest.skip("TODO")


def test_sr8_absolute_timeout_despite_activity(tmp_path):
    """With ABSOLUTE_TIMEOUT_SECONDS=2, a session in constant use still expires."""
    pytest.skip("TODO")


# Extra hardening ------------------------------------------------------------
def test_csrf_token_required_for_state_changes(client):
    """A POST without csrf_token returns 400 and changes nothing."""
    pytest.skip("TODO")


def test_login_error_is_generic(client):
    """Wrong username and wrong password give the same 401 message."""
    pytest.skip("TODO")
