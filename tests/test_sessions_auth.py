"""Simple tests for the session, login/logout and decorator code.

Covers SR-1, SR-2, SR-3, SR-4, SR-6 (decorator), SR-7, SR-8 plus CSRF and the
generic login error. These tests do NOT depend on notes.py or admin.py: they
register two tiny throw-away routes that use login_required / admin_required.

Run with:  python -m pytest tests/test_sessions_auth.py -v
"""
import base64
import re
import time

import pytest  # type: ignore[import-not-found]

from app import create_app
from app.db import SEED_USERS
from app.decorators import admin_required, login_required

PASSWORDS = {name: password for name, password, _role in SEED_USERS}


def make_app(tmp_path, **config):
    app = create_app({"DATABASE": str(tmp_path / "test.db"), "TESTING": True, **config})
    app.ran = []  # records every time a protected view body actually runs

    @app.route("/_probe/user", methods=["GET", "POST"])
    @login_required
    def probe_user():
        app.ran.append("user")
        return "ok"

    @app.route("/_probe/admin", methods=["GET", "POST"])
    @admin_required
    def probe_admin():
        app.ran.append("admin")
        return "ok"

    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


def sid(client):
    cookie = client.get_cookie("sid")
    return cookie.value if cookie else None


def csrf(client):
    html = client.get("/login").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password=None):
    return client.post("/login", data={
        "csrf_token": csrf(client),
        "username": username,
        "password": PASSWORDS.get(username, "") if password is None else password,
    })


def logged_in(app, username):
    client = app.test_client()
    assert login(client, username).status_code == 303
    return client


# --- SR-4: login_required ----------------------------------------------------
def test_sr4_anonymous_and_fake_cookie_get_401(app):
    assert app.test_client().get("/_probe/user").status_code == 401
    fake = app.test_client()
    fake.set_cookie("sid", "never-issued")
    assert fake.get("/_probe/user").status_code == 401
    assert app.ran == []


def test_sr4_logged_in_user_gets_200(app):
    assert logged_in(app, "user1").get("/_probe/user").status_code == 200


def test_sr4_anonymous_post_is_401_not_400(app, client):
    assert client.post("/_probe/user").status_code == 401
    assert client.post("/_probe/user", data={"csrf_token": csrf(client)}).status_code == 401
    assert app.ran == []


# --- SR-6: admin_required ----------------------------------------------------
def test_sr6_admin_route_by_role(app):
    assert app.test_client().get("/_probe/admin").status_code == 401
    assert logged_in(app, "user1").get("/_probe/admin").status_code == 403
    assert logged_in(app, "admin").get("/_probe/admin").status_code == 200


def test_sr6_role_cannot_be_claimed_in_the_request(app):
    user1 = logged_in(app, "user1")
    resp = user1.get("/_probe/admin?role=admin", headers={"X-Role": "admin"})
    assert resp.status_code == 403
    resp = user1.post("/_probe/admin", data={"csrf_token": csrf(user1), "role": "admin"})
    assert resp.status_code == 403
    assert app.ran == []


def test_sr6_non_admin_post_is_403_even_without_csrf(app):
    assert logged_in(app, "user1").post("/_probe/admin").status_code == 403
    assert app.ran == []


# --- CSRF checked by the decorators -----------------------------------------
def test_csrf_required_on_post_when_logged_in(app):
    user1 = logged_in(app, "user1")
    assert user1.post("/_probe/user").status_code == 400
    assert user1.post("/_probe/user", data={"csrf_token": "wrong"}).status_code == 400
    assert app.ran == []
    assert user1.post("/_probe/user", data={"csrf_token": csrf(user1)}).status_code == 200


# --- SR-1 / SR-2 / SR-3: session creation and login ---------------------------
def test_sr1_session_ids_unique_and_at_least_32_bytes(app):
    ids = []
    for _ in range(200):
        c = app.test_client()
        c.get("/")
        ids.append(sid(c))
    assert len(set(ids)) == 200
    for token in ids:
        assert len(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))) >= 32


def test_sr2_login_changes_id_and_old_or_planted_id_is_dead(app, client):
    client.get("/login")
    before = sid(client)
    assert login(client, "user1").status_code == 303
    assert sid(client) != before
    old = app.test_client()
    old.set_cookie("sid", before)
    assert old.get("/_probe/user").status_code == 401

    planted = app.test_client()
    planted.set_cookie("sid", "attacker-chosen-id")
    assert login(planted, "user1").status_code == 303
    assert sid(planted) != "attacker-chosen-id"


def test_sr3_cookie_flags(client):
    for header in (client.get("/").headers["Set-Cookie"],
                   login(client, "user1").headers["Set-Cookie"]):
        assert "HttpOnly" in header and "SameSite=Strict" in header


# --- SR-7: logout ---------------------------------------------------------------
def test_sr7_logout_kills_session_and_clears_cookie(app):
    user1 = logged_in(app, "user1")
    stolen = sid(user1)
    resp = user1.post("/logout", data={"csrf_token": csrf(user1)})
    assert resp.status_code == 303 and "1970" in resp.headers["Set-Cookie"]
    attacker = app.test_client()
    attacker.set_cookie("sid", stolen)
    assert attacker.get("/_probe/user").status_code == 401


# --- SR-8: timeouts -----------------------------------------------------------
def test_sr8_idle_timeout(tmp_path):
    app = make_app(tmp_path, IDLE_TIMEOUT_SECONDS=1)
    user1 = logged_in(app, "user1")
    assert user1.get("/_probe/user").status_code == 200
    time.sleep(2.2)
    assert user1.get("/_probe/user").status_code == 401


def test_sr8_absolute_timeout_despite_activity(tmp_path):
    app = make_app(tmp_path, ABSOLUTE_TIMEOUT_SECONDS=2)
    user1 = logged_in(app, "user1")
    status, deadline = 200, time.time() + 6
    while status == 200 and time.time() < deadline:
        time.sleep(0.4)
        status = user1.get("/_probe/user").status_code
    assert status == 401


# --- login behaviour --------------------------------------------------------------
def test_login_error_is_generic_and_csrf_is_required(client):
    token = csrf(client)
    bad_user = client.post("/login", data={"csrf_token": token, "username": "nobody", "password": "x"})
    bad_pass = client.post("/login", data={"csrf_token": token, "username": "user1", "password": "x"})
    assert bad_user.status_code == bad_pass.status_code == 401
    assert bad_user.get_data() == bad_pass.get_data()
    assert b"Invalid username or password." in bad_user.get_data()
    no_csrf = client.post("/login", data={"username": "user1", "password": PASSWORDS["user1"]})
    assert no_csrf.status_code == 400