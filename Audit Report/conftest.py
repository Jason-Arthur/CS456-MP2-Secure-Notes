import os
import sqlite3

import pytest
import requests

BASE = os.environ.get("TARGET_URL", "http://localhost:8000")
# Gray-box: path to the target's SQLite file, used only to confirm DB state
# (the spec's own "How to test" column asks for this).
DB_PATH = os.environ.get("TARGET_DB", "app.db")

USERS = {
    "user1": "password1",
    "user2": "password2",
    "admin": "admin1",
}


def login(username, session=None):
    s = session or requests.Session()
    r = s.post(f"{BASE}/login",
               data={"username": username, "password": USERS[username]},
               allow_redirects=False)
    assert r.status_code == 302, f"login as {username} failed: {r.status_code}"
    return s, r


def db_query(sql, params=()):
    con = sqlite3.connect(DB_PATH)
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def note_owned_by(username):
    """Create a fresh note for `username` and return its id."""
    s, _ = login(username)
    marker = f"probe-note-{username}-{os.urandom(4).hex()}"
    s.post(f"{BASE}/notes", data={"content": marker}, allow_redirects=False)
    row = db_query("SELECT id FROM notes WHERE content = ?", (marker,))
    assert row, "could not create probe note"
    return row[0][0], marker


@pytest.fixture
def base():
    return BASE
