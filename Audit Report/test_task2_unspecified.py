"""
Task 2: Missed threats / unspecified breakers.
Each test asserts the SECURE behaviour. A FAIL means the weakness is present.
"""
import requests

from conftest import BASE, db_query, login, note_owned_by


# W1 - Cross-Site Request Forgery on state-changing routes
def test_w1_csrf_admin_delete_from_foreign_origin_rejected():
    """A forged cross-site POST (no token, foreign Origin/Referer) through a
    logged-in admin's browser must not delete a note."""
    nid, _ = note_owned_by("user2")
    admin, _ = login("admin")
    r = admin.post(f"{BASE}/admin/notes/{nid}/delete",
                   headers={"Origin": "https://evil.example",
                            "Referer": "https://evil.example/csrf.html"},
                   allow_redirects=False)
    still_there = db_query("SELECT COUNT(*) FROM notes WHERE id = ?", (nid,))[0][0]
    assert r.status_code in (400, 403) and still_there == 1, \
        f"forged request accepted ({r.status_code}); note deleted={not still_there}"


def test_w1_forms_carry_csrf_token():
    s, _ = login("user1")
    html = s.get(f"{BASE}/user_dashboard").text
    assert "csrf" in html.lower(), "no anti-CSRF token in forms"


# W2 - Session cookie attributes
def _set_cookie_header():
    r = requests.post(f"{BASE}/login", data={"username": "user1", "password": "password1"},
                      allow_redirects=False)
    return r.headers.get("Set-Cookie", "")


def test_w2_cookie_httponly():
    assert "httponly" in _set_cookie_header().lower()


def test_w2_cookie_samesite():
    assert "samesite" in _set_cookie_header().lower()


# W3 - Online password guessing (no rate limiting / lockout)
def test_w3_login_rate_limited():
    codes = []
    for i in range(30):
        r = requests.post(f"{BASE}/login", data={"username": "admin", "password": f"guess{i}"},
                          allow_redirects=False)
        codes.append(r.status_code)
    # After many failures, expect 429 / lockout, or the correct password refused.
    r = requests.post(f"{BASE}/login", data={"username": "admin", "password": "admin1"},
                      allow_redirects=False)
    assert 429 in codes or r.status_code != 302, \
        "30 wrong guesses then correct password logs straight in"


# W4 - No session expiry (idle/absolute timeout)
def test_w4_sessions_have_expiry():
    cols = [c[1] for c in db_query("PRAGMA table_info(sessions)")]
    assert any(k in " ".join(cols).lower() for k in ("expire", "created", "last")), \
        f"sessions table has no timing columns: {cols}"


# W5 - Logout does not revoke the user's other sessions
def test_w5_logout_revokes_all_user_sessions():
    a, _ = login("user1")
    b, _ = login("user1")          # second browser / shared computer
    a.post(f"{BASE}/logout", allow_redirects=False)
    r = b.get(f"{BASE}/user_dashboard", allow_redirects=False)
    assert r.status_code in (401, 302), "other session of the same user still valid"


# W6 - Plaintext password storage (gray-box)
def test_w6_passwords_not_stored_in_plaintext():
    rows = dict(db_query("SELECT username, password FROM users"))
    assert rows.get("user1") != "password1", "passwords stored in plaintext"


# W7 - Note-ID enumeration via 403 vs 404
def test_w7_no_existence_oracle():
    nid, _ = note_owned_by("user2")
    s, _ = login("user1")
    existing = s.get(f"{BASE}/notes/{nid}", allow_redirects=False).status_code
    missing = s.get(f"{BASE}/notes/999999", allow_redirects=False).status_code
    assert existing == missing, f"existing={existing} vs missing={missing} reveals note IDs"
