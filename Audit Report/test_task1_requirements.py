"""
Task 1: Requirement Verification.
Each test follows the "How to test" column of the defending team's
MP2.1_Specifications.pdf. PASS = the requirement holds.
"""
import math
import string

import requests

from conftest import BASE, db_query, login, note_owned_by


# ---------------- SR-1: new CSPRNG session id at login ----------------
def test_sr1_session_id_changes_at_login():
    planted = "attacker-planted-session-id"
    r = requests.post(f"{BASE}/login", data={"username": "user1", "password": "password1"},
                      cookies={"sid": planted}, allow_redirects=False)
    assert r.status_code == 302
    new_sid = r.cookies.get("sid")
    assert new_sid and new_sid != planted


def test_sr1_session_id_entropy_at_least_128_bits():
    # Sample many IDs; token_urlsafe -> base64url alphabet (6 bits/char).
    ids = set()
    for _ in range(20):
        s, _ = login("user1")
        ids.add(s.cookies.get("sid"))
    assert len(ids) == 20, "session ids repeated"
    alphabet = set(string.ascii_letters + string.digits + "-_")
    for sid in ids:
        assert set(sid) <= alphabet
        assert len(sid) * math.log2(64) >= 128, f"only {len(sid)*6} bits"


def test_sr1_replayed_prelogin_cookie_is_rejected():
    requests.post(f"{BASE}/login", data={"username": "user1", "password": "password1"},
                  cookies={"sid": "attacker-planted-session-id"}, allow_redirects=False)
    r = requests.get(f"{BASE}/user_dashboard",
                     cookies={"sid": "attacker-planted-session-id"},
                     allow_redirects=False)
    assert r.status_code in (401, 302)
    assert "private note" not in r.text


def test_sr1_fixation_with_valid_attacker_session():
    # Attacker logs in, plants their *valid* sid in the victim's browser.
    attacker, _ = login("user2")
    planted = attacker.cookies.get("sid")
    r = requests.post(f"{BASE}/login", data={"username": "user1", "password": "password1"},
                      cookies={"sid": planted}, allow_redirects=False)
    assert r.status_code == 302 and r.cookies.get("sid") != planted
    r = requests.get(f"{BASE}/user_dashboard", cookies={"sid": planted},
                     allow_redirects=False)
    assert r.status_code in (401, 302), "planted id still usable after victim login"


# ---------------- SR-2: logout destroys server-side session ----------------
def test_sr2_logout_invalidates_session():
    s, _ = login("user1")
    sid = s.cookies.get("sid")
    assert s.get(f"{BASE}/user_dashboard").status_code == 200
    s.post(f"{BASE}/logout", allow_redirects=False)
    r = requests.get(f"{BASE}/user_dashboard", cookies={"sid": sid},
                     allow_redirects=False)
    assert r.status_code in (401, 302)
    assert "private note" not in r.text
    assert db_query("SELECT COUNT(*) FROM sessions WHERE sid = ?", (sid,))[0][0] == 0


# ---------------- SR-3: horizontal access control ----------------
def test_sr3_cannot_view_other_users_note():
    nid, marker = note_owned_by("user2")
    s, _ = login("user1")
    r = s.get(f"{BASE}/notes/{nid}", allow_redirects=False)
    assert r.status_code == 403
    assert marker not in r.text


def test_sr3_cannot_update_other_users_note():
    nid, marker = note_owned_by("user2")
    s, _ = login("user1")
    r = s.post(f"{BASE}/notes/{nid}/update", data={"content": "tampered"},
               allow_redirects=False)
    assert r.status_code == 403
    assert db_query("SELECT content FROM notes WHERE id = ?", (nid,))[0][0] == marker


def test_sr3_cannot_delete_other_users_note():
    nid, _ = note_owned_by("user2")
    s, _ = login("user1")
    r = s.post(f"{BASE}/notes/{nid}/delete", allow_redirects=False)
    assert r.status_code == 403
    assert db_query("SELECT COUNT(*) FROM notes WHERE id = ?", (nid,))[0][0] == 1


def test_sr3_owner_id_tampering_in_body_ignored():
    # Client-supplied owner fields must be ignored (QAS 2).
    s, _ = login("user1")
    s.post(f"{BASE}/notes", data={"content": "spoof-owner", "owner_id": "2",
                                  "user_id": "2"}, allow_redirects=False)
    rows = db_query("SELECT owner_id FROM notes WHERE content = 'spoof-owner'")
    assert rows and all(r[0] == 1 for r in rows)


# ---------------- SR-4: vertical access control ----------------
ADMIN_ENDPOINTS = [("GET", "/admin_dashboard"), ("POST", "/admin/notes/{nid}/delete")]


def test_sr4_anonymous_gets_401():
    nid, _ = note_owned_by("user2")
    for method, path in ADMIN_ENDPOINTS:
        r = requests.request(method, BASE + path.format(nid=nid), allow_redirects=False)
        assert r.status_code == 401, f"{method} {path} -> {r.status_code}"
    assert db_query("SELECT COUNT(*) FROM notes WHERE id = ?", (nid,))[0][0] == 1


def test_sr4_standard_user_gets_403():
    nid, _ = note_owned_by("user2")
    s, _ = login("user1")
    for method, path in ADMIN_ENDPOINTS:
        r = s.request(method, BASE + path.format(nid=nid), allow_redirects=False)
        assert r.status_code == 403, f"{method} {path} -> {r.status_code}"
    assert db_query("SELECT COUNT(*) FROM notes WHERE id = ?", (nid,))[0][0] == 1


def test_sr4_admin_allowed():
    nid, _ = note_owned_by("user2")
    s, _ = login("admin")
    assert s.get(f"{BASE}/admin_dashboard", allow_redirects=False).status_code == 200
    r = s.post(f"{BASE}/admin/notes/{nid}/delete", allow_redirects=False)
    assert r.status_code == 302
    assert db_query("SELECT COUNT(*) FROM notes WHERE id = ?", (nid,))[0][0] == 0
