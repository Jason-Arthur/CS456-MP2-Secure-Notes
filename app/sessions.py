"""Server-side session management.

Owner: Authentication & Session Lifecycle
Implements SR-1, SR-2, SR-3, SR-7, SR-8 and the session check SR-4 relies on.

Do NOT use Flask's built-in `session` (a signed client-side cookie). All
session state lives in the `sessions` table; the browser only holds an
opaque random token in a cookie.

Design notes
------------
* The browser holds a random token; the database stores only its SHA-256
  hash (`sessions.id_hash`). A leaked database therefore cannot be replayed
  as live cookies.
* Every visitor gets a session row. Anonymous visitors have user_id NULL;
  login swaps it for a brand-new authenticated session (SR-2).
* Per-request state lives on `g`:
    g.session_row  - the sessions row (sqlite3.Row) or None
    g.user         - users row (id, username, role) or None
    g.new_token    - raw token to send in Set-Cookie (set only when issued)
    g.clear_cookie - True when the cookie must be deleted
* Timestamps are integer Unix seconds (see the schema in db.py).
"""
import hashlib
import hmac
import secrets
import time

from flask import abort, current_app, g, request

from .db import get_db

COOKIE_NAME = "sid"


def _hash(token):
    """Return the SHA-256 hex digest of a session token (this is what gets stored)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session_token():
    """SR-1: return a new session token with at least 128 bits of entropy.

    Use the `secrets` module (a CSPRNG), never `random`.
    """
    # 32 random bytes = 256 bits, URL-safe base64 encoded (43 characters).
    return secrets.token_urlsafe(32)


def _now():
    return int(time.time())


def _lookup_user(db, user_id):
    """Return the (id, username, role) row for user_id, or None."""
    if user_id is None:
        return None
    return db.execute(
        "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def _reset_request_state():
    g.session_row = None
    g.user = None
    g.new_token = None
    g.clear_cookie = False


def _purge_expired(db, now):
    """SR-8: delete every session past the idle or absolute timeout."""
    idle = current_app.config["IDLE_TIMEOUT_SECONDS"]
    absolute = current_app.config["ABSOLUTE_TIMEOUT_SECONDS"]
    db.execute(
        "DELETE FROM sessions WHERE (? - last_seen) > ? OR (? - created_at) > ?",
        (now, idle, now, absolute),
    )
    db.commit()


def create_session(user_id=None):
    """Insert a new session row (user_id None = anonymous) with a new CSRF token.

    Remember the raw token on `g` so save_session_cookie() can send it, and
    load the new session into g.session_row / g.user.
    """
    db = get_db()
    token = new_session_token()
    now = _now()
    db.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen) "
        "VALUES (?, ?, ?, ?, ?)",
        (_hash(token), user_id, secrets.token_urlsafe(32), now, now),
    )
    db.commit()

    g.session_row = db.execute(
        "SELECT * FROM sessions WHERE id_hash = ?", (_hash(token),)
    ).fetchone()
    g.user = _lookup_user(db, user_id)
    g.new_token = token
    g.clear_cookie = False


def destroy_current_session():
    """SR-7: delete the current session row and mark the cookie to be cleared.

    Afterwards g.session_row and g.user must be None.
    """
    row = g.get("session_row")
    if row is not None:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE id_hash = ?", (row["id_hash"],))
        db.commit()
    g.session_row = None
    g.user = None
    g.new_token = None
    g.clear_cookie = True


def regenerate_session(user_id):
    """SR-2: on login, destroy the pre-login session and create a new one for user_id."""
    destroy_current_session()
    create_session(user_id)  # also cancels the cookie-clear flag


def revoke_user_sessions(user_id):
    """Delete every session belonging to user_id (used by the admin 'force logout')."""
    db = get_db()
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    db.commit()

    # If the caller revoked their own sessions, their current row is gone too.
    row = g.get("session_row")
    if row is not None and row["user_id"] == user_id:
        g.session_row = None
        g.user = None
        g.new_token = None
        g.clear_cookie = True


def load_session():
    """before_request hook. SR-4 / SR-8: validate the cookie against the store.

    - No cookie: create an anonymous session.
    - Unknown token: never adopt it (this defeats session fixation); clear the
      cookie and create a fresh anonymous session.
    - Expired (idle > IDLE_TIMEOUT_SECONDS or age > ABSOLUTE_TIMEOUT_SECONDS):
      delete it and treat the visitor as anonymous.
    - Valid: update last_seen and set g.user = (id, username, role) looked up
      from the users table, or None for an anonymous session.
    """
    _reset_request_state()

    # Static assets don't need (or get) a session; avoids a new anonymous
    # row for every stylesheet request.
    if request.endpoint == "static":
        return

    db = get_db()
    now = _now()

    # SR-8: expired sessions are deleted here, so an expired token looks
    # exactly like an unknown one below.
    _purge_expired(db, now)

    token = request.cookies.get(COOKIE_NAME)
    row = None
    if token:
        row = db.execute(
            "SELECT * FROM sessions WHERE id_hash = ?", (_hash(token),)
        ).fetchone()

    if row is None:
        # No cookie, unknown token (possible fixation attempt) or expired:
        # never adopt the supplied value; issue a fresh anonymous session.
        # Setting the new cookie overwrites whatever the browser sent.
        create_session(None)
        return

    user = None
    if row["user_id"] is not None:
        user = _lookup_user(db, row["user_id"])
        if user is None:
            # Session points at a user that no longer exists: discard it.
            db.execute("DELETE FROM sessions WHERE id_hash = ?", (row["id_hash"],))
            db.commit()
            create_session(None)
            return

    db.execute(
        "UPDATE sessions SET last_seen = ? WHERE id_hash = ?",
        (now, row["id_hash"]),
    )
    db.commit()

    g.session_row = db.execute(
        "SELECT * FROM sessions WHERE id_hash = ?", (row["id_hash"],)
    ).fetchone()
    g.user = user


def save_session_cookie(response):
    """after_request hook. SR-3: send or clear the `sid` cookie.

    Set HttpOnly=True, SameSite=Strict, path=/, and Secure from the
    SESSION_COOKIE_SECURE config value. Return the response.
    """
    secure = bool(current_app.config.get("SESSION_COOKIE_SECURE", False))

    if g.get("clear_cookie"):
        response.delete_cookie(
            COOKIE_NAME,
            path="/",
            secure=secure,
            httponly=True,
            samesite="Strict",
        )
    elif g.get("new_token"):
        # No max_age/expires: a browser-session cookie. The server enforces
        # the real lifetime (SR-8). The token is only ever in this header,
        # never in a URL or page body (SR-3).
        response.set_cookie(
            COOKIE_NAME,
            g.new_token,
            httponly=True,
            samesite="Strict",
            secure=secure,
            path="/",
        )
    return response


def csrf_token():
    """Return the current session's CSRF token (templates put it in every form)."""
    row = g.get("session_row")
    return row["csrf_token"] if row is not None else ""


def check_csrf():
    """On POST, abort(400) unless the form's csrf_token matches the session's.

    Compare with hmac.compare_digest.
    """
    if request.method != "POST":
        return
    expected = csrf_token()
    supplied = request.form.get("csrf_token", "")
    # An empty expected token (no session) must never validate.
    if not expected or not supplied or not hmac.compare_digest(
        expected.encode("utf-8"), supplied.encode("utf-8")
    ):
        abort(400, description="Invalid or missing CSRF token.")
