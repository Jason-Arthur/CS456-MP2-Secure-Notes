"""Server-side session management.

Owner: Authentication & Session Lifecycle
Implements SR-1, SR-2, SR-3, SR-7, SR-8 and the session check SR-4 relies on.

Do NOT use Flask's built-in `session` (a signed client-side cookie). All
session state lives in the `sessions` table; the browser only holds an
opaque random token in a cookie.
"""

COOKIE_NAME = "sid"


def _hash(token):
    """Return the SHA-256 hex digest of a session token (this is what gets stored)."""
    # TODO
    raise NotImplementedError


def new_session_token():
    """SR-1: return a new session token with at least 128 bits of entropy.

    Use the `secrets` module (a CSPRNG), never `random`.
    """
    # TODO
    raise NotImplementedError


def _purge_expired(db, now):
    """SR-8: delete every session past the idle or absolute timeout."""
    # TODO
    raise NotImplementedError


def create_session(user_id=None):
    """Insert a new session row (user_id None = anonymous) with a new CSRF token.

    Remember the raw token on `g` so save_session_cookie() can send it, and
    load the new session into g.session_row / g.user.
    """
    # TODO
    raise NotImplementedError


def destroy_current_session():
    """SR-7: delete the current session row and mark the cookie to be cleared.

    Afterwards g.session_row and g.user must be None.
    """
    # TODO
    raise NotImplementedError


def regenerate_session(user_id):
    """SR-2: on login, destroy the pre-login session and create a new one for user_id."""
    # TODO
    raise NotImplementedError


def revoke_user_sessions(user_id):
    """Delete every session belonging to user_id (used by the admin 'force logout')."""
    # TODO
    raise NotImplementedError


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
    # TODO
    raise NotImplementedError


def save_session_cookie(response):
    """after_request hook. SR-3: send or clear the `sid` cookie.

    Set HttpOnly=True, SameSite=Strict, path=/, and Secure from the
    SESSION_COOKIE_SECURE config value. Return the response.
    """
    # TODO
    raise NotImplementedError


def csrf_token():
    """Return the current session's CSRF token (templates put it in every form)."""
    # TODO
    raise NotImplementedError


def check_csrf():
    """On POST, abort(400) unless the form's csrf_token matches the session's.

    Compare with hmac.compare_digest.
    """
    # TODO
    raise NotImplementedError
