"""Login and logout.

Owner: Authentication & Session Lifecycle
Implements SR-2 (new session at login) and SR-7 (logout destroys the session).
"""
from flask import Blueprint

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    """GET: show login.html. POST: check the username and password.

    - Check the CSRF token first.
    - Verify with werkzeug.security.check_password_hash.
    - On failure: re-render login.html with the SAME error for an unknown
      username and a wrong password ("Invalid username or password."), status 401.
      Hash a dummy password when the username is unknown so timing is similar.
    - On success: regenerate_session(user_id) (SR-2), then redirect to the notes list.
    """
    # TODO
    raise NotImplementedError


@bp.route("/logout", methods=["POST"])
def logout():
    """Check the CSRF token, destroy_current_session() (SR-7), redirect to '/'."""
    # TODO
    raise NotImplementedError
