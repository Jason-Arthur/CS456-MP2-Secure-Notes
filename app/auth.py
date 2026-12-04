"""Login and logout.

Owner: Authentication & Session Lifecycle
Implements SR-2 (new session at login) and SR-7 (logout destroys the session).
"""
from flask import Blueprint, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .sessions import check_csrf, destroy_current_session, regenerate_session

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Invalid username or password."

# Verified against when the username is unknown, so a failed login costs about
# the same time whether or not the account exists (avoids user enumeration
# through response timing).
_DUMMY_HASH = generate_password_hash("not-a-real-password")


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
    if request.method == "GET":
        return render_template("login.html")

    check_csrf()

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    user = get_db().execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()

    # Always run exactly one hash verification, whether or not the user exists.
    stored_hash = user["password_hash"] if user is not None else _DUMMY_HASH
    password_ok = check_password_hash(stored_hash, password)

    if user is None or not password_ok:
        return render_template("login.html", error=GENERIC_ERROR), 401

    # SR-2: discard the pre-login session and issue a brand-new ID.
    regenerate_session(user["id"])
    return redirect(url_for("notes.list_notes"), code=303)


@bp.route("/logout", methods=["POST"])
def logout():
    """Check the CSRF token, destroy_current_session() (SR-7), redirect to '/'."""
    check_csrf()
    destroy_current_session()
    return redirect(url_for("index"), code=303)