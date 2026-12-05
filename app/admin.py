"""Administrator-only operations.

Owner: Authorization & Features
Implements SR-6 (admin role required).

Every route here uses @admin_required, which returns 401 for anonymous
visitors and 403 for any user whose role (looked up server-side from the
users table, never from the request) is not 'admin'. It also checks the
CSRF token on POSTs.
"""
from flask import Blueprint, abort, g, redirect, render_template, url_for

from .db import get_db
from .decorators import admin_required
from .sessions import revoke_user_sessions

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("", methods=["GET"])
@admin_required
def dashboard():
    """Render admin.html with every user (id, username, role, note count,
    active session count) and every note (id, title, owner)."""
    db = get_db()

    # Expired sessions were already purged by sessions.load_session() at the
    # start of this request, so every remaining row is an active session.
    users = db.execute(
        """
        SELECT u.id, u.username, u.role,
               (SELECT COUNT(*) FROM notes    n WHERE n.owner_id = u.id) AS note_count,
               (SELECT COUNT(*) FROM sessions s WHERE s.user_id  = u.id) AS active_sessions
        FROM users u
        ORDER BY u.id
        """
    ).fetchall()

    notes = db.execute(
        """
        SELECT n.id, n.title, u.username AS owner
        FROM notes n
        JOIN users u ON u.id = n.owner_id
        ORDER BY n.id
        """
    ).fetchall()

    return render_template("admin.html", users=users, notes=notes)


@bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@admin_required
def delete_any_note(note_id):
    """Delete any user's note (404 if it doesn't exist), redirect to the dashboard."""
    db = get_db()
    if db.execute("SELECT 1 FROM notes WHERE id = ?", (note_id,)).fetchone() is None:
        abort(404)
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return redirect(url_for("admin.dashboard"))


@bp.route("/users/<int:user_id>/revoke-sessions", methods=["POST"])
@admin_required
def revoke_sessions(user_id):
    """Force-logout a user: sessions.revoke_user_sessions(user_id) (404 if no
    such user), redirect to the dashboard."""
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone() is None:
        abort(404)

    revoked_self = user_id == g.user["id"]
    revoke_user_sessions(user_id)

    # An admin who revokes their own sessions is now logged out, so the
    # dashboard would only return 401: send them to the home page instead.
    if revoked_self:
        return redirect(url_for("index"))
    return redirect(url_for("admin.dashboard"))
