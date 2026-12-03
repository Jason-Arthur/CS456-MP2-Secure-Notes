"""Administrator-only operations.

Owner: Authorization & Features
Implements SR-6 (admin role required).
"""
from flask import Blueprint

from .decorators import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("", methods=["GET"])
@admin_required
def dashboard():
    """Render admin.html with every user (id, username, role, note count,
    active session count) and every note (id, title, owner)."""
    # TODO
    raise NotImplementedError


@bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@admin_required
def delete_any_note(note_id):
    """Delete any user's note (404 if it doesn't exist), redirect to the dashboard."""
    # TODO
    raise NotImplementedError


@bp.route("/users/<int:user_id>/revoke-sessions", methods=["POST"])
@admin_required
def revoke_sessions(user_id):
    """Force-logout a user: sessions.revoke_user_sessions(user_id) (404 if no
    such user), redirect to the dashboard."""
    # TODO
    raise NotImplementedError
