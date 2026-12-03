"""Standard-user features: each user may only touch their own notes.

Owner: Authorization & Features
Implements SR-5 (ownership checks).
"""
from flask import Blueprint

from .decorators import login_required

bp = Blueprint("notes", __name__)


def get_owned_note(note_id):
    """SR-5: load a note, abort(404) if it doesn't exist, abort(403) if its
    owner_id isn't g.user's id. Nothing in the request may decide the owner."""
    # TODO
    raise NotImplementedError


def _clean(field, max_len):
    """Return a stripped form field; abort(400) if it is empty or longer than max_len."""
    # TODO
    raise NotImplementedError


@bp.route("/notes", methods=["GET"])
@login_required
def list_notes():
    """Render notes.html with ONLY the logged-in user's notes."""
    # TODO
    raise NotImplementedError


@bp.route("/notes", methods=["POST"])
@login_required
def create_note():
    """Create a note owned by g.user (title ≤ 200 chars, body ≤ 5000), redirect to it."""
    # TODO
    raise NotImplementedError


@bp.route("/notes/<int:note_id>", methods=["GET"])
@login_required
def view_note(note_id):
    """Render note.html for a note the user owns (use get_owned_note)."""
    # TODO
    raise NotImplementedError


@bp.route("/notes/<int:note_id>/edit", methods=["POST"])
@login_required
def edit_note(note_id):
    """Update title/body of a note the user owns, redirect back to it."""
    # TODO
    raise NotImplementedError


@bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    """Delete a note the user owns, redirect to the notes list."""
    # TODO
    raise NotImplementedError


@bp.route("/api/me", methods=["GET"])
@login_required
def me():
    """Return the logged-in user's id, username and role as JSON (handy for testing)."""
    # TODO
    raise NotImplementedError
