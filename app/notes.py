"""Standard-user features: each user may only touch their own notes.

Owner: Authorization & Features
Implements SR-5 (ownership checks).
"""
from datetime import datetime, timezone

from flask import (
    Blueprint,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from .db import get_db
from .decorators import login_required

bp = Blueprint("notes", __name__)


def get_owned_note(note_id):
    """SR-5: load a note, abort(404) if it doesn't exist, abort(403) if its
    owner_id isn't g.user's id. Nothing in the request may decide the owner."""

    db = get_db()

    note = db.execute(
        """
        SELECT id, owner_id, title, body, created_at
        FROM notes
        WHERE id = ?
        """,
        (note_id,)
    ).fetchone()

    if note is None:
        abort(404)

    if note["owner_id"] != g.user["id"]:
        abort(403)

    return note


def _clean(field, max_len):
    """Return a stripped form field; abort(400) if it is empty or longer than max_len."""

    value = (field or "").strip()

    if not value or len(value) > max_len:
        abort(400)

    return value


@bp.route("/notes", methods=["GET"])
@login_required
def list_notes():
    """Render notes.html with ONLY the logged-in user's notes."""

    db = get_db()

    notes = db.execute(
        """
        SELECT id, title, body, created_at
        FROM notes
        WHERE owner_id = ?
        ORDER BY created_at DESC
        """,
        (g.user["id"],)
    ).fetchall()

    return render_template("notes.html", notes=notes)


@bp.route("/notes", methods=["POST"])
@login_required
def create_note():
    """Create a note owned by g.user (title ≤ 200 chars, body ≤ 5000), redirect to it."""

    # Retrieve and validate the submitted fields.
    title = _clean(request.form.get("title"), 200)
    body = _clean(request.form.get("body"), 5000)

    # Generate a UTC timestamp.
    created_at = datetime.now(timezone.utc).isoformat()

    db = get_db()

    cursor = db.execute(
        """
        INSERT INTO notes (owner_id, title, body, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (g.user["id"], title, body, created_at)
    )

    db.commit()

    # Retrieve the ID of the newly created note.
    note_id = cursor.lastrowid

    return redirect(url_for("notes.view_note", note_id=note_id))


@bp.route("/notes/<int:note_id>", methods=["GET"])
@login_required
def view_note(note_id):
    """Render note.html for a note the user owns (use get_owned_note)."""
    note = get_owned_note(note_id)

    return render_template("note.html", note=note)
    raise NotImplementedError


@bp.route("/notes/<int:note_id>/edit", methods=["POST"])
@login_required
def edit_note(note_id):
    """Update title/body of a note the user owns, redirect back to it."""
    # Verify ownership before modifying the note.
    get_owned_note(note_id)

    # Retrieve and validate the submitted fields.
    title = _clean(request.form.get("title"), 200)
    body = _clean(request.form.get("body"), 5000)

    db = get_db()

    db.execute(
        """
        UPDATE notes
        SET title = ?, body = ?
        WHERE id = ? AND owner_id = ?
        """,
        (title, body, note_id, g.user["id"])
    )

    db.commit()

    return redirect(url_for("notes.view_note", note_id=note_id))


@bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    """Delete a note the user owns, redirect to the notes list."""
    # Verify ownership before deleting the note.
    get_owned_note(note_id)

    db = get_db()

    db.execute(
        """
        DELETE FROM notes
        WHERE id = ? AND owner_id = ?
        """,
        (note_id, g.user["id"])
    )

    db.commit()

    return redirect(url_for("notes.list_notes"))


@bp.route("/api/me", methods=["GET"])
@login_required
def me():
    """Return the logged-in user's id, username and role as JSON (handy for testing)."""
    return jsonify(
        {
            "id": g.user["id"],
            "username": g.user["username"],
            "role": g.user["role"],
        }
    )
    raise NotImplementedError
