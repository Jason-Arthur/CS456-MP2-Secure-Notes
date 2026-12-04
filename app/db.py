"""SQLite access, schema and seed data.

Owner: Authentication & Session Lifecycle
"""
import sqlite3
import os
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash

from flask import current_app, g


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin'))
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE
);
"""

SEED_USERS = [
    ("user1", "User1-Notes-Dev!26", "user"),
    ("user2", "User2-Notes-Dev!26", "user"),
    ("admin", "Admin-Notes-Dev!26", "admin"),
]

SEED_NOTES = [
    (
        "user1",
        "Project Planning",
        "Remember to review the project requirements "
        "before beginning implementation."
    ),
    (
        "user1",
        "Research Notes",
        "Compare the available approaches and document "
        "their advantages and disadvantages."
    ),
    (
        "user2",
        "Meeting Preparation",
        "Prepare questions about the authentication "
        "and session management requirements."
    ),
    (
        "user2",
        "Development Checklist",
        "Review the implementation, run the tests, "
        "and document any outstanding issues."
    ),
]


def get_db():
    """Return this request's SQLite connection, opening it on first use.

    Store it on `g` so each request reuses one connection. Use
    sqlite3.Row as the row factory and turn on foreign keys.
    """
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(_exc=None):
    """Close the request's connection, if one was opened (teardown hook)."""
    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db(path, reset=False):
    """Create the schema and seed the accounts and notes."""

    # 1. Create the database directory if necessary.
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    # 2. Delete the existing database if reset is True.
    if reset and os.path.exists(path):
        os.remove(path)

    # 3. Connect to the database.
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row

    try:
        # Enable foreign-key enforcement.
        db.execute("PRAGMA foreign_keys = ON")

        # Create the tables.
        db.executescript(SCHEMA)

        # 4. Check whether the users table is empty.
        user_count = db.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if user_count == 0:

            # Insert the seed users with hashed passwords.
            users = [
                (username, generate_password_hash(password), role)
                for username, password, role in SEED_USERS
            ]

            db.executemany(
                """
                INSERT INTO users (username, password_hash, role)
                VALUES (?, ?, ?)
                """,
                users
            )

            # Retrieve the database IDs associated with usernames.
            user_ids = {
                row["username"]: row["id"]
                for row in db.execute(
                    "SELECT id, username FROM users"
                )
            }

            # Generate a timestamp for the sample notes.
            timestamp = datetime.now(timezone.utc).isoformat()

            # Associate each sample note with its owner's database ID.
            notes = [
                (user_ids[owner], title, body, timestamp)
                for owner, title, body in SEED_NOTES
            ]

            db.executemany(
                """
                INSERT INTO notes (owner_id, title, body, created_at)
                VALUES (?, ?, ?, ?)
                """,
                notes
            )

        # Save the database changes.
        db.commit()

    finally:
        # Always close the connection.
        db.close()
