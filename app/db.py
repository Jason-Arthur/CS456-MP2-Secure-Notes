"""SQLite access, schema and seed data.

Owner: Authentication & Session Lifecycle
"""
import sqlite3

from flask import current_app, g

# TODO: write the CREATE TABLE IF NOT EXISTS statements for the shared contract:
#   users    (id, username UNIQUE, password_hash, role CHECK IN ('user', 'admin'))
#   notes    (id, owner_id -> users.id, title, body, created_at)
#   sessions (id_hash PRIMARY KEY, user_id -> users.id or NULL for anonymous,
#             csrf_token, created_at, last_seen)
# Store a HASH of the session token, never the raw token.
SCHEMA = """
"""

# TODO: pick passwords for the three seed accounts and add them to the README.
SEED_USERS = [
    ("user1", "TODO", "user"),
    ("user2", "TODO", "user"),
    ("admin", "TODO", "admin"),
]

# TODO: a few sample notes per standard user, as (owner_username, title, body),
# so the other team has something to try to steal in Part 2.
SEED_NOTES = []


def get_db():
    """Return this request's SQLite connection, opening it on first use.

    Store it on `g` so each request reuses one connection. Use
    sqlite3.Row as the row factory and turn on foreign keys.
    """
    # TODO
    raise NotImplementedError


def close_db(_exc=None):
    """Close the request's connection, if one was opened (teardown hook)."""
    # TODO
    raise NotImplementedError


def init_db(path, reset=False):
    """Create the schema and seed the accounts and notes.

    Must be safe to call on every start: only seed when the users table is
    empty. With reset=True, delete the database file first. Hash passwords
    with werkzeug.security.generate_password_hash, never store plain text.
    Create the database's folder if it does not exist.
    """
    # TODO
    raise NotImplementedError
