# SecureNotes – CS456 Mini Project 2, Part 1

A small private-notes web app that demonstrates the **Secure Session Management** tactic. Server-side sessions link authentication (login) to authorization (who may read, change or delete which notes).

- **URL:** http://localhost:8000
- **Spec document:** [docs/SPECIFICATION.md](docs/SPECIFICATION.md)
- **Team:** Secure Notes – Jason Arthur, Kjell Falk, Soumyabrata Ghosh, Myla Vencill

## Test accounts

| Username | Password | Role |
|---|---|---|
| user1 | User1-Notes-Dev!26 | standard user |
| user2 | User2-Notes-Dev!26 | standard user |
| admin | Admin-Notes-Dev!26 | administrator |

Anyone who has not logged in is an anonymous visitor.

## Run it

**TODO:** confirm both options from a fresh clone on macOS, Linux and Windows.

**Requirement:** Python 3.10 or newer ([python.org/downloads](https://www.python.org/downloads/)). Nothing else needs to be installed: the database is SQLite, which comes with Python.

### macOS / Linux

```bash
./setup.sh
```

### Windows

```bat
setup.bat
```

Each script creates a virtual environment in `.venv`, installs `requirements.txt`, creates and seeds the database on first run, and serves the app at **http://localhost:8000**. Stop it with Ctrl+C.

To reset the database to the seeded accounts and notes, run `./setup.sh --reset` (or `setup.bat --reset`).

### Manual setup (any OS)

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

## Roles and routes

**TODO:** confirm the final routes and status codes.

| Route | Method | Anonymous | Standard user | Admin |
| --- | --- | --- | --- | --- |
| `/` | GET | yes | yes | yes |
| `/login` | GET, POST | yes | yes | yes |
| `/logout` | POST | – | yes | yes |
| `/notes` | GET (list own), POST (create) | 401 | own only | own only |
| `/notes/<id>` | GET | 401 | owner only, else 403 | owner only, else 403 |
| `/notes/<id>/edit` | POST | 401 | owner only, else 403 | owner only, else 403 |
| `/notes/<id>/delete` | POST | 401 | owner only, else 403 | owner only, else 403 |
| `/admin` | GET | 401 | 403 | yes |
| `/admin/...` (protected admin operations) | POST | 401 | 403 | yes |

## How sessions work

SecureNotes does not use Flask's built-in `session` (a signed client-side cookie). All session state lives on the server, in the `sessions` table. The browser only holds an opaque random token. The code is in `app/sessions.py`.

- **Session token:** generated with `secrets.token_urlsafe(32)` (256 bits from the OS CSPRNG). The database stores only the SHA-256 hash of the token (`sessions.id_hash`), so a leaked database file cannot be replayed as live cookies.
- **Where state is stored:** each `sessions` row holds the hashed ID, the `user_id` (NULL for an anonymous visitor), a per-session CSRF token, and `created_at` / `last_seen` timestamps. The user's role is never stored in the cookie or the session. It is looked up from the `users` table on every request.
- **Every request:** the `before_request` hook (`load_session`) deletes expired sessions, hashes the cookie value, and looks it up. A valid session updates `last_seen` and sets `g.user`. A missing, unknown or expired cookie is treated as an anonymous visitor and gets a fresh anonymous session. The server never adopts a session ID supplied by the client.
- **Login:** `regenerate_session()` deletes the pre-login session and issues a brand-new ID, so an ID planted before login (session fixation) is useless afterwards.
- **Cookie:** named `sid`, with `HttpOnly` (not readable by JavaScript), `SameSite=Strict` and `Path=/`. It is a browser-session cookie with no fixed expiry, because the server enforces the lifetime. The `Secure` flag is off for plain-HTTP localhost; set `SESSION_COOKIE_SECURE=1` behind HTTPS. The token appears only in the `Set-Cookie` header, never in a URL or page.
- **Logout:** `destroy_current_session()` deletes the row on the server and clears the cookie. A copied cookie is rejected afterwards.
- **Timeouts:** a session is deleted if it has been idle for more than 15 minutes or is older than 8 hours since creation, even if it is in constant use. Override them with the `IDLE_TIMEOUT_SECONDS` and `ABSOLUTE_TIMEOUT_SECONDS` environment variables (the tests use this).
- **CSRF:** every session has its own CSRF token, which is put in each form as a hidden field. `check_csrf()` rejects any POST with a missing or wrong token with a 400.
- **Admin force-logout:** `revoke_user_sessions()` deletes every session for a given user.

## Security requirements → code

**TODO:** fill in the real file and function names.

| ID | Requirement (short) | Where it is enforced |
| --- | --- | --- |
| SR-1 | Session IDs from a CSPRNG, ≥128 bits | `sessions.new_session_token()` (`secrets.token_urlsafe(32)`); only the SHA-256 hash is stored (`sessions._hash`) |
| SR-2 | New session ID at login, old one destroyed | `auth.login` → `sessions.regenerate_session()`; `sessions.load_session()` never adopts unknown IDs |
| SR-3 | Cookie `HttpOnly` + `SameSite=Strict`, never in a URL | `sessions.save_session_cookie()` |
| SR-4 | Every protected route validates the session server-side, 401 otherwise | `sessions.load_session()` (before_request) sets `g.user`; `decorators.login_required` returns 401 |
| SR-5 | Standard users act only on their own notes, 403 otherwise | `notes.get_owned_note()` (leave blank for the authorization teammate to confirm) |
| SR-6 | Admin operations need role `admin` from the server side, 403 otherwise | `decorators.admin_required` (leave blank for the authorization teammate to confirm) |
| SR-7 | Logout deletes the server-side session and clears the cookie | `auth.logout` → `sessions.destroy_current_session()` |
| SR-8 | Reject sessions idle > 15 min or older than 8 h | `sessions._purge_expired()`, called from `sessions.load_session()` on every request |

## Tests

**TODO:** how to run the security tests and what they cover.
