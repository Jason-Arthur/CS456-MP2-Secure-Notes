# SecureNotes – CS456 Mini Project 2

A small private-notes web app that demonstrates the **Secure Session Management** tactic. Server-side sessions link authentication (login) to authorization (who may read, change or delete which notes).

- **URL:** http://localhost:8000
- **Spec document:** [docs/specification.pdf](docs/specification.pdf) (PDF submitted on Canvas); also as Markdown in [docs/SPECIFICATION.md](docs/SPECIFICATION.md)
- **Team:** Secure Notes – Jason Arthur, Kjell Falk, Soumyabrata Ghosh, Myla Vencill

This repository holds both parts of the project:

- **Part 1 (blue team):** the SecureNotes app, its specification and our security tests. Everything from [Test accounts](#test-accounts) to [Tests](#tests) below is about Part 1.
- **Part 2 (red team):** our security audit of Team CLB's app. See [Part 2 – Security audit of Team CLB](#part-2--security-audit-of-team-clb) and the [Audit Report](Audit%20Report/) directory.

## Test accounts

| Username | Password | Role |
|---|---|---|
| user1 | User1-Notes-Dev!26 | standard user |
| user2 | User2-Notes-Dev!26 | standard user |
| admin | Admin-Notes-Dev!26 | administrator |

Anyone who has not logged in is an anonymous visitor.

## Run it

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

To use a different port, set `PORT` first, for example `PORT=8080 ./setup.sh` (Windows: `set PORT=8080` then `setup.bat`).

### Manual setup (any OS)

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

## Roles and routes

| Role | Who | Can do |
| --- | --- | --- |
| Anonymous | Anyone not logged in | See the home page and the login page |
| Standard user | `user1`, `user2` | List, create, view, edit and delete **their own** notes only |
| Administrator | `admin` | Everything a standard user can, plus see every user and note, delete any note, and force-logout any user |

The role is always read from the `users` table on the server, never from the request.

| Route | Method | Anonymous | Standard user | Admin |
| --- | --- | --- | --- | --- |
| `/` | GET | 200 | 200 | 200 |
| `/login` | GET, POST | 200; a failed login is 401 | 200 | 200 |
| `/logout` | POST | 303 to `/` | 303 to `/` | 303 to `/` |
| `/notes` | GET (list own), POST (create) | 401 | own notes only | own notes only |
| `/notes/<id>` | GET | 401 | owner only, else 403 (404 if missing) | owner only, else 403 (404 if missing) |
| `/notes/<id>/edit` | POST | 401 | owner only, else 403 | owner only, else 403 |
| `/notes/<id>/delete` | POST | 401 | owner only, else 403 | owner only, else 403 |
| `/api/me` | GET | 401 | own id, username and role as JSON | own id, username and role as JSON |
| `/admin` | GET | 401 | 403 | 200: dashboard of all users and notes |
| `/admin/notes/<id>/delete` | POST | 401 | 403 | deletes any note (404 if missing) |
| `/admin/users/<id>/revoke-sessions` | POST | 401 | 403 | logs that user out everywhere (404 if no such user) |

Every POST also needs the form's `csrf_token`. A missing or wrong token returns 400 and changes nothing. Login and authorization are checked first, so an anonymous visitor still gets 401 and a standard user still gets 403 on admin routes.

## How sessions work

SecureNotes does not use Flask's built-in `session` (a signed client-side cookie). All session state lives on the server, in the `sessions` table. The browser only holds an opaque random token. The code is in `app/sessions.py`.

- **Session token:** generated with `secrets.token_urlsafe(32)` (256 bits from the OS CSPRNG). The database stores only the SHA-256 hash of the token (`sessions.id_hash`), so a leaked database file cannot be replayed as live cookies.
- **Where state is stored:** each `sessions` row holds the hashed ID, the `user_id` (NULL for an anonymous visitor), a per-session CSRF token, and `created_at` / `last_seen` timestamps. The user's role is never stored in the cookie or the session. It is looked up from the `users` table on every request.
- **Every request:** the `before_request` hook (`load_session`) deletes expired sessions, hashes the cookie value, and looks it up. A valid session updates `last_seen` and sets `g.user`. A missing, unknown or expired cookie is treated as an anonymous visitor and gets a fresh anonymous session. The server never adopts a session ID supplied by the client.
- **Login:** `regenerate_session()` deletes the pre-login session and issues a brand-new ID, so an ID planted before login (session fixation) is useless afterwards.
- **Cookie:** named `sid`, with `HttpOnly` (not readable by JavaScript), `SameSite=Strict` and `Path=/`. It is a browser-session cookie with no fixed expiry, because the server enforces the lifetime. The `Secure` flag is off for plain-HTTP localhost; set `SESSION_COOKIE_SECURE=1` behind HTTPS. The token appears only in the `Set-Cookie` header, never in a URL or page.
- **Logout:** `destroy_current_session()` deletes the row on the server and clears the cookie. A copied cookie is rejected afterwards.
- **Timeouts:** a session is deleted if it has been idle for more than 15 minutes or is older than 8 hours since creation, even if it is in constant use. Override them with the `IDLE_TIMEOUT_SECONDS` and `ABSOLUTE_TIMEOUT_SECONDS` environment variables, or pass them to `create_app()` as the tests do.
- **CSRF:** every session has its own CSRF token, which is put in each form as a hidden field. `check_csrf()` rejects any POST with a missing or wrong token with a 400.
- **Admin force-logout:** `revoke_user_sessions()` deletes every session for a given user (`POST /admin/users/<id>/revoke-sessions`).

## Security requirements → code

| ID | Requirement (short) | Where it is enforced |
| --- | --- | --- |
| SR-1 | Session IDs from a CSPRNG, ≥128 bits | `sessions.new_session_token()` (`secrets.token_urlsafe(32)`); only the SHA-256 hash is stored (`sessions._hash`) |
| SR-2 | New session ID at login, old one destroyed | `auth.login` → `sessions.regenerate_session()`; `sessions.load_session()` never adopts unknown IDs |
| SR-3 | Cookie `HttpOnly` + `SameSite=Strict`, never in a URL | `sessions.save_session_cookie()` |
| SR-4 | Every protected route validates the session server-side, 401 otherwise | `sessions.load_session()` (before_request) sets `g.user`; `decorators.login_required` returns 401 |
| SR-5 | Standard users act only on their own notes, 403 otherwise | `notes.get_owned_note()` (404 if missing, 403 unless `owner_id` equals `g.user["id"]`), called by view, edit and delete; `notes.list_notes()` selects only `owner_id = g.user["id"]` |
| SR-6 | Admin operations need role `admin` from the server side, 403 otherwise | `decorators.admin_required` (401 if not logged in, 403 unless `g.user["role"] == "admin"`), on every route in `admin.py` |
| SR-7 | Logout deletes the server-side session and clears the cookie | `auth.logout` → `sessions.destroy_current_session()` |
| SR-8 | Reject sessions idle > 15 min or older than 8 h | `sessions._purge_expired()`, called from `sessions.load_session()` on every request |

## Tests

The tests use pytest and a temporary database, so they never touch `data/app.db`. From the project folder, after running the setup script once:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -v
```

On Windows use `.venv\Scripts\python` instead of `.venv/bin/python`.

| File | What it covers |
| --- | --- |
| `tests/test_security.py` | End-to-end checks of SR-1 to SR-8 through the real routes, matching the "Test" column in the [specification](docs/SPECIFICATION.md): unique 256-bit session IDs, a new ID at login, a planted ID is never adopted, cookie flags, no token in pages or URLs, 401 without a valid session, 403 on another user's notes with the data unchanged, 401/403/200 on admin routes by role, admin force-logout, a replayed cookie after logout is rejected, the idle and absolute timeouts, CSRF and the generic login error |
| `tests/test_sessions_auth.py` | Unit-level checks of the session, login/logout and decorator code using throw-away probe routes |

The timeout tests shorten the limits to a few seconds, so the full run takes about 20 seconds.

`pytest.ini` limits this run to the `tests/` directory, so the Part 2 audit tests in `Audit Report/` are never collected here. They target a different app and are run separately (see below).

## Part 2 – Security audit of Team CLB

For Part 2 we audited Team CLB's application (Colin Hart, Liam Beebe, Brianna Miller): https://github.com/ColinRHart/CS456_MP2. We tested each of their stated requirements, then looked for weaknesses their specification did not cover. We did not modify their repository; their app was run unmodified from a local clone.

### Documents

| Document | Contents |
| --- | --- |
| [MP2_Part2_Audit_Report.pdf](Audit%20Report/MP2_Part2_Audit_Report.pdf) | The full Security Assessment & Audit Report: requirements compliance matrix, findings F1–F7 with reproduction steps and fixes, design-gap analysis and recommendations |
| [Audit Report/README.md](Audit%20Report/README.md) | Overview of the evidence and how to reproduce it |
| [test_task1_requirements.py](Audit%20Report/test_task1_requirements.py) | 12 checks of their requirements SR-1 to SR-4 (all pass) |
| [test_task2_unspecified.py](Audit%20Report/test_task2_unspecified.py) | 9 checks for weaknesses F1–F7; each failing check confirms a weakness |
| [conftest.py](Audit%20Report/conftest.py) | Test harness: login helper, database query helper, probe-note fixture |
| [pytest_results.txt](Audit%20Report/pytest_results.txt) | Raw output of our run: 12 passed, 9 failed by design |
| [CS456_MP2_audit_evidence.zip](Audit%20Report/CS456_MP2_audit_evidence.zip) | The test and evidence files in one archive |

### Results in brief

- **Their requirements (Task 1):** SR-1 to SR-4 all **pass**.
- **Weaknesses found (Task 2):** F1 no CSRF protection (High), F2 plaintext passwords (High), F3 no login rate limiting (Medium), F4 sessions never expire (Medium), F5 logout leaves other sessions alive (Low–Medium), F6 403-vs-404 reveals which note IDs exist (Low), F7 session cookie missing HttpOnly/SameSite/Secure (Medium).

### Running the audit tests

These tests send real HTTP requests to **Team CLB's** app, not to ours, and read its database to confirm what changed. They are kept apart from our own tests: they need the target app running, and they use `requests`, which our `requirements-dev.txt` does not include.

Both apps use port 8000, so **stop SecureNotes first** (Ctrl+C in its terminal).

**1. Start the target app** in its own folder, outside this repository:

```bash
git clone https://github.com/ColinRHart/CS456_MP2
cd CS456_MP2/App
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python web_app.py                 # serves http://localhost:8000
```

**2. In a second terminal, run the audit suite** from this repository's `Audit Report` directory, with its own virtual environment:

```bash
cd "Audit Report"
python3 -m venv .venv
source .venv/bin/activate         # Windows: .venv\Scripts\activate
pip install pytest requests
TARGET_URL=http://localhost:8000 TARGET_DB=/path/to/CS456_MP2/App/app.db python -m pytest -v
```

On Windows (PowerShell), set the variables first, then run pytest:

```powershell
$env:TARGET_URL = "http://localhost:8000"
$env:TARGET_DB = "C:\path\to\CS456_MP2\App\app.db"
python -m pytest -v
```

- `TARGET_URL` is the running target app (default `http://localhost:8000`).
- `TARGET_DB` is the path to the target's `app.db`. It is used only to read and confirm database state.

**Expected result: 12 passed, 9 failed.** The 9 failures are intended: each one is a confirmed weakness (F1–F7). The tests create probe notes in the target's database, and the CSRF test deletes a note, so the target's data changes with each run.

To run our own Part 1 tests again afterwards, go back to the repository root and use the commands in [Tests](#tests).
