# CS456 MP2 Part 1 – Security Specification

| Field | Value |
| --- | --- |
| Team name | Secure Notes |
| Members | Jason Arthur, Kjell Falk, Soumyabrata Ghosh, Myla Vencill |
| GitHub repository | https://github.com/Jason-Arthur/CS456-MP2-Secure-Notes |
| Local URL | http://localhost:8000 |
| Test accounts | `user1`, `user2` (standard users); `admin` (administrator) |

The app protects every private operation with a server-side session. The session is created at login, given a new ID when the user logs in, and destroyed at logout or timeout. The three QAS below lead to eight testable requirements, SR-1 to SR-8.

---

## QAS 1 – Session fixation and token theft at login

An attacker who plants or sniffs a session ID before login must not get an authenticated session out of it.

| QAS Component | Description |
| --- | --- |
| Source | An external attacker with no account, who can make a victim's browser use an attacker-chosen session ID (shared link, injected cookie) or can observe browser traffic |
| Stimulus | The attacker sets a known session ID on the victim's browser, waits for the victim to log in, then replays that ID or reads the session cookie with client-side script |
| Environment | System in normal operation, served at http://localhost:8000; victim is an anonymous visitor who then logs in as user1 |
| Artifact | Authentication module (login handler) and the session store |
| Response | On successful login the system discards the pre-login session, issues a new high-entropy session ID, and sends it in a cookie that script cannot read and the browser will not send cross-site |
| Response Measure | 100% of logins issue a session ID that differs from any pre-login ID; the old ID returns 401 on a protected route in 100% of replay attempts; session IDs carry at least 128 bits of randomness; the cookie has HttpOnly and SameSite=Strict set |

## QAS 2 – Horizontal and vertical privilege escalation

A logged-in standard user must not read, change or delete another user's records, or run admin operations.

| QAS Component | Description |
| --- | --- |
| Source | An authenticated standard user (user2) acting maliciously, using a browser and an HTTP tool such as curl or Burp Suite |
| Stimulus | user2 sends requests with a valid session that change a resource ID in the URL or body to one owned by user1, or calls an admin-only endpoint directly |
| Environment | System in normal operation; user1, user2 and admin accounts and their resources are seeded |
| Artifact | Authorization module: the session-validation middleware and the handlers for view, update, delete and admin operations |
| Response | The server takes the user ID and role from the server-side session (never from request parameters), checks resource ownership or the admin role before acting, denies the request and leaves the data unchanged |
| Response Measure | 100% of cross-user view/update/delete attempts return 403 (or 404) with no data disclosed or modified; 100% of admin-endpoint calls by a non-admin return 403 |

## QAS 3 – Stale session reuse after logout or inactivity

A session token that was valid earlier must stop working once the user logs out or the session times out.

| QAS Component | Description |
| --- | --- |
| Source | An attacker who has obtained a copy of a valid session cookie (shared computer, copied from browser storage or proxy history) |
| Stimulus | The attacker replays the copied session ID after the victim has logged out, or after the victim left the session idle |
| Environment | System in normal operation; victim (user1) previously logged in, then logged out or stopped interacting |
| Artifact | Session store, logout handler and session-validation middleware |
| Response | Logout deletes the session record on the server and clears the cookie; the middleware rejects any session past its idle or absolute lifetime and deletes it; the attacker is treated as an anonymous visitor |
| Response Measure | 100% of requests with a logged-out session ID return 401 or redirect to login, within 1 second of logout; sessions idle for more than 15 minutes, or older than 8 hours in total, are rejected in 100% of tests |

---

## Security requirements

Each requirement is atomic and has a pass/fail test. **Enforced in** names the file and function that implement it (all in `app/`). Every test below is automated in `tests/test_security.py`.

| ID | Requirement | From | Enforced in | Test |
| --- | --- | --- | --- | --- |
| SR-1 | The system shall generate every session ID with a cryptographically secure random generator, with at least 128 bits of entropy. | QAS 1 | `sessions.new_session_token()` uses `secrets.token_urlsafe(32)` (256 bits); only the SHA-256 hash is stored (`sessions._hash()`) | Collect 200+ IDs; confirm 0 duplicates and at least 32 random bytes each |
| SR-2 | On successful login, the system shall delete the pre-login session and issue a new session ID. | QAS 1 | `auth.login()` calls `sessions.regenerate_session()`; `sessions.load_session()` never adopts an unknown ID | Set a cookie before login, log in, confirm the ID changed and the old ID gets 401 |
| SR-3 | The session cookie shall be set with HttpOnly and SameSite=Strict, and the session ID shall never appear in a URL. | QAS 1 | `sessions.save_session_cookie()` (after_request) sets `sid` with `HttpOnly`, `SameSite=Strict`, `Path=/` | Check the Set-Cookie header; confirm `document.cookie` cannot read it; check no URL contains the ID |
| SR-4 | Every protected route shall validate the session ID against the server-side session store and return 401 if it is missing, unknown or expired. | QAS 2, 3 | `sessions.load_session()` (before_request) sets `g.user`; `decorators.login_required` returns 401 | Call each protected route with no cookie and with a random cookie; all return 401 |
| SR-5 | A standard user shall only view, update or delete resources whose owner ID equals the user ID stored in their server-side session; all other attempts return 403 and change nothing. | QAS 2 | `notes.get_owned_note()` (403 unless `owner_id` equals `g.user["id"]`), called by `view_note`, `edit_note` and `delete_note`; `notes.list_notes()` selects only the user's own notes | As user2, view, edit and delete user1's resources; all return 403 and user1's data is unchanged |
| SR-6 | Admin-only operations shall run only when the role looked up server-side from the session's user record is admin; otherwise they return 403. | QAS 2 | `decorators.admin_required` (401 if not logged in, 403 unless `g.user["role"] == "admin"`) on every route in `admin.py` | Call each admin route as anonymous (401), user1 (403) and admin (200) |
| SR-7 | Logout shall delete the session record on the server and clear the session cookie. | QAS 3 | `auth.logout()` calls `sessions.destroy_current_session()` | Copy the cookie, log out, replay it on a protected route; it returns 401 |
| SR-8 | The system shall reject and delete any session idle for more than 15 minutes or older than 8 hours since login. | QAS 3 | `sessions._purge_expired()`, called by `sessions.load_session()` on every request, deletes sessions past `IDLE_TIMEOUT_SECONDS` or `ABSOLUTE_TIMEOUT_SECONDS` | Lower the timeouts to a few seconds in a test config, wait, replay the cookie; it returns 401 |

The Secure cookie flag is not required because grading runs over plain HTTP on localhost; it should be enabled in any HTTPS deployment.

---
