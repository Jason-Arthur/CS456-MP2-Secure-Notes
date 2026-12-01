# SecureNotes – CS456 Mini Project 2, Part 1

A small private-notes web app that demonstrates the **Secure Session Management** tactic. Server-side sessions link authentication (login) to authorization (who may read, change or delete which notes).

- **URL:** http://localhost:8000
- **Spec document:** [docs/SPECIFICATION.md](docs/SPECIFICATION.md) (PDF: `docs/specification.pdf`)
- **Team:** [TEAM NAME] – [First Last], [First Last], [First Last], [First Last]

> Sections marked **TODO (owner)** are filled in by that teammate as their part lands.

## Test accounts

| Username | Password | Role |
| --- | --- | --- |
| `user1` | TODO (B) | standard user |
| `user2` | TODO (B) | standard user |
| `admin` | TODO (B) | administrator |

Anyone who has not logged in is an anonymous visitor.

## Run it

**TODO (D):** exact commands for each option, tested from a fresh clone.

### Option A: Docker (any OS, including Apple Silicon)

```bash
docker compose up --build
```

### Option B: macOS / Linux

```bash
./setup.sh
```

### Option C: Windows

```bat
setup.bat
```

Each option should install dependencies, create and seed the database on first run, and serve the app at **http://localhost:8000**.

## Roles and routes

**TODO (C):** confirm the final routes and status codes.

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

**TODO (B):** describe the session token, where session state is stored, cookie flags, regeneration at login, logout and the timeouts (15 min idle, 8 h absolute).

## Security requirements → code

**TODO (A, after B/C/D finish):** fill in the real file and function names.

| ID | Requirement (short) | Where it is enforced |
| --- | --- | --- |
| SR-1 | Session IDs from a CSPRNG, ≥128 bits | |
| SR-2 | New session ID at login, old one destroyed | |
| SR-3 | Cookie `HttpOnly` + `SameSite=Strict`, never in a URL | |
| SR-4 | Every protected route validates the session server-side, 401 otherwise | |
| SR-5 | Standard users act only on their own notes, 403 otherwise | |
| SR-6 | Admin operations need role `admin` from the server side, 403 otherwise | |
| SR-7 | Logout deletes the server-side session and clears the cookie | |
| SR-8 | Reject sessions idle > 15 min or older than 8 h | |

## Tests

**TODO (D):** how to run the security tests and what they cover.
