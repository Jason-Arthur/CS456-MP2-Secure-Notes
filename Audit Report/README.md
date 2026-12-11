# MP2 Part 2 — Audit Evidence

**Auditing team:** Secure Notes — Jason Arthur, Kjell Falk, Myla Vencill, Soumyabrata Ghosh
**Team audited:** CLB (Colin Hart, Liam Beebe, Brianna Miller)
**Target:** Secure Notes — https://github.com/ColinRHart/CS456_MP2

This directory holds the automated tests, payloads, and raw output supporting our
Security Assessment & Audit Report (`MP2_Part2_Audit_Report.pdf`). We did **not** modify the target repository; the
app was run unmodified from a local clone.

## Contents

| File | Contents |
|---|---|
| `test_task1_requirements.py` | 12 checks verifying the defenders' SR-1 … SR-4 (all pass). |
| `test_task2_unspecified.py` | Checks for 7 unspecified weaknesses F1–F7 (each **fails = weakness confirmed**). |
| `conftest.py` | Harness: login helper, SQLite query helper, probe-note fixture. |
| `pytest_results.txt` | Raw `pytest -v` output (12 passed, 9 failed by design). |
| `MP2_Part2_Audit_Report.pdf` | The full Security Assessment & Audit Report. |
| `CS456_MP2_audit_evidence.zip` | The test and evidence files above in one archive. |

## How to reproduce

```bash
# 1. Clone and start the TARGET app (separate checkout — do not edit it)
git clone https://github.com/ColinRHart/CS456_MP2
cd CS456_MP2/App
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
python web_app.py                 # serves http://localhost:8000
```

```bash
# 2. In another shell, clone this repo and run the suite from the Audit Report directory
git clone https://github.com/Jason-Arthur/CS456-MP2-Secure-Notes
cd "CS456-MP2-Secure-Notes/Audit Report"
pip install pytest requests
TARGET_URL=http://localhost:8000 \
TARGET_DB=/path/to/CS456_MP2/App/app.db \
  python -m pytest -v
```

- `TARGET_URL` — base URL of the running target app (default `http://localhost:8000`).
- `TARGET_DB` — path to the target's `app.db`, used only to confirm database state,
  which the defenders' own "How to test" column requires.

## Result summary

- **Task 1 (requirements):** SR-1, SR-2, SR-3, SR-4 all **Pass**.
- **Task 2 (weaknesses confirmed):** F1 CSRF (High), F2 plaintext passwords (High),
  F3 no login rate-limiting (Medium), F4 no session expiry (Medium), F5 logout doesn't
  revoke other sessions (Low–Med), F6 403-vs-404 existence oracle (Low),
  F7 cookie missing HttpOnly/SameSite/Secure (Medium).

See `MP2_Part2_Audit_Report.pdf` for reproduction steps and remediation.
