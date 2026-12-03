#!/usr/bin/env sh
# Owner: Platform, Integration & Testing
# macOS / Linux: create a virtual environment, install dependencies, start the app.
set -e
cd "$(dirname "$0")"
PY=python3
command -v "$PY" >/dev/null 2>&1 || PY=python
"$PY" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.txt
exec .venv/bin/python run.py "$@"
