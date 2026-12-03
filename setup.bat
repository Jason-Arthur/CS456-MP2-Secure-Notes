@echo off
REM Owner: Platform, Integration & Testing
REM Windows: create a virtual environment, install dependencies, start the app.
cd /d "%~dp0"
py -3 -m venv .venv 2>nul || python -m venv .venv
.venv\Scripts\python -m pip install --quiet --upgrade pip
.venv\Scripts\python -m pip install --quiet -r requirements.txt
.venv\Scripts\python run.py %*
