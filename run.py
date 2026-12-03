"""Start SecureNotes on http://localhost:8000.

Owner: Platform, Integration & Testing

    python run.py           start (creates and seeds data/app.db on first run)
    python run.py --reset   delete the database and re-seed the test accounts
"""
import os
import sys

from waitress import serve

from app import create_app
from app.db import init_db

if __name__ == "__main__":
    app = create_app()
    if "--reset" in sys.argv:
        try:
            init_db(app.config["DATABASE"], reset=True)
            print("Database reset and re-seeded.")
        except NotImplementedError:
            print("--reset skipped: app/db.py init_db() is not implemented yet.")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    print(f"SecureNotes running at http://localhost:{port}  (Ctrl+C to stop)")
    serve(app, host=host, port=port)
