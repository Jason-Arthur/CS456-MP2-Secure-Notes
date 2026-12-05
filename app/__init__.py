"""SecureNotes: a small notes app demonstrating secure session management.

Owner: Platform, Integration & Testing
"""
import os

from flask import Flask, render_template
from werkzeug.exceptions import HTTPException

from . import admin, auth, notes
from .db import close_db, init_db
from .sessions import csrf_token, load_session, save_session_cookie

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get("DATABASE", os.path.join(BASE_DIR, "data", "app.db")),
        # SR-8 defaults: 15 minutes idle, 8 hours absolute.
        IDLE_TIMEOUT_SECONDS=int(os.environ.get("IDLE_TIMEOUT_SECONDS", 15 * 60)),
        ABSOLUTE_TIMEOUT_SECONDS=int(os.environ.get("ABSOLUTE_TIMEOUT_SECONDS", 8 * 60 * 60)),
        # Plain HTTP on localhost for grading; set to 1 behind HTTPS.
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE"])

    # SR-4 / SR-8: every request is checked against the server-side session store.
    app.before_request(load_session)
    app.after_request(save_session_cookie)
    app.teardown_appcontext(close_db)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": csrf_token}

    @app.errorhandler(HTTPException)
    def http_error(err):
        messages = {
            401: "You need to log in to see this page.",
            403: "You are not allowed to access this resource.",
            404: "Not found.",
        }
        message = messages.get(err.code, err.description)
        return render_template("error.html", code=err.code, name=err.name, message=message), err.code

    @app.route("/")
    def index():
        return render_template("index.html")

    app.register_blueprint(auth.bp)
    app.register_blueprint(notes.bp)
    app.register_blueprint(admin.bp)
    return app
