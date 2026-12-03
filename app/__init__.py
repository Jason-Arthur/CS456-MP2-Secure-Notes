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


# ---------------------------------------------------------------------------
# TEMPORARY: lets the app run while other parts are still stubs.
# A stub that raises NotImplementedError is skipped (hooks) or shown as a
# "501 Not implemented yet" page (routes) instead of crashing the server.
# Remove this guard and call the functions directly once every part is done.
# ---------------------------------------------------------------------------
def _stub_guard(fn, fallback=None):
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except NotImplementedError:
            return fallback(*args, **kwargs) if fallback else None
    wrapped.__name__ = fn.__name__
    return wrapped


def _stub_name(err):
    tb = err.__traceback__
    while tb.tb_next is not None:
        tb = tb.tb_next
    code = tb.tb_frame.f_code
    name = getattr(code, "co_qualname", code.co_name).replace(".<locals>.wrapped", "")
    return f"{os.path.relpath(code.co_filename, BASE_DIR)} -> {name}()"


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

    _stub_guard(init_db)(app.config["DATABASE"])

    def _anonymous():
        from flask import g
        g.session_row = None
        g.user = None

    app.before_request(_stub_guard(load_session, fallback=lambda: _anonymous()))
    app.after_request(_stub_guard(save_session_cookie, fallback=lambda response: response))
    app.teardown_appcontext(_stub_guard(close_db))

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
        return {"csrf_token": _stub_guard(csrf_token, fallback=lambda: "")}

    @app.errorhandler(HTTPException)
    def http_error(err):
        messages = {
            401: "You need to log in to see this page.",
            403: "You are not allowed to access this resource.",
            404: "Not found.",
        }
        message = messages.get(err.code, err.description)
        return render_template("error.html", code=err.code, name=err.name, message=message), err.code

    @app.errorhandler(NotImplementedError)
    def not_implemented(err):  # TEMPORARY, see _stub_guard above
        return f"501 Not implemented yet: {_stub_name(err)}\n", 501, {"Content-Type": "text/plain; charset=utf-8"}

    @app.route("/")
    def index():
        return render_template("index.html")

    app.register_blueprint(auth.bp)
    app.register_blueprint(notes.bp)
    app.register_blueprint(admin.bp)
    return app
