"""Authorization decorators for protected routes.

Owner: Authorization & Features
Implements SR-4 (401 when not logged in) and SR-6 (403 when not admin).
Relies on g.user, which sessions.load_session() sets before every request.
"""
from functools import wraps

from flask import abort, g

from .sessions import check_csrf


def login_required(view):
    """Wrap a route so it returns 401 unless g.user is set.

    Also check the CSRF token (sessions.check_csrf) before running the view.
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        # SR-4: g.user is set by sessions.load_session() only for a session that
        # exists on the server and has not expired. Check this BEFORE the CSRF
        # token so anonymous visitors always see 401, never 400.
        if g.get("user") is None:
            abort(401)
        check_csrf()  # aborts with 400 on a bad POST token; GETs pass through
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """Wrap a route so it returns 401 if not logged in, 403 unless g.user's role is 'admin'.

    The role must come from the server side (g.user), never from the request.
    Also check the CSRF token before running the view.
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            abort(401)
        # SR-6: the role comes from the users table via g.user, never from
        # request data. Checked before CSRF so a non-admin gets 403, not 400.
        if g.user["role"] != "admin":
            abort(403)
        check_csrf()
        return view(*args, **kwargs)
    return wrapped