"""Authorization decorators for protected routes.

Owner: Authorization & Features
Implements SR-4 (401 when not logged in) and SR-6 (403 when not admin).
Relies on g.user, which sessions.load_session() sets before every request.
"""
from functools import wraps


def login_required(view):
    """Wrap a route so it returns 401 unless g.user is set.

    Also check the CSRF token (sessions.check_csrf) before running the view.
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        # TODO
        raise NotImplementedError
    return wrapped


def admin_required(view):
    """Wrap a route so it returns 401 if not logged in, 403 unless g.user's role is 'admin'.

    The role must come from the server side (g.user), never from the request.
    Also check the CSRF token before running the view.
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        # TODO
        raise NotImplementedError
    return wrapped
