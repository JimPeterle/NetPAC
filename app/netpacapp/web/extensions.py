"""Flask extensions, created without an app and bound to it in create_app()."""

from flask import request
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

from netpacapp.core.logs import sanitize_log


def get_real_ip():
    """Returns the client IP (behind nginx, resolved by ProxyFix)."""

    return sanitize_log(request.remote_addr or "")


bcrypt = Bcrypt()

csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_real_ip,
    default_limits=[],
    storage_uri="memory://"
)

login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"
