"""Login and access control of the web interface: user object, role check, audit entries, session fingerprint."""

import functools
import hashlib
import hmac
import secrets
import urllib.parse

from flask import current_app, flash, has_request_context, jsonify, redirect, request, session, url_for
from flask_login import UserMixin, current_user
from werkzeug.exceptions import HTTPException

from netpacapp.core.audit import write_audit
from netpacapp.core.config import flask_key
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger
from netpacapp.core.roles import ROLE_DENIED_MESSAGES, effective_role, role_at_least
from netpacapp.core.validation import MAX_PASSWORD_BYTES
from netpacapp.web.extensions import bcrypt, get_real_ip


class User(UserMixin):
    """Logged-in user for Flask-Login."""

    def __init__(self, username, role="viewer"):
        """Creates the user object for a username; the user 'admin' always has the admin role."""

        self.id = username
        self.username = username
        self.role = effective_role(username, role)

    def has_role(self, role):
        """True if the user has at least the given role."""

        return role_at_least(self.role, role)


def safe_back_url(fallback="dashboard.index"):
    """Returns the page the user came from (same site only), else the fallback page."""

    referrer = request.referrer
    if referrer:
        parsed = urllib.parse.urlparse(referrer)
        path = urllib.parse.unquote(parsed.path)
        if parsed.netloc == request.host and path != request.path:
            try:
                endpoint, args = current_app.url_map.bind(request.host).match(path, method="GET")
            except HTTPException:
                return url_for(fallback)
            query = {k: v for k, v in urllib.parse.parse_qs(parsed.query).items() if not k.startswith("_")}
            return url_for(endpoint, **{**query, **args})
    return url_for(fallback)


def role_required(role, tab=None, json=False):
    """Allows a route only for users with at least this role; others get a message instead of an error page."""

    def decorator(view):
        """Wraps the view with the role check."""

        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            """Runs the view if the role is sufficient."""

            if current_user.has_role(role):
                return view(*args, **kwargs)
            message = ROLE_DENIED_MESSAGES[role]
            logger.warning(f"{current_user.id} ({current_user.role}) was denied {request.endpoint} (needs {role})")
            audit("access.denied", request.endpoint, f"role {current_user.role}, needs {role}")
            if json:
                return jsonify({"success": False, "message": message}), 403
            flash(message, "warning")
            return redirect(url_for("settings.index", tab=tab) if tab else safe_back_url())
        return wrapper
    return decorator


def audit(action, target=None, details=None, user=None):
    """Writes an entry to the audit log with user and IP of the request; never raises."""

    ip = None
    try:
        if has_request_context():
            ip = get_real_ip()
            if user is None and current_user and current_user.is_authenticated:
                user = current_user.id
    except Exception as e:
        logger.error(f"Audit log entry '{action}': request details unavailable: {e}")
    write_audit(action, target, details, user, ip)


def password_matches(password_hash, password):
    """Checks a password. bcrypt only uses the first 72 bytes, newer versions raise an error for longer passwords."""

    return bcrypt.check_password_hash(password_hash, password.encode()[:MAX_PASSWORD_BYTES])


def auth_fingerprint(password_hash, totp_secret):
    """Returns a fingerprint that changes when password or TOTP secret change."""

    data = f"{password_hash or ''}|{totp_secret or ''}".encode()
    return hmac.new(flask_key.encode(), data, hashlib.sha256).hexdigest()[:32]


def load_auth_row(cur, username):
    """Loads password hash, TOTP secret, role and whether the user is locked."""

    cur.execute("SELECT password, totp_secret, role, locked_at IS NOT NULL FROM user WHERE name = %s", (username,))
    return cur.fetchone()


def remember_auth_state(username):
    """Stores the current fingerprint in the session and gives it an id, so a logout can end it."""

    conn = get_db()
    cur = conn.cursor()
    try:
        row = load_auth_row(cur, username)
    finally:
        cur.close()
        conn.close()
    if row:
        session["auth_fp"] = auth_fingerprint(row[0], row[1])
        session.setdefault("sid", secrets.token_urlsafe(24))


def revoke_session():
    """Ends the current session for good: the cookie holds the whole session, so a copy would still work after a logout."""

    if not session.get("sid"):
        return
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT IGNORE INTO revoked_sessions (session_id) VALUES (%s)", (session["sid"],))
        conn.commit()
    finally:
        cur.close()
        conn.close()


def load_user(user_id):
    """Loads the user for each request; ends sessions after a logout or with an outdated fingerprint."""

    conn = get_db()
    cur = conn.cursor()
    try:
        row = load_auth_row(cur, user_id)
        cur.execute("SELECT COUNT(*) FROM revoked_sessions WHERE session_id = %s", (session.get("sid", ""),))
        revoked = cur.fetchone()[0] > 0
    finally:
        cur.close()
        conn.close()

    if revoked:
        session.clear()
        return None
    if row is None:
        return None
    if row[3]:
        # locked by the LDAP user check: the session ends at the next request
        session.clear()
        return None

    if not hmac.compare_digest(session.get("auth_fp", ""), auth_fingerprint(row[0], row[1])):
        return None

    return User(user_id, row[2])
