"""Error pages and the checks that run before every request (default password, long-running jobs)."""

import os
import time
import traceback

from flask import flash, jsonify, render_template, request, session, url_for
from flask_login import current_user
from markupsafe import Markup
from werkzeug.exceptions import HTTPException

from netpacapp.core.config import DEFAULT_PASSWORD
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.job_runner import JOB_TIMEOUT_SECONDS
from netpacapp.web.extensions import bcrypt, get_real_ip


ERROR_MESSAGES = {
    400: "Invalid Request",
    403: "Access Denied",
    404: "Page Not Found",
    405: "Method Not Allowed",
    429: "Too Many Requests — please wait a moment",
    500: "Internal Server Error",
}


def request_log_context():
    """Returns method, URL, IP and user of the request for log lines."""

    try:
        user = current_user.id if current_user and current_user.is_authenticated else "-"
    except Exception:
        user = "?"
    return sanitize_log(f"{request.method} {request.url} (IP: {get_real_ip()}, user: {user})")


def handle_error(e):
    """Logs an error in one line and shows the error page."""

    if isinstance(e, HTTPException):
        error_code = e.code or 500
        logger.warning(f"HTTP {sanitize_log(error_code)}: {request_log_context()}")
    else:
        error_code = 500
        frame = traceback.extract_tb(e.__traceback__)[-1] if e.__traceback__ else None
        location = f" at {os.path.basename(frame.filename)}:{frame.lineno} in {frame.name}()" if frame else ""
        logger.error(f"Unhandled {type(e).__name__}{location}: {sanitize_log(str(e))} — {request_log_context()}")

    if request.path.startswith("/api/"):
        return jsonify({"error": ERROR_MESSAGES.get(error_code, "An error has occurred")}), error_code
    return render_template("error.html",
                           error_code=error_code,
                           error_message=ERROR_MESSAGES.get(error_code, "An error has occurred")), error_code


def check_default_password():
    """Warns the admin while the default password is still set."""

    if not current_user.is_authenticated or current_user.id != 'admin':
        return
    
    if 'default_pw_warning' in session:
        return 
    
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT password FROM user WHERE name = 'admin'")
        row = cur.fetchone()
        if row and bcrypt.check_password_hash(row[0], DEFAULT_PASSWORD):
            session['default_pw_warning'] = True
        else:
            session['default_pw_warning'] = False
    except Exception:
        session['default_pw_warning'] = False
    finally:
        cur.close()
        conn.close()


LONG_JOB_CHECK_INTERVAL = 60


def check_long_running_jobs():
    """Warns about jobs running longer than 3 hours (at most once per minute)."""

    if request.endpoint in (None, 'static', 'icons.favicon', 'icons.apple_touch_icon', 'history.job_status', 'playbooks.raw_graph'):
        return
    if not current_user.is_authenticated:
        return

    now = time.time()
    if now - session.get('long_job_checked_at', 0) < LONG_JOB_CHECK_INTERVAL:
        return
    session['long_job_checked_at'] = now

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT job_id, script_name
        FROM history_jobs
        WHERE status = 'running'
        AND started_at < DATE_SUB(NOW(), INTERVAL 3 HOUR)
    """)
    long_running = cur.fetchall()
    cur.close()
    conn.close()

    for job_id, script_name in long_running:
        flash_key = f"long_job_warned_{job_id}"
        if session.get(flash_key):
            continue

        flash(
            Markup(
                "⚠️ Job #{} ({}) has been running for over 3 hours and is stopped automatically after {} hours. "
                "If it is stuck, cancel it on the <a href=\"{}\">job page</a>."
            ).format(job_id, script_name, JOB_TIMEOUT_SECONDS // 3600, url_for("history.detail", job_id=job_id)),
            "warning"
        )
        session[flash_key] = True


def init_hooks(app):
    """Registers the error page and the checks before every request."""

    app.register_error_handler(Exception, handle_error)
    app.before_request(check_default_password)
    app.before_request(check_long_running_jobs)
