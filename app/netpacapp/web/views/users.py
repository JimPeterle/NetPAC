"""Users and API tokens: own password, add and delete users, roles, create and delete tokens."""

from flask import Blueprint, flash, redirect, request, session, url_for
from flask_login import current_user, login_required

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.roles import PROTECTED_ADMIN, ROLE_LABELS, ROLE_LEVELS, role_at_least
from netpacapp.core.validation import MAX_USERNAME_LENGTH, validate_password
from netpacapp.services.scheduling import pause_user_schedules
from netpacapp.web.api_rules import may_create_token, may_use_api, new_token, token_expiry, validate_token_name
from netpacapp.web.auth import audit, password_matches, remember_auth_state, role_required
from netpacapp.web.extensions import bcrypt, limiter

bp = Blueprint("users", __name__)


@bp.route("/settings/change_password", methods=["POST"])
@limiter.limit("5 per minute", methods=["POST"])
@login_required
def change_password():
    """Changes the password of the logged-in local user."""

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not current_password or not new_password or not confirm_password:
        flash("All fields are required", "danger")
        return redirect(url_for("settings.index", tab="user"))

    if new_password != confirm_password:
        flash("New passwords do not match", "danger")
        return redirect(url_for("settings.index", tab="user"))

    error = validate_password(new_password)
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="user"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT password, method FROM user WHERE name = %s", (current_user.id,))
        row = cur.fetchone()

        if not row:
            flash("User not found", "danger")
            return redirect(url_for("settings.index", tab="user"))

        user_password, method = row

        if method != 'local':
            flash("Password change is only available for local users", "danger")
            return redirect(url_for("settings.index", tab="user"))

        if not password_matches(user_password, current_password):
            flash("Current password is incorrect", "danger")
            return redirect(url_for("settings.index", tab="user"))

        new_hash = bcrypt.generate_password_hash(new_password).decode('utf-8')
        cur.execute("UPDATE user SET password = %s WHERE name = %s", (new_hash, current_user.id))
        conn.commit()
        session.pop('default_pw_warning', None)
        remember_auth_state(current_user.id)
        flash("Password changed successfully — all other sessions have been logged out", "success")
        logger.info(f"Password changed for user: {current_user.id}")
        audit("user.password_change", current_user.id)

    except Exception as e:
        logger.error(f"Error changing password: {e}")
        conn.rollback()
        flash("Error changing password", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="user"))


@bp.route("/settings/add_user", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def add():
    """Creates a local user with a role (admin only)."""

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    method = "local"
    role = request.form.get("role", "viewer")
    if role not in ROLE_LEVELS:
        flash("Invalid role", "danger")
        return redirect(url_for("settings.index", tab="users"))

    if not username or not password:
        flash("Username and password are required", "danger")
        return redirect(url_for("settings.index", tab="users"))

    if len(username) > MAX_USERNAME_LENGTH:
        flash(f"Username is too long (max. {MAX_USERNAME_LENGTH} characters)", "danger")
        return redirect(url_for("settings.index", tab="users"))

    error = validate_password(password)
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="users"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT COUNT(*) FROM user WHERE name = %s", (username,))
        if cur.fetchone()[0] > 0:
            flash(f"User '{sanitize_log(username)}' already exists can't be added", "danger")
            return redirect(url_for("settings.index", tab="users"))

        hashed = bcrypt.generate_password_hash(password).decode('utf-8')
        cur.execute(
            "INSERT INTO user (name, password, method, role) VALUES (%s, %s, %s, %s)",
            (username, hashed, method, role)
        )
        conn.commit()
        flash(f"User '{sanitize_log(username)}' created successfully", "success")
        logger.info(f"User '{sanitize_log(username)}' created by {current_user.id}")
        audit("user.create", username, f"role: {role}")

    except Exception as e:
        logger.error(f"Error creating user: {e}")
        conn.rollback()
        flash("Error creating user", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="users"))


@bp.route("/settings/delete_user", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def delete():
    """Deletes a user (admin only)."""

    username = request.form.get("username", "").strip()

    if not username or username == PROTECTED_ADMIN:
        flash("Cannot delete this user", "danger")
        return redirect(url_for("settings.index", tab="users"))

    if username == current_user.id:
        flash("You can't delete your own user", "danger")
        return redirect(url_for("settings.index", tab="users"))

    conn = get_db()
    cur = conn.cursor()

    try:
        paused = pause_user_schedules(cur, username)
        tokens = delete_user_api_tokens(cur, username)
        cur.execute("DELETE FROM user WHERE name = %s", (username,))
        conn.commit()
        flash(f"User '{sanitize_log(username)}' deleted successfully", "success")
        logger.info(f"User '{sanitize_log(username)}' deleted by {current_user.id}")
        notes = [f"{len(paused)} schedule(s) paused" if paused else "", f"{tokens} API token(s) deleted" if tokens else ""]
        audit("user.delete", username, ", ".join(n for n in notes if n) or None)
        if paused:
            flash(f"{len(paused)} schedule(s) of {username} were paused — an operator can activate them again and becomes their owner", "warning")

    except Exception as e:
        logger.error(f"Error deleting user: {e}")
        conn.rollback()
        flash("Error deleting user", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="users"))


@bp.route("/settings/user_role", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def set_role():
    """Changes the role of a user (admin only; 'admin' and your own role can't be changed)."""

    username = request.form.get("username", "").strip()
    role = request.form.get("role", "")

    if role not in ROLE_LEVELS:
        flash("Invalid role", "danger")
        return redirect(url_for("settings.index", tab="users"))
    if username == PROTECTED_ADMIN:
        flash(f"The user {PROTECTED_ADMIN} always keeps the Admin role", "warning")
        return redirect(url_for("settings.index", tab="users"))
    if username == current_user.id:
        flash("You can't change your own role — ask another admin", "warning")
        return redirect(url_for("settings.index", tab="users"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT role FROM user WHERE name = %s", (username,))
        row = cur.fetchone()
        if not row:
            flash("User not found", "danger")
            return redirect(url_for("settings.index", tab="users"))
        if row[0] == role:
            return redirect(url_for("settings.index", tab="users"))
        cur.execute("UPDATE user SET role = %s WHERE name = %s", (role, username))
        paused = pause_user_schedules(cur, username) if not role_at_least(role, "operator") else []
        # Viewers can't use API tokens
        tokens = delete_user_api_tokens(cur, username) if not may_use_api(username, role) else 0
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"Role of '{sanitize_log(username)}' changed from {sanitize_log(row[0])} to {sanitize_log(role)} by {current_user.id}")
    audit("user.role", username, f"{row[0]} -> {role}" + (f", {len(paused)} schedule(s) paused" if paused else "")
          + (f", {tokens} API token(s) deleted" if tokens else ""))
    flash(f"{username} is now {ROLE_LABELS[role]}", "success")
    if tokens:
        flash(f"{tokens} API token(s) of {username} were deleted — viewers can't use API tokens", "warning")
    if paused:
        flash(f"{len(paused)} schedule(s) of {username} were paused — an operator can activate them again and becomes their owner", "warning")
    return redirect(url_for("settings.index", tab="users"))


@bp.route("/settings/api_tokens/create", methods=["POST"])
@login_required
@role_required("operator", tab="user")
def create_token():
    """Creates an API token: admins for every operator, operators for themselves. The token is shown once."""

    owner = request.form.get("username", "").strip() or current_user.id
    name = request.form.get("name", "").strip()
    expires_at = token_expiry(request.form.get("days"))
    allow_jobs = bool(request.form.get("allow_jobs"))

    error = validate_token_name(name)
    if error or expires_at is None:
        flash(error or "Invalid validity", "danger")
        return redirect(url_for("settings.index", tab="tokens"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT role FROM user WHERE name = %s", (owner,))
        row = cur.fetchone()
        if not row or not may_create_token(current_user.id, current_user.role, owner, row[0]):
            flash("API tokens are for operators and admins, not for the local user admin — admins create them for everyone, operators for themselves", "danger")
            return redirect(url_for("settings.index", tab="tokens"))

        token, token_hash, prefix = new_token()
        cur.execute("""
            INSERT INTO api_tokens (username, name, token_hash, prefix, allow_jobs, created_by, expires_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (owner, name, token_hash, prefix, allow_jobs, current_user.id, expires_at))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"API token '{sanitize_log(name)}' for {sanitize_log(owner)} created by {current_user.id}")
    audit("api_token.create", owner, f"'{name}', valid until {expires_at:%Y-%m-%d}" + (", may run jobs" if allow_jobs else ""))
    session["new_api_token"] = {"token": token, "username": owner, "name": name}
    return redirect(url_for("settings.index", tab="tokens"))


@bp.route("/settings/api_tokens/delete", methods=["POST"])
@login_required
@role_required("operator", tab="user")
def delete_token():
    """Deletes an API token: admins every token, operators their own."""

    token_id = request.form.get("token_id", type=int)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT username, name FROM api_tokens WHERE token_id = %s", (token_id,))
        row = cur.fetchone()
        if not row or (not current_user.has_role("admin") and row[0] != current_user.id):
            flash("API token not found", "warning")
            return redirect(url_for("settings.index", tab="tokens"))
        cur.execute("DELETE FROM api_tokens WHERE token_id = %s", (token_id,))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"API token '{sanitize_log(row[1])}' of {sanitize_log(row[0])} deleted by {current_user.id}")
    audit("api_token.delete", row[0], f"'{row[1]}'")
    flash(f"API token '{row[1]}' deleted", "success")
    return redirect(url_for("settings.index", tab="tokens"))


def delete_user_api_tokens(cur, username):
    """Deletes all API tokens of a user and returns how many there were."""

    cur.execute("DELETE FROM api_tokens WHERE username = %s", (username,))
    return cur.rowcount
