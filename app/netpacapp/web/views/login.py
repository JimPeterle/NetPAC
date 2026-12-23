"""Login (local, RADIUS or LDAP), TOTP setup and check, logout."""

import base64
import io
import urllib.parse
import uuid

import pyotp
import pyrad.packet
import qrcode
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import login_required, login_user, logout_user
from pyrad.client import Timeout as RadiusTimeout

from netpacapp.core.db import get_db
from netpacapp.core.ldap_rules import LDAP_LOCK_PREFIX
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.roles import PROTECTED_ADMIN, role_at_least
from netpacapp.core.totp import consume_totp_code, decrypt_totp_secret, encrypt_totp_secret, match_totp_counter
from netpacapp.core.usernames import match_directory_name
from netpacapp.core.validation import MAX_USERNAME_LENGTH
from netpacapp.services.ldap_directory import (LdapError, get_ldap_bind_password, ldap_authenticate, ldap_error_text, ldap_is_configured,
                                           load_ldap_config)
from netpacapp.services.scheduling import pause_user_schedules
from netpacapp.web.api_rules import may_use_api
from netpacapp.web.auth import User, audit, password_matches, remember_auth_state, revoke_session
from netpacapp.web.extensions import bcrypt, get_real_ip, limiter
from netpacapp.web.radius import (RADIUS_MA_MISSING_HINT, RADIUS_TIMEOUT_HINT, get_radius_secret, load_radius_config,
                                  make_radius_client, radius_is_configured, radius_reply_is_authentic)
from netpacapp.web.views.users import delete_user_api_tokens

bp = Blueprint("auth", __name__)


DUMMY_PASSWORD_HASH = bcrypt.generate_password_hash(uuid.uuid4().hex).decode('utf-8')


@bp.route("/", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    """Login page: checks the password (local, RADIUS or LDAP) and continues with TOTP."""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        auth_mode = request.form.get("auth_mode")
        

        if not username or not password:
            flash("Username and password required", "danger")
            return redirect(url_for("auth.login"))

        if len(username) > MAX_USERNAME_LENGTH:
            flash("Invalid login details!", "danger")
            return redirect(url_for("auth.login"))
        
        if auth_mode == "local":
            conn = get_db()
            cur = conn.cursor()
            
            try:
                sql = "SELECT password, totp_confirmed FROM user WHERE name = %s"
                cur.execute(sql, (username,))
                row = cur.fetchone()
                
                if row is None or not row[0]:
                    password_matches(DUMMY_PASSWORD_HASH, password)
                    logger.warning(f"Login attempt for non-existent or non-local user: {sanitize_log(username)} (IP: {get_real_ip()})")
                    audit("login.failed", username, "unknown user or no local password", user=username)
                    flash("Invalid login details!", "danger")
                    return redirect(url_for("auth.login"))
                
                db_hashed_password, totp_confirmed = row
                
                if password_matches(db_hashed_password, password):
                    session["pre_auth_user"] = username

                    if not totp_confirmed:  
                        return redirect(url_for("auth.totp_setup"))
                    else:
                        return redirect(url_for("auth.totp_verify"))

                logger.warning(f"Failed login attempt from IP: {get_real_ip()}")
                audit("login.failed", username, "wrong password", user=username)
                flash("Invalid login details!", "danger")
                
            except Exception as e:
                logger.error(f"Login error: {e}")
                flash("Login error occurred!", "danger")
            finally:
                cur.close()
                conn.close()
            
            return redirect(url_for("auth.login"))
        

        elif auth_mode == "ldap":
            return ldap_login(username, password)

        elif auth_mode == "radius":
            radius_cfg = load_radius_config()
            radius_secret = get_radius_secret()

            if not radius_cfg['server_host'] or not radius_secret:
                logger.error("RADIUS login attempted but RADIUS is not configured")
                flash("RADIUS is not configured. Contact your administrator.", "danger")
                return redirect(url_for("auth.login"))

            try:
                srv = make_radius_client(radius_cfg['server_host'], radius_cfg['server_port'],
                                         radius_secret, radius_cfg['timeout'])

                req = srv.CreateAuthPacket(
                    code=pyrad.packet.AccessRequest,
                    User_Name=username,
                    NAS_Identifier="NetPAC"
                )
                
                req["User-Password"] = req.PwCrypt(password)
                req.add_message_authenticator()

                reply = srv.SendPacket(req)

                if not radius_reply_is_authentic(req, reply, radius_secret):
                    logger.warning(f"RADIUS login rejected for '{sanitize_log(username)}': {RADIUS_MA_MISSING_HINT}")
                    audit("login.failed", username, "RADIUS reply without valid Message-Authenticator", user=username)
                    flash("Login error occurred!", "danger")
                    return redirect(url_for("auth.login"))
                
                if reply.code == pyrad.packet.AccessAccept:
                    return continue_directory_login(username, "radius")

                logger.warning(f"Failed login attempt from IP: {get_real_ip()}")
                audit("login.failed", username, "rejected by RADIUS", user=username)
                flash("Invalid login credentials", "danger")
                
            except RadiusTimeout:
                logger.error(f"RADIUS login failed: {RADIUS_TIMEOUT_HINT}")
                flash("Login error occurred!", "danger")
            except Exception as e:
                logger.error(f"RADIUS error: {e}")
                flash("Login error occurred!", "danger")
            
            return redirect(url_for("auth.login"))
    
    return render_template("login.html", radius_enabled=radius_is_configured(), ldap_enabled=ldap_is_configured())


def ldap_login(username, password):
    """Checks the password in the LDAP directory and continues with the account and TOTP."""

    config = load_ldap_config()
    if not config["server_url"]:
        logger.error("LDAP login attempted but LDAP is not configured")
        flash("LDAP is not configured. Contact your administrator.", "danger")
        return redirect(url_for("auth.login"))

    try:
        result = ldap_authenticate(config, get_ldap_bind_password(), username, password)
    except LdapError as e:
        logger.error(f"LDAP login failed: {ldap_error_text(e)}")
        flash("Login error occurred!", "danger")
        return redirect(url_for("auth.login"))
    except Exception as e:
        logger.error(f"LDAP error: {sanitize_log(repr(e))}")
        flash("Login error occurred!", "danger")
        return redirect(url_for("auth.login"))

    if result is None:
        logger.warning(f"Failed login attempt from IP: {get_real_ip()}")
        audit("login.failed", username, "rejected by LDAP", user=username)
        flash("Invalid login credentials", "danger")
        return redirect(url_for("auth.login"))
    if not result["allowed"]:
        logger.warning(f"LDAP login rejected for '{sanitize_log(username)}': not in the login group (IP: {get_real_ip()})")
        audit("login.failed", username, "not a member of the LDAP login group", user=username)
        flash("Invalid login credentials", "danger")
        return redirect(url_for("auth.login"))

    try:
        return continue_directory_login(username, "ldap", result["role"])
    except Exception as e:
        logger.error(f"LDAP login error: {sanitize_log(repr(e))}")
        flash("Login error occurred!", "danger")
        return redirect(url_for("auth.login"))


def continue_directory_login(username, method, role=None):
    """After RADIUS or LDAP accepted the password: finds or creates the account and continues with TOTP.

    role: the role from the LDAP groups, None to keep the role set in NetPAC (new accounts start as viewer).
    """

    label = "RADIUS" if method == "radius" else "LDAP"
    conn = get_db()
    cur = conn.cursor()
    try:
        # directory servers often ignore upper/lower case: another spelling must not get a new account,
        # it would come with its own TOTP setup
        cur.execute("SELECT name, method FROM user")
        username, other = match_directory_name(username, dict(cur.fetchall()), method)
        if other:
            logger.warning(f"{label} login rejected for '{sanitize_log(username)}': the account '{sanitize_log(other)}' exists (IP: {get_real_ip()})")
            audit("login.failed", username, f"{label} account already exists as {other}", user=username)
            flash(f"Your account already exists as '{other}' — log in with this name", "danger")
            return redirect(url_for("auth.login"))

        cur.execute("SELECT totp_confirmed, method, role, locked_reason FROM user WHERE name = %s", (username,))
        row = cur.fetchone()

        if row is not None and row[1] != method:
            logger.warning(f"{label} login rejected for '{sanitize_log(username)}': name belongs to a {sanitize_log(row[1])} account (IP: {get_real_ip()})")
            audit("login.failed", username, f"{label} name belongs to a {row[1]} account", user=username)
            flash("Invalid login credentials", "danger")
            return redirect(url_for("auth.login"))

        if row is None:
            cur.execute(
                "INSERT INTO user (name, password, method, role, totp_confirmed) VALUES (%s, NULL, %s, %s, FALSE)",
                (username, method, role or "viewer")
            )
            conn.commit()
            session["pre_auth_user"] = username
            return redirect(url_for("auth.totp_setup"))

        totp_confirmed, _, current_role, locked_reason = row
        if locked_reason and locked_reason.startswith(LDAP_LOCK_PREFIX):
            # the directory accepted the password just now, so the account is active there again
            cur.execute("UPDATE user SET locked_at = NULL, locked_reason = NULL WHERE name = %s", (username,))
            conn.commit()
            logger.info(f"LDAP user '{sanitize_log(username)}' unlocked by a successful login")
            audit("user.unlocked", username, "successful LDAP login", user=username)
        if role and role != current_role and username != PROTECTED_ADMIN:
            cur.execute("UPDATE user SET role = %s WHERE name = %s", (role, username))
            paused = pause_user_schedules(cur, username) if not role_at_least(role, "operator") else []
            tokens = delete_user_api_tokens(cur, username) if not may_use_api(username, role) else 0
            conn.commit()
            logger.info(f"Role of '{sanitize_log(username)}' set from {current_role} to {role} by the LDAP groups")
            audit("user.role", username, f"{current_role} -> {role} (LDAP groups)"
                  + (f", {len(paused)} schedule(s) paused" if paused else "")
                  + (f", {tokens} API token(s) deleted" if tokens else ""), user=username)

        session["pre_auth_user"] = username
        return redirect(url_for("auth.totp_verify" if totp_confirmed else "auth.totp_setup"))
    finally:
        cur.close()
        conn.close()


@bp.route("/totp/setup", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def totp_setup():
    """Shows the TOTP QR code and activates TOTP after the first valid code."""

    if "pre_auth_user" not in session:
        return redirect(url_for("auth.login"))

    username = session["pre_auth_user"]

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT totp_confirmed FROM user WHERE name = %s", (username,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if row is None:
        session.clear()
        return redirect(url_for("auth.login"))

    if row[0]:
        return redirect(url_for("auth.totp_verify"))

    if request.method == "POST":
        code = request.form.get("code", "")
        secret = session.get("totp_secret_temp")

        if not secret:
            return redirect(url_for("auth.totp_setup"))

        counter = match_totp_counter(secret, code)
        if counter is not None:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("""
                UPDATE user SET totp_secret = %s, totp_confirmed = TRUE, totp_last_counter = %s
                WHERE name = %s AND NOT COALESCE(totp_confirmed, FALSE)
            """, (encrypt_totp_secret(secret), counter, username))
            updated = cur.rowcount
            conn.commit()

            if updated != 1:
                cur.close()
                conn.close()
                session.clear()
                return redirect(url_for("auth.login"))

            cur.execute("SELECT method FROM user WHERE name = %s", (username,))
            row = cur.fetchone()
            method = row[0] if row else "unknown"
            
            cur.close()
            conn.close()

            session.pop("totp_secret_temp", None)
            session.pop("pre_auth_user", None)
            user = User(username)
            login_user(user)
            remember_auth_state(username)
            session.permanent = True
            logger.info(f"Successful TOTP setup and login: {sanitize_log(username)} (method: {method})")
            audit("login.success", username, f"TOTP set up, method: {method}", user=username)
            return redirect(url_for("dashboard.index"))
        
        else:
            flash("Invalid code, try again", "warning")

    if "totp_secret_temp" not in session:
        session["totp_secret_temp"] = pyotp.random_base32()

    secret = session["totp_secret_temp"]
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=username, issuer_name="NetPAC")

    favicon_url = url_for('static', filename='favicon.png', _external=True)
    uri += "&image=" + urllib.parse.quote(favicon_url, safe='')

    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template("totp_setup.html", qr_b64=qr_b64, secret=secret)


@bp.route("/totp/verify", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def totp_verify():
    """Checks the TOTP code and completes the login."""

    if "pre_auth_user" not in session:
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        if request.form.get("cancel"):
            session.clear()
            return redirect(url_for("auth.login"))

        code = request.form.get("code")
        username = session["pre_auth_user"]

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT totp_secret, method FROM user WHERE name = %s", (username,))
            row = cur.fetchone()

            totp_secret, needs_reencrypt = decrypt_totp_secret(row[0] if row else None)
            if not totp_secret:
                session.clear()
                if row and row[0]:
                    flash("Your two-factor secret can't be read on the server. Contact your administrator.", "danger")
                return redirect(url_for("auth.login"))

            method = row[1]
            code_ok = consume_totp_code(cur, username, totp_secret, code)
            conn.commit()

            if code_ok and needs_reencrypt:
                try:
                    cur.execute("UPDATE user SET totp_secret = %s WHERE name = %s", (encrypt_totp_secret(totp_secret), username))
                    conn.commit()
                    logger.info(f"TOTP secret of {sanitize_log(username)} migrated to encrypted storage")
                except Exception as e:
                    logger.error(f"Could not re-encrypt TOTP secret of {sanitize_log(username)}: {e}")
        finally:
            cur.close()
            conn.close()

        if code_ok:
            session.pop("pre_auth_user", None)
            user = User(username)
            login_user(user)
            remember_auth_state(username)
            session.permanent = True
            logger.info(f"Successful login: {sanitize_log(username)} (method: {method})")
            audit("login.success", username, f"method: {method}", user=username)
            return redirect(url_for("dashboard.index"))
        else:
            audit("login.failed", username, "wrong or reused TOTP code", user=username)
            flash("Invalid or already used code — wait for the next code", "danger")

    return render_template("totp_verify.html")


@bp.route("/totp/abort", methods=["POST"])
def totp_abort():
    """Aborts the login and clears the session."""

    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Logs out and clears the session."""

    audit("logout")
    try:
        revoke_session()
    except Exception as e:
        logger.error(f"The session could not be revoked at logout: {e}")
    logout_user()
    session.clear()
    flash("Logged out", "success")
    return redirect(url_for("auth.login"))
