# --------------------
#   Import library
# --------------------
from flask import render_template, request, redirect, url_for, flash, session, send_from_directory
from flask import g
from flask_login import login_user, login_required, logout_user, current_user
from pyrad.client import Timeout as RadiusTimeout
import pyrad.packet
import pymysql
import os
import markdown
from markupsafe import Markup
from werkzeug.exceptions import HTTPException
import uuid
import functools
import traceback
import base64
from datetime import date, timedelta
import pyotp
import qrcode
import io
import time
from flask import jsonify
import urllib
import urllib.parse
import urllib.request
import urllib.error
from validation import MAX_USERNAME_LENGTH
from host_vars import load_host_vars, dump_vars
from netbox_sync import load_data
from api_rules import hash_token, bearer_token, may_use_api, vars_to_dict, clean_host, clean_group
from netpacapp.core.config import APP_DIR, DEFAULT_PASSWORD
from netpacapp.core.db import get_db, run_startup_migrations
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.job_runner import JOB_TIMEOUT_SECONDS
from netpacapp.services.scheduling import start_scheduler_paused
from netpacapp.web.extensions import bcrypt, csrf, get_real_ip, limiter
from netpacapp.web.auth import User, audit, remember_auth_state
from netpacapp.core.totp import consume_totp_code, decrypt_totp_secret, encrypt_totp_secret, match_totp_counter
from netpacapp.web.radius import RADIUS_CAN_VERIFY_MA, RADIUS_ENFORCE_MA, RADIUS_MA_MISSING_HINT, RADIUS_TIMEOUT_HINT, get_radius_secret, load_radius_config, make_radius_client, radius_reply_is_authentic
from netpacapp.web.factory import create_app


# --------------------
#   Flask application (configuration and extensions: netpacapp/web)
# --------------------
app = create_app()
DUMMY_PASSWORD_HASH = bcrypt.generate_password_hash(uuid.uuid4().hex).decode('utf-8')


# --------------------
#   Define Radius
# --------------------


if not RADIUS_ENFORCE_MA and not RADIUS_CAN_VERIFY_MA:
    logger.warning("The installed pyrad version can't verify the Message-Authenticator of RADIUS replies "
                   "(BlastRADIUS, CVE-2024-3596). Update pyrad to close this.")


# --------------------
#   Database migrations
# --------------------
run_startup_migrations()
start_scheduler_paused()


# --------------------
#   Login route
# --------------------
@app.route("/", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    """Login page: checks the password (local or RADIUS) and continues with TOTP."""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        auth_mode = request.form.get("auth_mode")
        

        if not username or not password:
            flash("Username and password required", "danger")
            return redirect(url_for("login"))

        if len(username) > MAX_USERNAME_LENGTH:
            flash("Invalid login details!", "danger")
            return redirect(url_for("login"))
        
        if auth_mode == "local":
            conn = get_db()
            cur = conn.cursor()
            
            try:
                sql = "SELECT password, totp_confirmed FROM user WHERE name = %s"
                cur.execute(sql, (username,))
                row = cur.fetchone()
                
                if row is None or not row[0]:
                    bcrypt.check_password_hash(DUMMY_PASSWORD_HASH, password)
                    logger.warning(f"Login attempt for non-existent or non-local user: {sanitize_log(username)} (IP: {get_real_ip()})")
                    audit("login.failed", username, "unknown user or no local password", user=username)
                    flash("Invalid login details!", "danger")
                    return redirect(url_for("login"))
                
                db_hashed_password, totp_confirmed = row
                
                if bcrypt.check_password_hash(db_hashed_password, password):
                    session["pre_auth_user"] = username

                    if not totp_confirmed:  
                        return redirect(url_for("totp_setup"))
                    else:
                        return redirect(url_for("totp_verify"))

                logger.warning(f"Failed login attempt from IP: {get_real_ip()}")
                audit("login.failed", username, "wrong password", user=username)
                flash("Invalid login details!", "danger")
                
            except Exception as e:
                logger.error(f"Login error: {e}")
                flash("Login error occurred!", "danger")
            finally:
                cur.close()
                conn.close()
            
            return redirect(url_for("login"))
        

        elif auth_mode == "radius":
            radius_cfg = load_radius_config()
            radius_secret = get_radius_secret()

            if not radius_cfg['server_host'] or not radius_secret:
                logger.error("RADIUS login attempted but RADIUS is not configured")
                flash("RADIUS is not configured. Contact your administrator.", "danger")
                return redirect(url_for("login"))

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
                    return redirect(url_for("login"))
                
                if reply.code == pyrad.packet.AccessAccept:
                    conn = get_db()
                    cur = conn.cursor()
                    
                    try:
                        cur.execute("SELECT totp_confirmed, method FROM user WHERE name = %s", (username,))
                        row = cur.fetchone()

                        if row is not None and row[1] != 'radius':
                            logger.warning(f"RADIUS login rejected for '{sanitize_log(username)}': name belongs to a {sanitize_log(row[1])} account (IP: {get_real_ip()})")
                            audit("login.failed", username, f"RADIUS name belongs to a {row[1]} account", user=username)
                            flash("Invalid login credentials", "danger")
                            return redirect(url_for("login"))

                        session["pre_auth_user"] = username

                        if row is None:
                            cur.execute(
                                "INSERT INTO user (name, password, method, totp_confirmed) VALUES (%s, NULL, 'radius', FALSE)",
                                (username,)
                            )
                            conn.commit()
                            return redirect(url_for("totp_setup"))

                        totp_confirmed = row[0]

                        if totp_confirmed:
                            return redirect(url_for("totp_verify"))
                        else:
                            return redirect(url_for("totp_setup"))

                    finally:
                        cur.close()
                        conn.close()
                
                logger.warning(f"Failed login attempt from IP: {get_real_ip()}")
                audit("login.failed", username, "rejected by RADIUS", user=username)
                flash("Invalid login credentials", "danger")
                
            except RadiusTimeout:
                logger.error(f"RADIUS login failed: {RADIUS_TIMEOUT_HINT}")
                flash("Login error occurred!", "danger")
            except Exception as e:
                logger.error(f"RADIUS error: {e}")
                flash("Login error occurred!", "danger")
            
            return redirect(url_for("login"))
    
    return render_template("login.html")


# --------------------
#   TOTP setup route
# --------------------
@app.route("/totp/setup", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def totp_setup():
    """Shows the TOTP QR code and activates TOTP after the first valid code."""

    if "pre_auth_user" not in session:
        return redirect(url_for("login"))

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
        return redirect(url_for("login"))

    if row[0]:
        return redirect(url_for("totp_verify"))

    if request.method == "POST":
        code = request.form.get("code", "")
        secret = session.get("totp_secret_temp")

        if not secret:
            return redirect(url_for("totp_setup"))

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
                return redirect(url_for("login"))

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
            return redirect(url_for("dashboard"))
        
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


# ------------------------
#   TOTP for existing user
# ------------------------
@app.route("/totp/verify", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def totp_verify():
    """Checks the TOTP code and completes the login."""

    if "pre_auth_user" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        if request.form.get("cancel"):
            session.clear()
            return redirect(url_for("login"))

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
                return redirect(url_for("login"))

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
            return redirect(url_for("dashboard"))
        else:
            audit("login.failed", username, "wrong or reused TOTP code", user=username)
            flash("Invalid or already used code — wait for the next code", "danger")

    return render_template("totp_verify.html")


# --------------------
#   TOTP abort
# --------------------
@app.route("/totp/abort", methods=["POST"])
def totp_abort():
    """Aborts the login and clears the session."""

    session.clear()
    return redirect(url_for("login"))


# --------------------
#   Favicon
# --------------------
@app.route('/favicon.ico')
def favicon():
    """Serves the favicon."""

    return send_from_directory(os.path.join(app.root_path, 'static'),'favicon.ico', mimetype='image/vnd.microsoft.icon')


# --------------------
#   Dashboard route
# --------------------
@app.route("/dashboard")
@login_required
def dashboard():
    """Dashboard with job statistics and charts."""

    def load_md(filename):
        """Loads a Markdown file from static/ as HTML."""

        path = os.path.join(APP_DIR, "static", filename)
        try:
            with open(path, "r") as f:
                return markdown.markdown(f.read(), extensions=['fenced_code', 'tables'])
        except FileNotFoundError:
            return ""

    md_python = load_md("dashboard_python.md")
    md_ansible = load_md("dashboard_ansible.md")

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM hosts")
    all_hosts = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM host_groups")
    all_groups = cur.fetchone()[0]

    cur.execute("""
        SELECT DATE(started_at) as day, job_type, COUNT(*) as count
        FROM history_jobs
        WHERE started_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY DATE(started_at), job_type
        ORDER BY day ASC
    """)
    jobs_per_day_raw = cur.fetchall()

    cur.execute("""
        SELECT status, job_type, COUNT(*) as count
        FROM history_jobs
        GROUP BY status, job_type
    """)
    status_raw = cur.fetchall()

    cur.execute("""
        SELECT script_name, COUNT(*) as count
        FROM history_jobs
        WHERE job_type = 'python' OR job_type IS NULL
        GROUP BY script_name
        ORDER BY count DESC
        LIMIT 5
    """)
    top_scripts = cur.fetchall()

    cur.execute("""
        SELECT script_name, COUNT(*) as count
        FROM history_jobs
        WHERE job_type = 'ansible'
        GROUP BY script_name
        ORDER BY count DESC
        LIMIT 5
    """)
    top_playbooks = cur.fetchall()

    cur.execute("""
        SELECT job_id, script_name, started_at, job_type
        FROM history_jobs
        WHERE status = 'failed'
        ORDER BY started_at DESC
        LIMIT 5
    """)
    last_failed = cur.fetchall()

    cur.close()
    conn.close()

    days = [(date.today() - timedelta(days=i)).strftime('%Y-%m-%d') for i in range(6, -1, -1)]
    jobs_per_day = {d: {'python': 0, 'ansible': 0} for d in days}
    for row in jobs_per_day_raw:
        day = str(row[0])
        jtype = row[1] or 'python'
        if day in jobs_per_day:
            jobs_per_day[day][jtype] = row[2]

    stats = {
        'python': {'completed': 0, 'failed': 0, 'timeout': 0},
        'ansible': {'completed': 0, 'failed': 0, 'timeout': 0}
    }
    for row in status_raw:
        jtype = row[1] or 'python'
        if jtype in stats and row[0] in stats[jtype]:
            stats[jtype][row[0]] = row[2]

    return render_template("dashboard.html",
        md_python=md_python,
        md_ansible=md_ansible,
        all_hosts=all_hosts,
        all_groups=all_groups,
        days=days,
        jobs_per_day=jobs_per_day,
        stats=stats,
        top_scripts=top_scripts,
        top_playbooks=top_playbooks,
        last_failed=last_failed
    )


# --------------------
#   Groups route
# --------------------


# Columns of the host list: 0 id, 1 hostname, 2 description, 3 active, 4 type, 5 host vars, 6 NetBox data, 7 missing in NetBox


# ---------------------
#   REST API (hosts and groups only)
# ---------------------
API_RATE_LIMIT = "120 per minute"


def api_error(status, message):
    """Returns a JSON error response."""

    return jsonify({"error": message}), status


def api_audit(action, target, details=None):
    """Writes an audit log entry for a change made with an API token."""

    note = f"API token '{g.api_token}'"
    audit(action, target, f"{note}, {details}" if details else note, user=g.api_user)


def api_token_required(view):
    """Allows an API route only with a valid, unexpired token of a user who may use the API right now."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        """Checks the Bearer token before running the view."""

        token = bearer_token(request.headers.get("Authorization"))
        if not token:
            return api_error(401, "Missing API token — send 'Authorization: Bearer nppat-…'")

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT token_id, name, username, expires_at > NOW() FROM api_tokens WHERE token_hash = %s",
                        (hash_token(token),))
            row = cur.fetchone()
            role = None
            if row:
                cur.execute("SELECT role FROM user WHERE name = %s", (row[2],))
                user_row = cur.fetchone()
                role = user_row[0] if user_row else None
                if row[3] and may_use_api(row[2], role):
                    cur.execute("UPDATE api_tokens SET last_used_at = NOW(), last_used_ip = %s WHERE token_id = %s",
                                (get_real_ip(), row[0]))
        finally:
            cur.close()
            conn.close()

        if not row:
            logger.warning(f"API request with an unknown token from {get_real_ip()}")
            return api_error(401, "Invalid API token")
        if not row[3]:
            return api_error(401, "API token has expired")
        if not may_use_api(row[2], role):
            audit("access.denied", request.endpoint, f"API token '{row[1]}', role {role or 'deleted'}", user=row[2])
            return api_error(403, "Only operators and admins may use the API, not the local user admin")

        g.api_token, g.api_user = row[1], row[2]
        return view(*args, **kwargs)
    return wrapper


def api_json_body():
    """Returns the JSON body of the request, or None if it isn't valid JSON."""

    return request.get_json(silent=True)


# GROUP_CONCAT stops at 1024 bytes by default, which cuts the host list of large groups
API_GROUP_CONCAT_MAX_LEN = 16 * 1024 * 1024


def api_load_hosts(cur, where="", params=()):
    """Returns hosts as API dicts; 'where' is a fixed SQL condition with placeholders."""

    cur.execute("SET SESSION group_concat_max_len = %s", (API_GROUP_CONCAT_MAX_LEN,))
    cur.execute(f"""
        SELECT h.host_id, h.hostname, h.description, h.is_active,
               COALESCE(GROUP_CONCAT(g.name ORDER BY g.name SEPARATOR ','), ''),
               h.type, h.host_vars, h.netbox_data, h.netbox_missing
        FROM hosts h
        LEFT JOIN host_group_membership m ON h.host_id = m.host_id
        LEFT JOIN host_groups g ON m.group_id = g.group_id
        {where}
        GROUP BY h.host_id, h.hostname, h.description, h.is_active, h.type, h.host_vars, h.netbox_data, h.netbox_missing
        ORDER BY h.hostname
    """, params)
    return [{"id": r[0], "hostname": r[1], "description": r[2] or "", "is_active": bool(r[3]),
             "groups": [name for name in r[4].split(",") if name], "type": r[5], "vars": load_host_vars(r[6]),
             "netbox": {**load_data(r[7]), "missing": bool(r[8])} if r[5] == "netbox" else None}
            for r in cur.fetchall()]


def api_load_host(cur, hostname):
    """Returns one host as API dict, or None."""

    hosts = api_load_hosts(cur, "WHERE h.hostname = %s", (hostname,))
    return hosts[0] if hosts else None


def api_load_groups(cur, where="", params=()):
    """Returns groups as API dicts; 'where' is a fixed SQL condition with placeholders."""

    cur.execute("SET SESSION group_concat_max_len = %s", (API_GROUP_CONCAT_MAX_LEN,))
    cur.execute(f"""
        SELECT g.group_id, g.name, g.ansible_vars,
               COALESCE(GROUP_CONCAT(h.hostname ORDER BY h.hostname SEPARATOR ','), '')
        FROM host_groups g
        LEFT JOIN host_group_membership m ON g.group_id = m.group_id
        LEFT JOIN hosts h ON m.host_id = h.host_id
        {where}
        GROUP BY g.group_id, g.name, g.ansible_vars
        ORDER BY g.name
    """, params)
    return [{"id": r[0], "name": r[1], "ansible_vars": vars_to_dict(r[2]),
             "hosts": [name for name in r[3].split(",") if name]} for r in cur.fetchall()]


def api_load_group(cur, name):
    """Returns one group as API dict, or None."""

    groups = api_load_groups(cur, "WHERE g.name = %s", (name,))
    return groups[0] if groups else None


def api_group_ids(cur, names):
    """Returns (group ids, unknown names) for a list of group names."""

    if not names:
        return [], []
    placeholders = ", ".join(["%s"] * len(names))
    cur.execute(f"SELECT name, group_id FROM host_groups WHERE name IN ({placeholders})", names)
    found = {name.lower(): group_id for name, group_id in cur.fetchall()}
    return list(found.values()), [name for name in names if name.lower() not in found]


def api_set_host_groups(cur, host_id, group_ids):
    """Replaces the groups of a host."""

    cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
    for group_id in group_ids:
        cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, group_id))


@app.route("/api/v1/hosts", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_list_hosts():
    """API: lists all hosts, optionally of one group (?group=name)."""

    group = request.args.get("group", "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        if not group:
            return jsonify(api_load_hosts(cur))
        if not api_load_group(cur, group):
            return api_error(404, f"Group '{group}' not found")
        return jsonify(api_load_hosts(cur, """
            WHERE h.host_id IN (SELECT m2.host_id FROM host_group_membership m2
                                JOIN host_groups g2 ON m2.group_id = g2.group_id WHERE g2.name = %s)
        """, (group,)))
    finally:
        cur.close()
        conn.close()


@app.route("/api/v1/hosts", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_create_host():
    """API: creates a host."""

    values, error = clean_host(api_json_body())
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        if api_load_host(cur, values["hostname"]):
            return api_error(409, f"Host '{values['hostname']}' already exists")
        group_ids, unknown = api_group_ids(cur, values["groups"])
        if unknown:
            return api_error(400, f"Unknown group(s): {', '.join(unknown)}")

        conn.begin()
        cur.execute("INSERT INTO hosts (hostname, type, description, host_vars, is_active) VALUES (%s, 'netpac', %s, %s, %s)",
                    (values["hostname"], values["description"], dump_vars(values["vars"]) or None, values["is_active"]))
        api_set_host_groups(cur, cur.lastrowid, group_ids)
        conn.commit()
        host = api_load_host(cur, values["hostname"])
    except pymysql.IntegrityError:
        conn.rollback()
        return api_error(409, f"Host '{values['hostname']}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Host '{sanitize_log(host['hostname'])}' added via API by {g.api_user}")
    api_audit("host.create", host["hostname"], f"groups: {host['groups']}")
    response = jsonify(host)
    response.status_code = 201
    response.headers["Location"] = url_for("api_get_host", hostname=host["hostname"])
    return response


@app.route("/api/v1/hosts/<hostname>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_get_host(hostname):
    """API: returns one host."""

    conn = get_db()
    cur = conn.cursor()
    try:
        host = api_load_host(cur, hostname)
    finally:
        cur.close()
        conn.close()
    return jsonify(host) if host else api_error(404, f"Host '{hostname}' not found")


@app.route("/api/v1/hosts/<hostname>", methods=["PATCH"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_update_host(hostname):
    """API: changes hostname, description, groups or status of a host (only the fields sent)."""

    values, error = clean_host(api_json_body(), partial=True)
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        host = api_load_host(cur, hostname)
        if not host:
            return api_error(404, f"Host '{hostname}' not found")
        if host["type"] == "netbox":
            locked = [field for field in ("hostname", "description") if field in values and values[field] != host[field]]
            if locked:
                return api_error(409, f"{' and '.join(locked)} of '{host['hostname']}' come from NetBox and can't be changed here")
        new_name = values.get("hostname", host["hostname"])
        existing = api_load_host(cur, new_name)
        if existing and existing["id"] != host["id"]:
            return api_error(409, f"Host '{new_name}' already exists")
        group_ids, unknown = api_group_ids(cur, values.get("groups", []))
        if unknown:
            return api_error(400, f"Unknown group(s): {', '.join(unknown)}")

        conn.begin()
        cur.execute("UPDATE hosts SET hostname = %s, description = %s, is_active = %s WHERE host_id = %s",
                    (new_name, values.get("description", host["description"]),
                     values.get("is_active", host["is_active"]), host["id"]))
        if "groups" in values:
            api_set_host_groups(cur, host["id"], group_ids)
        if "vars" in values:
            cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (dump_vars(values["vars"]) or None, host["id"]))
        conn.commit()
        updated = api_load_host(cur, new_name)
    except pymysql.IntegrityError:
        conn.rollback()
        return api_error(409, f"Host '{values.get('hostname')}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Host '{sanitize_log(hostname)}' updated via API by {g.api_user}")
    api_audit("host.update", hostname, f"changed: {', '.join(sorted(values))}")
    return jsonify(updated)


@app.route("/api/v1/hosts/<hostname>", methods=["DELETE"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_delete_host(hostname):
    """API: deletes a host."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT type, netbox_missing FROM hosts WHERE hostname = %s", (hostname,))
        row = cur.fetchone()
        if row and row[0] == "netbox" and not row[1]:
            return api_error(409, f"'{hostname}' is managed by NetBox and can only be deleted once it is no longer in NetBox")
        cur.execute("DELETE FROM hosts WHERE hostname = %s", (hostname,))
        deleted = cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if not deleted:
        return api_error(404, f"Host '{hostname}' not found")
    logger.info(f"Host '{sanitize_log(hostname)}' deleted via API by {g.api_user}")
    api_audit("host.delete", hostname)
    return "", 204


@app.route("/api/v1/groups", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_list_groups():
    """API: lists all groups with their variables and hosts."""

    conn = get_db()
    cur = conn.cursor()
    try:
        return jsonify(api_load_groups(cur))
    finally:
        cur.close()
        conn.close()


@app.route("/api/v1/groups", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_create_group():
    """API: creates a group."""

    values, error = clean_group(api_json_body())
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (values["name"], values["ansible_vars"]))
        conn.commit()
        group = api_load_group(cur, values["name"])
    except pymysql.IntegrityError:
        return api_error(409, f"Group '{values['name']}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Group '{sanitize_log(group['name'])}' created via API by {g.api_user}")
    api_audit("group.create", group["name"])
    response = jsonify(group)
    response.status_code = 201
    response.headers["Location"] = url_for("api_get_group", name=group["name"])
    return response


@app.route("/api/v1/groups/<name>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_get_group(name):
    """API: returns one group."""

    conn = get_db()
    cur = conn.cursor()
    try:
        group = api_load_group(cur, name)
    finally:
        cur.close()
        conn.close()
    return jsonify(group) if group else api_error(404, f"Group '{name}' not found")


@app.route("/api/v1/groups/<name>", methods=["PATCH"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_update_group(name):
    """API: replaces the Ansible variables of a group."""

    values, error = clean_group(api_json_body(), partial=True)
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        group = api_load_group(cur, name)
        if not group:
            return api_error(404, f"Group '{name}' not found")
        cur.execute("UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s", (values["ansible_vars"], group["id"]))
        conn.commit()
        updated = api_load_group(cur, group["name"])
    finally:
        cur.close()
        conn.close()

    logger.info(f"Group '{sanitize_log(name)}' updated via API by {g.api_user}")
    api_audit("group.update", group["name"])
    return jsonify(updated)


@app.route("/api/v1/groups/<name>", methods=["DELETE"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def api_delete_group(name):
    """API: deletes a group (its hosts stay, they only leave the group)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM host_groups WHERE name = %s", (name,))
        deleted = cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if not deleted:
        return api_error(404, f"Group '{name}' not found")
    logger.info(f"Group '{sanitize_log(name)}' deleted via API by {g.api_user}")
    api_audit("group.delete", name)
    return "", 204


# ---------------------
#   Server error route
# ---------------------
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


@app.errorhandler(Exception)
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


# ---------------------
#   Default checks
# ---------------------
@app.before_request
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

@app.before_request
def check_long_running_jobs():
    """Warns about jobs running longer than 3 hours (at most once per minute)."""

    if request.endpoint in (None, 'static', 'favicon', 'apple_touch_icon', 'history.job_status', 'playbooks.raw_graph'):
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


# ---------------------
#   Icon check
# ---------------------
@app.route('/apple-touch-icon.png')
@app.route('/apple-touch-icon-precomposed.png')
def apple_touch_icon():
    """Serves the Apple touch icon."""

    return send_from_directory(app.static_folder, 'apple-touch-icon.png')


# ---------------------
#   Logout route
# ---------------------
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Logs out and clears the session."""

    audit("logout")
    logout_user()
    session.clear()
    flash("Logged out", "success")
    return redirect(url_for("login"))
