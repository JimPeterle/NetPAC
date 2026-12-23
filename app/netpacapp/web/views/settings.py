"""Settings page with its tabs and the settings without their own area: Git, logs, retention, NetBox, RADIUS, LDAP."""

import os
import re
import subprocess
from datetime import datetime

import pyrad.packet
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from pyrad.client import Timeout as RadiusTimeout
from werkzeug.utils import secure_filename

from netpacapp.core.config import BACKUP_DIR
from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_app_setting, get_db, set_app_setting
from netpacapp.core.ldap_rules import read_ldap_form
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.paths import is_safe_path
from netpacapp.core.redaction import hide_url_login
from netpacapp.core.roles import PROTECTED_ADMIN, ROLE_LABELS, ROLE_LEVELS
from netpacapp.core.validation import same_server
from netpacapp.services.git_jobs import AUTO_SYNC_CHOICES, auto_sync_minutes, last_git_syncs, queue_git_sync
from netpacapp.services.git_repos import (check_repo_name, get_git_repo, load_git_repos, remove_checkout, repo_usage,
                                          suggest_repo_name)
from netpacapp.services.housekeeping import get_history_retention_days
from netpacapp.services.job_secrets import load_secret_backends
from netpacapp.services.ldap_directory import (LDAP_COLUMNS, LdapError, get_ldap_bind_password, ldap_authenticate, ldap_error_text,
                                           load_ldap_config)
from netpacapp.services.ldap_users import check_ldap_users, last_ldap_check, unlock_ldap_users
from netpacapp.services.metrics import METRICS_ENABLED_SETTING, METRICS_TOKEN_SETTING
from netpacapp.services.monitoring import get_ssl_info
from netpacapp.services.netbox import count_netbox_hosts, disconnect_netbox, load_netbox_settings
from netpacapp.services.netbox_sync import FILTER_KEYS, clean_token, clean_url, format_platform_map, parse_filter, parse_platform_map
from netpacapp.services.notifications import NOTIFY_EVENTS, load_notification_settings
from netpacapp.services.retention import HISTORY_RETENTION_SETTING, parse_retention_days
from netpacapp.services.secret_backends import BACKEND_TYPES, VAULT_AUTH_METHODS
from netpacapp.web.api_rules import TOKEN_DAYS, may_use_api
from netpacapp.web.auth import audit, role_required
from netpacapp.web.radius import (RADIUS_MA_MISSING_HINT, RADIUS_TIMEOUT_HINT, get_radius_secret, load_radius_config,
                                  make_radius_client, radius_reply_is_authentic)
from netpacapp.web.templating import new_design
from netpacapp.web.views.notifications import load_notification_rules

bp = Blueprint("settings", __name__)


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def index():
    """Settings page with all tabs."""

    active_tab = request.args.get("tab", "user")
    is_admin = current_user.has_role("admin")
    if not is_admin and not (active_tab in ("netbox", "tokens") and current_user.has_role("operator")):
        active_tab = "user"
    if active_tab in ("users", "tokens") and not new_design():
        # only the new design has pages of their own for them
        active_tab = "user"

    log_dir = "/var/log/netpac"
    log_files = []

    try:
        if is_admin and os.path.exists(log_dir):
            for filename in os.listdir(log_dir):
                if filename.endswith('.log'):
                    file_path = os.path.join(log_dir, filename)
                    stat_info = os.stat(file_path)
                    log_files.append({
                        'name': filename,
                        'size': stat_info.st_size,
                        'modified': datetime.fromtimestamp(stat_info.st_mtime)
                    })

            log_files.sort(key=lambda x: x['modified'], reverse=True)
    except Exception as e:
        logger.error(f"Error listing logs: {e}")

    backup_files = []
    try:
        if is_admin and os.path.exists(BACKUP_DIR):
            for filename in os.listdir(BACKUP_DIR):
                if filename.endswith('.sql'):
                    file_path = os.path.join(BACKUP_DIR, filename)
                    stat_info = os.stat(file_path)
                    backup_files.append({
                        'name': filename,
                        'size': stat_info.st_size,
                        'modified': datetime.fromtimestamp(stat_info.st_mtime),
                        'type': 'hosts' if 'hosts_backup' in filename else 'full'
                    })
            backup_files.sort(key=lambda x: x['modified'], reverse=True)
    except Exception as e:
        logger.error(f"Error listing backups: {e}")

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT method FROM user WHERE name = %s", (current_user.id,))
    row = cur.fetchone()
    user_method = row[0] if row else None

    users = []
    if is_admin:
        cur.execute("SELECT name, method, role, locked_reason FROM user ORDER BY name = %s DESC, name", (PROTECTED_ADMIN,))
        users = [{"name": r[0], "method": r[1] or "local", "role": "admin" if r[0] == PROTECTED_ADMIN else r[2],
                  "locked": r[3]} for r in cur.fetchall()]

    # API tokens: admins see all and create them for everyone allowed, operators manage their own
    can_use_api = may_use_api(current_user.id, current_user.role)
    api_tokens = []
    if is_admin or can_use_api:
        sql = """SELECT token_id, username, name, prefix, created_by, created_at, expires_at, last_used_at,
                        expires_at <= NOW(), allow_jobs FROM api_tokens"""
        if is_admin:
            cur.execute(sql + " ORDER BY username, created_at DESC")
        else:
            cur.execute(sql + " WHERE username = %s ORDER BY created_at DESC", (current_user.id,))
        api_tokens = [{"id": r[0], "username": r[1], "name": r[2], "prefix": r[3], "created_by": r[4],
                       "created_at": r[5], "expires_at": r[6], "last_used_at": r[7], "expired": bool(r[8]),
                       "allow_jobs": bool(r[9])}
                      for r in cur.fetchall()]
    api_token_users = [u["name"] for u in users if may_use_api(u["name"], u["role"])]

    cur.close()
    conn.close()

    git_repos = load_git_repos_with_state() if is_admin else []
    radius_config = load_radius_config() if is_admin else {}
    ldap_config = {**load_ldap_config(), "last_check": last_ldap_check()} if is_admin else {}
    ssl_info_data = get_ssl_info() if is_admin else {}
    notification_config = load_notification_settings() if is_admin else {}
    notification_rules = load_notification_rules() if is_admin else []
    history_retention_days = get_history_retention_days() if is_admin else None
    metrics_config = {}
    if is_admin:
        metrics_config = {"enabled": get_app_setting(METRICS_ENABLED_SETTING) == "1",
                          "token_set": bool(get_app_setting(METRICS_TOKEN_SETTING)),
                          "url": request.url_root.rstrip("/") + "/metrics",
                          "host": request.host,
                          "new_token": session.pop("new_metrics_token", None)}
    secret_backends, edit_backend = [], None
    if is_admin:
        conn = get_db()
        cur = conn.cursor()
        try:
            secret_backends = load_secret_backends(cur)
            cur.execute("SELECT backend_id, COUNT(*) FROM secrets WHERE backend_id IS NOT NULL GROUP BY backend_id")
            usage = dict(cur.fetchall())
        finally:
            cur.close()
            conn.close()
        for backend in secret_backends:
            backend["secret_count"] = usage.get(backend["backend_id"], 0)
        edit_id = request.args.get("edit_backend", type=int)
        edit_backend = next((b for b in secret_backends if b["backend_id"] == edit_id), None)

    return render_template("settings.html", history_retention_days=history_retention_days,
                        secret_backends=secret_backends, edit_backend=edit_backend, backend_types=BACKEND_TYPES,
                        metrics_config=metrics_config,
                        vault_auth_methods=VAULT_AUTH_METHODS, logs=log_files, git_repos=git_repos, auto_sync_labels=AUTO_SYNC_LABELS,
                        user_method=user_method, users=users, backups=backup_files,
                        active_tab=active_tab, radius_config=radius_config, ldap_config=ldap_config, ssl_info=ssl_info_data,
                        notification_config=notification_config, notification_rules=notification_rules,
                        notify_statuses=NOTIFY_EVENTS, is_admin=is_admin, roles=list(ROLE_LEVELS),
                        protected_admin=PROTECTED_ADMIN, can_use_api=can_use_api, api_tokens=api_tokens,
                        api_token_users=api_token_users, api_token_days=TOKEN_DAYS,
                        new_api_token=session.pop("new_api_token", None),
                        api_base_url=request.url_root.rstrip("/") + "/api/v1",
                        netbox_config=load_netbox_settings() if current_user.has_role("operator") else {},
                        netbox_host_count=count_netbox_hosts() if current_user.has_role("operator") else 0)


AUTO_SYNC_LABELS = {0: "Off", 15: "Every 15 minutes", 30: "Every 30 minutes", 60: "Every hour", 360: "Every 6 hours",
                    1440: "Once a day"}


def load_git_repos_with_state():
    """The repositories with their last sync and how many templates and schedules use them."""

    repos = load_git_repos()
    if not repos:
        return repos
    last = last_git_syncs()
    conn = get_db()
    cur = conn.cursor()
    try:
        for repo in repos:
            repo["last_sync"] = last.get(repo["name"])
            repo["usage"] = repo_usage(cur, repo["name"])
            repo["auto_sync_minutes"] = auto_sync_minutes(repo)
    finally:
        cur.close()
        conn.close()
    return repos


def git_tab():
    return redirect(url_for("settings.index", tab="git"))


def read_git_form(existing):
    """Checks the repository form; returns (values, error message). existing: the repository being edited or None."""

    repo_url = request.form.get("repo_url", "").strip()
    branch = request.form.get("branch", "main").strip() or "main"
    token_input = request.form.get("access_token", "").strip()

    if not repo_url:
        return None, "The repo URL cannot be empty"
    if not repo_url.startswith("https://"):
        return None, "The URL must begin with https://"
    if hide_url_login(repo_url) != repo_url:
        return None, "The URL must not contain login data — enter the access token in its own field"
    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9_\-/.]*\Z', branch):
        return None, "Invalid branch name"
    try:
        auto_minutes = int(request.form.get("auto_sync_minutes", "0") or 0)
    except ValueError:
        auto_minutes = -1
    if auto_minutes not in AUTO_SYNC_CHOICES:
        return None, "Invalid interval for the automatic sync"

    token_encrypted = existing["token_encrypted"] if existing else None
    if token_input:
        if not encryption.is_available():
            return None, "Encryption is not available – The token cannot be saved"
        try:
            token_encrypted = encryption.encrypt(token_input)
        except Exception as e:
            logger.error(f"Error encrypting git token: {e}")
            return None, "Error encrypting git token"

    # A saved token is only for the server it was entered for
    drop_token = bool(token_encrypted) and not token_input and not same_server(repo_url, existing and existing["repo_url"])
    if drop_token:
        token_encrypted = None
    return {"repo_url": repo_url, "branch": branch, "token_encrypted": token_encrypted, "auto_sync_minutes": auto_minutes,
            "install_requirements": request.form.get("install_requirements") == "on", "token_dropped": drop_token}, None


def render_git_repo_page(repo, values=None):
    """The page to add (repo None) or edit a repository; values: what the user entered when saving failed."""

    form = dict(repo or {"name": "", "repo_url": "", "branch": "main", "token_encrypted": None, "auto_sync_minutes": 0,
                         "install_requirements": False})
    if values:
        form.update(values)
        form["install_requirements"] = values.get("install_requirements") in ("on", True)
    return render_template("git_repo_edit.html", repo=repo, form=form, auto_sync_labels=AUTO_SYNC_LABELS)


@bp.route("/settings/git/new", methods=["GET", "POST"])
@login_required
@role_required("admin", tab="git")
def new_git_repo():
    """Adds a repository; it is checked out to git-<name> by its first sync."""

    if request.method == "GET":
        return render_git_repo_page(None)

    taken = {repo["name"] for repo in load_git_repos()}
    name = request.form.get("name", "").strip() or suggest_repo_name(request.form.get("repo_url", ""), taken)
    values, error = read_git_form(None)
    error = error or check_repo_name(name, taken)
    if error:
        flash(error, "danger")
        return render_git_repo_page(None, {**request.form.to_dict(), "name": name})

    # nothing of an earlier repository with this name may stay (e.g. collections it installed)
    remove_checkout(name)
    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            INSERT INTO git_repos (name, repo_url, branch, token_encrypted, auto_sync_minutes, install_requirements)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (name, values["repo_url"], values["branch"], values["token_encrypted"], values["auto_sync_minutes"],
              values["install_requirements"]))
        job_id, _ = queue_git_sync(cur, current_user.id, "manual", name)
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Git repository could not be added: {e}")
        flash("The repository could not be added", "danger")
        return render_git_repo_page(None, {**request.form.to_dict(), "name": name})
    finally:
        cur.close()
        conn.close()

    audit("git.repo_add", name, f"{values['repo_url']} @ {values['branch']}")
    flash(f"Repository '{name}' added — the first sync runs as job #{job_id} and checks it out to git-{name}", "success")
    return git_tab()


@bp.route("/settings/git/<name>/edit", methods=["GET", "POST"])
@login_required
@role_required("admin", tab="git")
def edit_git_repo(name):
    """Changes URL, branch, token and automatic sync of a repository; the name stays."""

    repo = get_git_repo(name)
    if not repo:
        flash("This repository no longer exists", "warning")
        return git_tab()
    if request.method == "GET":
        return render_git_repo_page(repo)

    values, error = read_git_form(repo)
    if error:
        flash(error, "danger")
        return render_git_repo_page(repo, request.form.to_dict())

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            UPDATE git_repos SET repo_url = %s, branch = %s, token_encrypted = %s, auto_sync_minutes = %s,
                   install_requirements = %s WHERE name = %s
        """, (values["repo_url"], values["branch"], values["token_encrypted"], values["auto_sync_minutes"],
              values["install_requirements"], name))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    name = repo["name"]
    auto = f"{values['auto_sync_minutes']} min" if values["auto_sync_minutes"] else "off"
    logger.info(f"Git repository '{sanitize_log(name)}' saved by {current_user.id}: {sanitize_log(values['repo_url'])} @ {sanitize_log(values['branch'])}")
    audit("git.config_save", name, f"{values['repo_url']}, branch: {values['branch']}, automatic sync: {auto}, "
          f"requirements: {'on' if values['install_requirements'] else 'off'}"
          + (", token removed" if values["token_dropped"] else ""))
    flash(f"Repository '{name}' saved", "success")
    if values["token_dropped"]:
        flash("The repository is on another server now, so the saved access token was removed — enter the token again", "warning")
    return git_tab()


@bp.route("/settings/git/<name>/delete", methods=["POST"])
@login_required
@role_required("admin", tab="git")
def delete_git_repo(name):
    """Removes a repository and its checkout; templates and schedules that use its files stop working."""

    repo = get_git_repo(name)
    if not repo:
        flash("This repository no longer exists", "warning")
        return git_tab()
    name = repo["name"]  # the checked name from the table, not the one from the URL

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT COUNT(*) FROM history_jobs WHERE job_type = 'git' AND script_name = %s AND status IN ('planned', 'running')
        """, (f"Git sync: {name}",))
        if cur.fetchone()[0]:
            flash(f"A sync of '{name}' is waiting or running — delete the repository when it has finished", "warning")
            return git_tab()
        usage = repo_usage(cur, name)
        cur.execute("DELETE FROM git_repos WHERE name = %s", (name,))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    try:
        remove_checkout(name)
    except OSError as e:
        logger.error(f"Checkout of Git repository '{sanitize_log(repo['name'])}' could not be removed: {sanitize_log(e)}")
        flash(f"The repository was removed, but its folder git-{name} could not be deleted (details in netpac.log)", "warning")
    audit("git.repo_delete", name, f"{usage['templates']} template(s), {usage['schedules']} schedule(s) used it")
    flash(f"Repository '{name}' deleted", "success")
    return git_tab()


@bp.route("/settings/git/<name>/sync", methods=["POST"])
@login_required
@role_required("admin", tab="git")
def sync_git_repo(name):
    """Queues the sync of one repository and opens its job."""

    if not get_git_repo(name):
        flash("This repository no longer exists", "warning")
        return git_tab()
    conn = get_db()
    cur = conn.cursor()
    try:
        job_id, new = queue_git_sync(cur, current_user.id, "manual", name)
        conn.commit()
    finally:
        cur.close()
        conn.close()
    if new:
        audit("git.sync", f"job #{job_id}", f"manual, {name}")
    else:
        flash(f"A sync of '{name}' is already waiting or running — this is it", "info")
    return redirect(url_for("history.detail", job_id=job_id))


@bp.route("/settings/logs/<filename>")
@login_required
@role_required("admin", tab="logs")
def view_log(filename):
    """Shows the last 50 lines of a log file."""

    log_dir = os.path.realpath("/var/log/netpac")
    safe_filename = secure_filename(filename)

    if not safe_filename.endswith('.log'):
        abort(403)

    file_path = os.path.realpath(os.path.join(log_dir, safe_filename))

    if not is_safe_path(file_path, log_dir):
        logger.warning(f"Path traversal attempt: {sanitize_log(filename)}")
        abort(403)
    
    if not os.path.exists(file_path):
        abort(404)
    
    try:
        result = subprocess.run(
            ['/usr/bin/tail', '-n', '50', file_path],
            capture_output=True,
            text=True,
            timeout=5
        )
        log_content = result.stdout
        
        if not log_content:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
                log_content = ''.join(lines[-50:])
        
        stat_info = os.stat(file_path)
        file_info = {
            'name': safe_filename,
            'size': stat_info.st_size,
            'modified': datetime.fromtimestamp(stat_info.st_mtime),
            'lines': len(log_content.splitlines())
        }
        
        return render_template("log_viewer.html", 
                             log_content=log_content, 
                             file_info=file_info)
        
    except Exception as e:
        logger.error(f"Error reading log {safe_filename}: {sanitize_log(e)}")
        return abort(500)


@bp.route("/settings/netbox", methods=["POST"])
@login_required
@role_required("operator", tab="netbox")
def save_netbox():
    """Saves the NetBox connection, filters and platform mapping (operators and admins)."""

    form = request.form
    url, error = clean_url(form.get("url"))
    filters = {}
    for key in FILTER_KEYS:
        if not error:
            values, error = parse_filter(form.get(f"filter_{key}"))
            filters[key] = ",".join(values or [])
    platform_map = None
    if not error:
        platform_map, error = parse_platform_map(form.get("platform_map"))
    include_devices, include_vms = form.get("include_devices") == "on", form.get("include_vms") == "on"
    token = clean_token(form.get("token", ""))
    if not error and url and not (include_devices or include_vms):
        error = "Choose devices, virtual machines or both"
    if not error and len(token) > 500:
        error = "The API token is too long"
    if not error and token and not encryption.is_available():
        error = "ENCRYPTION_KEY is missing — the API token cannot be stored"
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="netbox"))

    # A saved token is only for the address it was entered for
    previous = load_netbox_settings()
    drop_token = previous["token_set"] and not token and url != previous["url"]

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO netbox_settings (id, url, encrypted_token, verify_tls, include_devices, include_vms,
                                         filter_status, filter_site, filter_role, filter_tag, platform_map)
            VALUES (1, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE url = VALUES(url),
                encrypted_token = COALESCE(VALUES(encrypted_token), encrypted_token),
                verify_tls = VALUES(verify_tls), include_devices = VALUES(include_devices),
                include_vms = VALUES(include_vms), filter_status = VALUES(filter_status),
                filter_site = VALUES(filter_site), filter_role = VALUES(filter_role),
                filter_tag = VALUES(filter_tag), platform_map = VALUES(platform_map)
        """, (url or None, encryption.encrypt(token) if token else None, form.get("verify_tls") == "on",
              include_devices, include_vms, filters["status"], filters["site"] or None, filters["role"] or None,
              filters["tag"] or None, format_platform_map(platform_map) or None))
        if drop_token:
            cur.execute("UPDATE netbox_settings SET encrypted_token = NULL WHERE id = 1")
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"NetBox settings saved by {current_user.id}")
    audit("netbox.settings", url or "disabled", "token changed" if token else ("token removed" if drop_token else None))
    flash("NetBox settings saved", "success")
    if drop_token:
        flash("The NetBox URL changed, so the saved API token was removed — enter the token again", "warning")
    return redirect(url_for("settings.index", tab="netbox"))


@bp.route("/settings/netbox/disconnect", methods=["POST"])
@login_required
@role_required("operator", tab="netbox")
def remove_netbox():
    """Disconnects NetBox for good; its hosts stay as NetPAC hosts or are deleted."""

    choice = request.form.get("hosts")
    if choice not in ("keep", "delete"):
        flash("Choose what happens to the NetBox hosts", "danger")
        return redirect(url_for("settings.index", tab="netbox"))

    url = load_netbox_settings()["url"]
    try:
        count = disconnect_netbox(choice == "keep")
    except Exception as e:
        logger.error(f"NetBox could not be disconnected: {sanitize_log(e)}")
        flash("NetBox could not be disconnected, nothing was changed", "danger")
        return redirect(url_for("settings.index", tab="netbox"))
    if count is None:
        flash("A NetBox sync is running — try again in a moment", "warning")
        return redirect(url_for("settings.index", tab="netbox"))

    result = f"{count} host(s) {'kept as NetPAC hosts' if choice == 'keep' else 'deleted'}"
    logger.info(f"NetBox disconnected by {current_user.id}: {result}")
    audit("netbox.disconnect", url or "no URL", result)
    flash(f"NetBox disconnected, {result}", "success")
    return redirect(url_for("settings.index", tab="netbox"))


@bp.route("/settings/retention", methods=["POST"])
@login_required
@role_required("admin", tab="logs")
def save_retention():
    """Saves how long finished jobs are kept in the job history (admin only)."""

    try:
        days = parse_retention_days(request.form.get("history_retention_days", ""))
    except ValueError as e:
        flash(str(e), "danger")
        return redirect(url_for("settings.index", tab="logs"))

    try:
        set_app_setting(HISTORY_RETENTION_SETTING, days)
        logger.info(f"Job history retention set to {days} days by {current_user.id}")
        audit("settings.history_retention", details=f"{days} days" if days else "keep forever")
        flash("Job history retention saved" + ("" if days else " — jobs are kept forever"), "success")
    except Exception as e:
        logger.error(f"Error saving job history retention: {e}")
        flash("Error saving job history retention", "danger")

    return redirect(url_for("settings.index", tab="logs"))


@bp.route("/settings/radius", methods=["POST"])
@login_required
@role_required("admin", tab="radius")
def save_radius():
    """Saves the RADIUS settings (admin only)."""

    server_host = request.form.get("server_host", "").strip()
    server_port = request.form.get("server_port", "1812").strip()
    secret = request.form.get("secret", "").strip()
    timeout = request.form.get("timeout", "5").strip()

    if not server_host:
        flash("RADIUS server host is required", "danger")
        return redirect(url_for("settings.index", tab="radius"))

    try:
        server_port = int(server_port)
        timeout = int(timeout)
    except ValueError:
        flash("Port and timeout must be numbers", "danger")
        return redirect(url_for("settings.index", tab="radius"))

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT encrypted_secret FROM radius WHERE id = 1")
    existing = cur.fetchone()

    if secret:
        encrypted_secret = encryption.encrypt(secret)
    elif existing and existing[0]:
        encrypted_secret = existing[0]
    else:
        encrypted_secret = None

    try:
        cur.execute("""
            INSERT INTO radius (id, server, port, encrypted_secret, timeout)
            VALUES (1, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                server = VALUES(server),
                port = VALUES(port),
                encrypted_secret = VALUES(encrypted_secret),
                timeout = VALUES(timeout)
        """, (server_host, server_port, encrypted_secret, timeout))
        conn.commit()
        logger.info(f"RADIUS config updated by {current_user.id}")
        audit("radius.config_save", server_host)
        flash("RADIUS configuration saved", "success")
    except Exception as e:
        logger.error(f"Error saving RADIUS config: {e}")
        conn.rollback()
        flash("Error saving RADIUS configuration", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="radius"))


@bp.route("/settings/ldap", methods=["POST"])
@login_required
@role_required("admin", tab="ldap")
def save_ldap():
    """Saves the LDAP / Active Directory settings (admin only)."""

    config, error = read_ldap_form(request.form)
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="ldap"))

    password = request.form.get("bind_password", "")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT encrypted_bind_password FROM ldap WHERE id = 1")
        row = cur.fetchone()
        if password:
            encrypted = encryption.encrypt(password)
        elif config["bind_dn"] and row and row[0]:
            encrypted = row[0]
        else:
            # no bind DN: the search is anonymous, an old password must not stay behind
            encrypted = None
        values = [config[key] or None if isinstance(config[key], str) else config[key] for key in LDAP_COLUMNS]
        unlocked = [] if config["lock_disabled_users"] else unlock_ldap_users(cur)
        cur.execute(f"""
            INSERT INTO ldap (id, {', '.join(LDAP_COLUMNS)}, encrypted_bind_password)
            VALUES (1, {', '.join(['%s'] * len(LDAP_COLUMNS))}, %s)
            ON DUPLICATE KEY UPDATE {', '.join(f'{key} = VALUES({key})' for key in LDAP_COLUMNS)},
                encrypted_bind_password = VALUES(encrypted_bind_password)
        """, (*values, encrypted))
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving LDAP config: {e}")
        flash("Error saving LDAP configuration", "danger")
        return redirect(url_for("settings.index", tab="ldap"))
    finally:
        cur.close()
        conn.close()

    logger.info(f"LDAP config updated by {current_user.id}")
    audit("ldap.config_save", hide_url_login(config["server_url"]), f"{len(unlocked)} user(s) unlocked" if unlocked else None)
    flash("LDAP configuration saved", "success")
    if unlocked:
        flash(f"The user check is off, so {len(unlocked)} locked user(s) were unlocked: {', '.join(unlocked)}", "info")
    if config["server_url"].lower().startswith("ldap://") and not config["start_tls"]:
        flash("Passwords go to the LDAP server unencrypted — use ldaps:// or StartTLS", "warning")
    return redirect(url_for("settings.index", tab="ldap"))


@bp.route("/settings/ldap/delete", methods=["POST"])
@login_required
@role_required("admin", tab="ldap")
def delete_ldap():
    """Removes the LDAP settings; LDAP users can't log in until it is set up again."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM ldap WHERE id = 1")
        unlock_ldap_users(cur)
        conn.commit()
    finally:
        cur.close()
        conn.close()
    logger.info(f"LDAP config removed by {current_user.id}")
    audit("ldap.config_delete", "ldap")
    flash("LDAP login is switched off", "success")
    return redirect(url_for("settings.index", tab="ldap"))


@bp.route("/settings/ldap/check", methods=["POST"])
@login_required
@role_required("admin", tab="ldap")
def check_ldap_now():
    """Runs the LDAP user check right away instead of waiting for the scheduler (admin only)."""

    result = check_ldap_users()
    if result is None:
        flash("The user check is off or LDAP is not configured", "warning")
    elif result.get("error"):
        flash(f"User check: {result['error']}", "danger")
    else:
        audit("ldap.user_check", f"{result['checked']} user(s)",
              f"locked: {len(result['locked'])}, unlocked: {len(result['unlocked'])}")
        flash(f"User check: {result['checked']} LDAP user(s) checked, {len(result['locked'])} locked, "
              f"{len(result['unlocked'])} unlocked", "success")
    return redirect(url_for("settings.index", tab="ldap"))


@bp.route("/settings/ldap/test", methods=["POST"])
@login_required
@role_required("admin", json=True)
def test_ldap():
    """Tests the LDAP settings of the form with a user's login (admin only); nothing is saved."""

    test_username = request.form.get("test_username", "").strip()
    test_password = request.form.get("test_password", "")
    if not test_username or not test_password:
        return jsonify({"success": False, "message": "Username and password required"}), 400

    config, error = read_ldap_form(request.form)
    if error:
        return jsonify({"success": False, "message": error}), 400

    try:
        password = request.form.get("bind_password", "")
        if not password and config["bind_dn"]:
            password = get_ldap_bind_password()
        result = ldap_authenticate(config, password, test_username, test_password)
    except LdapError as e:
        message = ldap_error_text(e)
        logger.error(f"LDAP test failed: {message}")
        return jsonify({"success": False, "message": message})
    except Exception as e:
        logger.error(f"LDAP test failed: {sanitize_log(repr(e))}")
        return jsonify({"success": False, "message": "LDAP test failed — see netpac.log for details"}), 500

    if result is None:
        return jsonify({"success": False, "message": f"'{test_username}' was not found, is not unique or the password is wrong"})
    audit("ldap.test", test_username, result["dn"])
    if not result["allowed"]:
        return jsonify({"success": False, "message": f"Password OK ({result['dn']}), but the user is not in the login group"})
    role = ROLE_LABELS[result["role"]] if result["role"] else "set in NetPAC (Viewer for new users)"
    return jsonify({"success": True, "message": f"Login OK: {result['dn']} — {len(result['groups'])} group(s), role: {role}"})


@bp.route("/settings/radius/test", methods=["POST"])
@login_required
@role_required("admin", json=True)
def test_radius():
    """Tests the RADIUS settings with a login attempt (admin only)."""

    test_username = request.form.get("test_username", "").strip()
    test_password = request.form.get("test_password", "")

    if not test_username or not test_password:
        return jsonify({"success": False, "message": "Username and password required"}), 400

    server_host = request.form.get("server_host", "").strip()
    server_port = request.form.get("server_port", "1812").strip()
    secret_input = request.form.get("secret", "").strip()
    timeout = request.form.get("timeout", "5").strip()

    if not server_host:
        return jsonify({"success": False, "message": "Server host is required"}), 400

    try:
        server_port = int(server_port)
        timeout = int(timeout)
    except ValueError:
        return jsonify({"success": False, "message": "Port and timeout must be numbers"}), 400

    if secret_input:
        radius_secret = secret_input
    else:
        radius_secret = get_radius_secret()
        if not radius_secret:
            return jsonify({"success": False, "message": "No secret provided and none saved yet"}), 400

    try:
        srv = make_radius_client(server_host, server_port, radius_secret, timeout)

        req = srv.CreateAuthPacket(
            code=pyrad.packet.AccessRequest,
            User_Name=test_username,
            NAS_Identifier="NetPAC"
        )
        req["User-Password"] = req.PwCrypt(test_password)
        req.add_message_authenticator()
        reply = srv.SendPacket(req)

        if not radius_reply_is_authentic(req, reply, radius_secret):
            logger.error(f"RADIUS test failed: {RADIUS_MA_MISSING_HINT}")
            return jsonify({"success": False, "message": RADIUS_MA_MISSING_HINT})

        if reply.code == pyrad.packet.AccessAccept:
            logger.info(f"RADIUS test successful for user '{sanitize_log(test_username)}' by {current_user.id}")
            audit("radius.test", test_username, "Access-Accept")
            return jsonify({"success": True, "message": f"Access-Accept received for '{test_username}'"})
        else:
            return jsonify({"success": False, "message": f"Access-Reject received for '{test_username}'"})

    except RadiusTimeout:
        logger.error(f"RADIUS test failed: {RADIUS_TIMEOUT_HINT}")
        return jsonify({"success": False, "message": RADIUS_TIMEOUT_HINT}), 504
    except Exception as e:
        logger.error(f"RADIUS test failed: {sanitize_log(repr(e))}")
        return jsonify({"success": False, "message": "RADIUS test failed — see netpac.log for details"}), 500
