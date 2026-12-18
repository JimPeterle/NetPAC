"""Database backups: create, download, delete and restore with password and TOTP check (admin only)."""

import os
import shutil
import subprocess
import threading
from datetime import datetime

from flask import Blueprint, abort, flash, redirect, request, send_from_directory, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from netpacapp.core.config import BACKUP_DIR, DB_CNF_FILE, IN_DOCKER, db_database
from netpacapp.core.db import get_db
from netpacapp.core.environment import tool_env
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.paths import is_safe_path
from netpacapp.core.totp import consume_totp_code, decrypt_totp_secret
from netpacapp.services.backup import ensure_backup_dir, open_private, run_backup_background
from netpacapp.web.auth import audit, password_matches, role_required
from netpacapp.web.extensions import limiter
from netpacapp.web.messages import error_excerpt

bp = Blueprint("backup", __name__)

ensure_backup_dir()


@bp.route("/settings/backup", methods=["POST"])
@login_required
@role_required("admin", tab="backup")
def create():
    """Starts a hosts or full backup (admin only)."""

    backup_type = request.form.get("backup_type", "").strip()

    if backup_type not in ("hosts", "full"):
        flash("Invalid backup type", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    ensure_backup_dir()

    if not os.path.exists(DB_CNF_FILE):
        flash("Database credentials file not found. Backup cannot be created.", "danger")
        logger.error(f"Backup failed: {DB_CNF_FILE} does not exist")
        return redirect(url_for("settings.index", tab="backup"))

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if backup_type == "hosts":
        filename = f"netpac_hosts_backup_{timestamp}.sql"
        tables = ["hosts", "host_groups", "host_group_membership"]
    else:
        filename = f"netpac_full_backup_{timestamp}.sql"
        tables = []

    output_path = os.path.join(BACKUP_DIR, filename)

    thread = threading.Thread(
        target=run_backup_background,
        args=(backup_type, filename, output_path, tables)
    )
    thread.daemon = True
    thread.start()

    logger.info(f"Backup started by {current_user.id}: {filename} ({backup_type})")
    audit("backup.create", filename, backup_type)
    flash(f"Backup '{filename}' is being created in the background — refresh in a moment to see it in the list", "success")

    return redirect(url_for("settings.index", tab="backup"))


@bp.route("/settings/backup/download/<filename>")
@login_required
@role_required("admin", tab="backup")
def download(filename):
    """Downloads a backup file (admin only)."""

    safe_filename = secure_filename(filename)
    backup_dir = os.path.realpath(BACKUP_DIR)
    file_path = os.path.realpath(os.path.join(backup_dir, safe_filename))

    if not is_safe_path(file_path, backup_dir):
        logger.warning(f"Path traversal attempt on backup download: {sanitize_log(filename)}")
        abort(403)

    if not os.path.exists(file_path):
        abort(404)

    audit("backup.download", safe_filename)
    return send_from_directory(backup_dir, safe_filename, as_attachment=True)


@bp.route("/settings/backup/delete", methods=["POST"])
@login_required
@role_required("admin", tab="backup")
def delete():
    """Deletes a backup file (admin only)."""

    filename = request.form.get("filename", "").strip()
    safe_filename = secure_filename(filename)
    backup_dir = os.path.realpath(BACKUP_DIR)
    file_path = os.path.realpath(os.path.join(backup_dir, safe_filename))

    if not is_safe_path(file_path, backup_dir):
        logger.warning(f"Path traversal attempt on backup delete: {sanitize_log(filename)}")
        abort(403)

    try:
        if os.path.exists(file_path):
            os.remove(file_path)
            logger.info(f"Backup '{safe_filename}' deleted by {current_user.id}")
            audit("backup.delete", safe_filename)
            flash(f"Backup '{safe_filename}' deleted", "success")
        else:
            flash("Backup not found", "warning")
    except Exception as e:
        logger.error(f"Error deleting backup: {e}")
        flash("Error deleting backup", "danger")

    return redirect(url_for("settings.index", tab="backup"))


@bp.route("/settings/backup/restore", methods=["POST"])
@limiter.limit("5 per minute")
@login_required
@role_required("admin", tab="backup")
def restore():
    """Restores a backup after password and TOTP check (admin only)."""

    filename = request.form.get("filename", "").strip()
    password = request.form.get("confirm_password", "")
    totp_code = request.form.get("confirm_totp", "").strip()

    safe_filename = secure_filename(filename)
    backup_dir = os.path.realpath(BACKUP_DIR)
    file_path = os.path.realpath(os.path.join(backup_dir, safe_filename))

    if not is_safe_path(file_path, backup_dir):
        logger.warning(f"Path traversal attempt on backup restore: {sanitize_log(filename)}")
        abort(403)

    if not os.path.exists(file_path):
        flash("Backup file not found", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT password, totp_secret, totp_confirmed, method FROM user WHERE name = %s", (current_user.id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        flash("User not found", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    stored_hash, totp_secret, totp_confirmed, method = row

    if method != 'local':
        flash("Restore requires local admin authentication with password + TOTP", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    if not password_matches(stored_hash, password):
        logger.warning(f"Failed restore attempt by {current_user.id}: wrong password")
        audit("backup.restore_failed", safe_filename, "wrong password")
        flash("Incorrect password", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    totp_secret, _ = decrypt_totp_secret(totp_secret)
    if not totp_secret or not totp_confirmed:
        flash("TOTP is not set up or not confirmed for this account — cannot verify restore", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    conn = get_db()
    cur = conn.cursor()
    try:
        code_ok = consume_totp_code(cur, current_user.id, totp_secret, totp_code)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if not code_ok:
        logger.warning(f"Failed restore attempt by {current_user.id}: wrong TOTP code")
        audit("backup.restore_failed", safe_filename, "wrong TOTP code")
        flash("Incorrect or already used TOTP code — wait for the next code", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    is_hosts_backup = "hosts_backup" in safe_filename
    tables = ["hosts", "host_groups", "host_group_membership"] if is_hosts_backup else None

    safety_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safety_filename = f"netpac_pre_restore_safety_{safety_timestamp}.sql"
    safety_path = os.path.join(BACKUP_DIR, safety_filename)

    mysqldump = shutil.which("mysqldump") or "/usr/bin/mysqldump"
    mysql_bin = shutil.which("mysql") or "/usr/bin/mysql"

    env = tool_env()
    ensure_backup_dir()

    try:
        with open_private(safety_path) as f:
            safety_args = [mysqldump, f"--defaults-extra-file={DB_CNF_FILE}", "--single-transaction", "--routines", db_database]
            if tables:
                safety_args += tables
            safety_result = subprocess.run(safety_args, stdout=f, stderr=subprocess.PIPE, text=True, timeout=300, env=env)

        if safety_result.returncode != 0:
            if os.path.exists(safety_path):
                os.remove(safety_path)
            logger.error(f"Safety backup failed before restore: {safety_result.stderr}")
            flash("Safety backup failed — restore aborted for safety", "danger")
            return redirect(url_for("settings.index", tab="backup"))

        logger.info(f"Safety backup created before restore: {safety_filename}")

    except Exception as e:
        logger.error(f"Safety backup error: {e}")
        flash(f"Safety backup error: {str(e)} — restore aborted", "danger")
        return redirect(url_for("settings.index", tab="backup"))

    def import_sql(path):
        """Imports an SQL file; returns (ok, error)."""

        try:
            with open(path, "r") as f:
                result = subprocess.run(
                    [mysql_bin, f"--defaults-extra-file={DB_CNF_FILE}", db_database],
                    stdin=f,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=300,
                    env=env
                )
            return result.returncode == 0, result.stderr.strip()
        except Exception as e:
            return False, str(e)

    ok, error = import_sql(file_path)

    if ok:
        logger.info(f"Restore completed by {current_user.id} from backup: {safe_filename}")
        audit("backup.restore", safe_filename)
        flash(f"Restore from '{safe_filename}' completed successfully. Please restart NetPAC manually: "
              + ("docker compose restart" if IN_DOCKER else "sudo systemctl restart netpac-web netpac-scheduler netpac-executor"), "success")
        return redirect(url_for("settings.index", tab="backup"))

    logger.error(f"Restore from {safe_filename} failed: {error} — rolling back to {safety_filename}")

    rollback_ok, rollback_error = import_sql(safety_path)

    if rollback_ok:
        logger.info(f"Rollback to safety backup {safety_filename} completed")
        flash(f"Restore failed: {error_excerpt(error)}. The previous state was restored automatically from '{safety_filename}'.", "danger")
    else:
        logger.critical(f"Rollback to safety backup {safety_filename} FAILED: {rollback_error}")
        flash(f"Restore failed: {error_excerpt(error)}. Automatic rollback also failed: {error_excerpt(rollback_error)}. "
              f"Restore '{safety_filename}' manually via SSH.", "danger")

    return redirect(url_for("settings.index", tab="backup"))
