"""Notification settings (SMTP, Matrix, webhook) and the rules which jobs notify whom."""

import uuid

from flask import Blueprint, abort, flash, redirect, request, url_for
from flask_login import current_user, login_required
from markupsafe import Markup

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.validation import same_server
from netpacapp.services.notifications import (NOTIFY_CHANNELS, NOTIFY_EMAIL_RE, NOTIFY_JOB_TYPES,
                                              NOTIFY_MATRIX_ROOM_RE, NOTIFY_SMTP_SECURITY, NOTIFY_EVENTS,
                                              load_notification_settings, send_notification)
from netpacapp.web.auth import audit, role_required
from netpacapp.web.extensions import limiter

bp = Blueprint("notifications", __name__)


def load_notification_rules():
    """Loads all notification rules."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT rule_id, name, channel, target, on_completed, on_failed, on_timeout, on_cancelled,
                   on_approval, job_type, workflows, is_active, created_by
            FROM notification_rules ORDER BY name
        """)
        keys = ['rule_id', 'name', 'channel', 'target', 'on_completed', 'on_failed', 'on_timeout',
                'on_cancelled', 'on_approval', 'job_type', 'workflows', 'is_active', 'created_by']
        return [dict(zip(keys, row)) for row in cur.fetchall()]
    except Exception as e:
        logger.error(f"Could not load notification rules: {e}")
        return []
    finally:
        cur.close()
        conn.close()


def parse_notification_rule_form():
    """Returns (rule data, error) from the rule form."""

    name = request.form.get("name", "").strip()
    channel = request.form.get("channel", "").strip()
    target = request.form.get("target", "").strip()
    type_python = bool(request.form.get("type_python"))
    type_ansible = bool(request.form.get("type_ansible"))
    job_type = "all" if type_python and type_ansible else "python" if type_python else "ansible" if type_ansible else "none"
    workflows = 1 if request.form.get("type_workflow") else 0
    statuses = {s: 1 if request.form.get(f"on_{s}") else 0 for s in NOTIFY_EVENTS}
    # only workflows can wait for an approval
    statuses["approval"] = statuses["approval"] if workflows else 0
    is_active = 1 if request.form.get("is_active") else 0

    if not name or len(name) > 100:
        return None, "Name is required (max. 100 characters)"
    if channel not in NOTIFY_CHANNELS:
        return None, "Invalid notification channel"
    if len(target) > 255:
        return None, "Target is too long (max. 255 characters)"
    if channel == 'email' and not NOTIFY_EMAIL_RE.match(target):
        return None, "Please enter a valid e-mail address"
    if channel == 'matrix' and not NOTIFY_MATRIX_ROOM_RE.match(target):
        return None, "Please enter a valid Matrix room ID starting with ! (e.g. !abc123 or !abc123:<homeserver>)"
    if job_type not in NOTIFY_JOB_TYPES or (job_type == "none" and not workflows):
        return None, "Select at least one of Python scripts, Ansible playbooks and workflows"
    if not any(statuses.values()):
        return None, "Select at least one status to notify on"

    return {
        'name': name, 'channel': channel, 'target': target, 'job_type': job_type, 'workflows': workflows,
        'is_active': is_active, **{f"on_{s}": v for s, v in statuses.items()}
    }, None


@bp.route("/settings/notifications", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def save_settings():
    """Saves the SMTP and Matrix settings."""

    smtp_host = request.form.get("smtp_host", "").strip()
    smtp_port = request.form.get("smtp_port", "587").strip() or "587"
    smtp_security = request.form.get("smtp_security", "starttls").strip()
    smtp_user = request.form.get("smtp_user", "").strip()
    smtp_password = request.form.get("smtp_password", "")
    smtp_from = request.form.get("smtp_from", "").strip()
    matrix_homeserver = request.form.get("matrix_homeserver", "").strip()
    matrix_token = request.form.get("matrix_token", "").strip()
    base_url = request.form.get("notify_base_url", "").strip()

    try:
        smtp_port = int(smtp_port)
    except ValueError:
        flash("SMTP port must be a number", "danger")
        return redirect(url_for("settings.index", tab="notifications"))

    if smtp_security not in NOTIFY_SMTP_SECURITY:
        flash("Invalid SMTP security option", "danger")
        return redirect(url_for("settings.index", tab="notifications"))
    if smtp_from and (len(smtp_from) > 255 or not NOTIFY_EMAIL_RE.match(smtp_from)):
        flash("Sender address is not a valid e-mail address", "danger")
        return redirect(url_for("settings.index", tab="notifications"))
    for label, url in (("Matrix homeserver", matrix_homeserver), ("Base URL", base_url)):
        if url and not url.startswith(("https://", "http://")):
            flash(f"{label} must start with https:// or http://", "danger")
            return redirect(url_for("settings.index", tab="notifications"))
    if (smtp_password or matrix_token) and not encryption.is_available():
        flash("ENCRYPTION_KEY is missing — passwords and tokens cannot be stored", "danger")
        return redirect(url_for("settings.index", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT smtp_encrypted_password, matrix_encrypted_token, smtp_host, matrix_homeserver FROM notification_settings WHERE id = 1")
        existing = cur.fetchone() or (None, None, None, None)

        # A saved password or token is only for the server it was entered for
        keep_smtp = smtp_host.lower() == (existing[2] or "").lower()
        keep_matrix = same_server(matrix_homeserver, existing[3])
        smtp_pw_enc = encryption.encrypt(smtp_password) if smtp_password else existing[0] if keep_smtp else None
        matrix_token_enc = encryption.encrypt(matrix_token) if matrix_token else existing[1] if keep_matrix else None
        dropped = [label for label, old, new in (("SMTP password", existing[0], smtp_pw_enc),
                                                 ("Matrix token", existing[1], matrix_token_enc)) if old and not new]

        cur.execute("""
            INSERT INTO notification_settings
                (id, smtp_host, smtp_port, smtp_security, smtp_user, smtp_encrypted_password, smtp_from,
                 matrix_homeserver, matrix_encrypted_token, base_url)
            VALUES (1, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                smtp_host = VALUES(smtp_host),
                smtp_port = VALUES(smtp_port),
                smtp_security = VALUES(smtp_security),
                smtp_user = VALUES(smtp_user),
                smtp_encrypted_password = VALUES(smtp_encrypted_password),
                smtp_from = VALUES(smtp_from),
                matrix_homeserver = VALUES(matrix_homeserver),
                matrix_encrypted_token = VALUES(matrix_encrypted_token),
                base_url = VALUES(base_url)
        """, (smtp_host, smtp_port, smtp_security, smtp_user, smtp_pw_enc, smtp_from,
              matrix_homeserver, matrix_token_enc, base_url))
        conn.commit()
        logger.info(f"Notification settings updated by {current_user.id}")
        audit("notification.settings_save")
        flash("Notification settings saved", "success")
        if dropped:
            flash(f"The server changed, so the saved {' and '.join(dropped)} was removed — enter it again", "warning")
    except Exception as e:
        logger.error(f"Error saving notification settings: {e}")
        conn.rollback()
        flash("Error saving notification settings", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="notifications"))


@bp.route("/settings/notifications/rules", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def create_rule():
    """Creates a notification rule."""

    data, error = parse_notification_rule_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO notification_rules
                (name, channel, target, on_completed, on_failed, on_timeout, on_cancelled, on_approval,
                 job_type, workflows, is_active, created_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (data['name'], data['channel'], data['target'], data['on_completed'], data['on_failed'],
              data['on_timeout'], data['on_cancelled'], data['on_approval'], data['job_type'], data['workflows'],
              data['is_active'], current_user.id))
        conn.commit()
        logger.info(f"Notification rule '{sanitize_log(data['name'])}' created by {current_user.id}")
        audit("notification.rule_create", data["name"], f"{data['channel']}: {data['target']}")
        flash(f"Notification rule '{data['name']}' created", "success")
    except Exception as e:
        logger.error(f"Error creating notification rule: {e}")
        conn.rollback()
        flash("Error creating notification rule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="notifications"))


@bp.route("/settings/notifications/rules/edit/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def edit_rule(rule_id):
    """Updates a notification rule."""

    data, error = parse_notification_rule_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("settings.index", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM notification_rules WHERE rule_id = %s", (rule_id,))
        if not cur.fetchone():
            flash("Notification rule not found", "danger")
            return redirect(url_for("settings.index", tab="notifications"))

        cur.execute("""
            UPDATE notification_rules
            SET name = %s, channel = %s, target = %s, on_completed = %s, on_failed = %s,
                on_timeout = %s, on_cancelled = %s, on_approval = %s, job_type = %s, workflows = %s, is_active = %s
            WHERE rule_id = %s
        """, (data['name'], data['channel'], data['target'], data['on_completed'], data['on_failed'],
              data['on_timeout'], data['on_cancelled'], data['on_approval'], data['job_type'], data['workflows'],
              data['is_active'], rule_id))
        conn.commit()
        logger.info(f"Notification rule {sanitize_log(rule_id)} ('{sanitize_log(data['name'])}') updated by {current_user.id}")
        audit("notification.rule_update", data["name"], f"{data['channel']}: {data['target']}")
        flash(f"Notification rule '{data['name']}' updated", "success")
    except Exception as e:
        logger.error(f"Error updating notification rule {sanitize_log(rule_id)}: {sanitize_log(e)}")
        conn.rollback()
        flash("Error updating notification rule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="notifications"))


@bp.route("/settings/notifications/rules/toggle/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def toggle_rule(rule_id):
    """Activates or deactivates a notification rule."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE notification_rules SET is_active = NOT is_active WHERE rule_id = %s", (rule_id,))
        conn.commit()
        if cur.rowcount == 0:
            flash("Notification rule not found", "danger")
        else:
            logger.info(f"Notification rule {sanitize_log(rule_id)} toggled by {current_user.id}")
            audit("notification.rule_toggle", f"#{rule_id}")
    except Exception as e:
        logger.error(f"Error toggling notification rule {sanitize_log(rule_id)}: {sanitize_log(e)}")
        conn.rollback()
        flash("Error toggling notification rule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="notifications"))


@bp.route("/settings/notifications/rules/delete/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def delete_rule(rule_id):
    """Deletes a notification rule."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM notification_rules WHERE rule_id = %s", (rule_id,))
        conn.commit()
        if cur.rowcount == 0:
            flash("Notification rule not found", "danger")
        else:
            logger.info(f"Notification rule {sanitize_log(rule_id)} deleted by {current_user.id}")
            audit("notification.rule_delete", f"#{rule_id}")
            flash("Notification rule deleted", "success")
    except Exception as e:
        logger.error(f"Error deleting notification rule {sanitize_log(rule_id)}: {sanitize_log(e)}")
        conn.rollback()
        flash("Error deleting notification rule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="notifications"))


@bp.route("/settings/notifications/rules/test/<int:rule_id>", methods=["POST"])
@limiter.limit("5 per minute", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def test_rule(rule_id):
    """Sends a test notification for a rule."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name, channel, target FROM notification_rules WHERE rule_id = %s", (rule_id,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if not row:
        abort(404)

    name, channel, target = row
    cfg = load_notification_settings(with_secrets=True)
    subject = "[NetPAC] Test notification"
    body = f"This is a test notification from NetPAC for rule '{name}', sent by {current_user.id}."
    html_body = f"<b>NetPAC test notification</b><br>Rule <b>{Markup.escape(name)}</b>, sent by {Markup.escape(current_user.id)}."

    try:
        send_notification(cfg, channel, target, subject, body, html_body, f"netpac-test-{uuid.uuid4().hex}")
        logger.info(f"Test notification for rule {sanitize_log(rule_id)} ({sanitize_log(channel)}) sent by {current_user.id}")
        audit("notification.rule_test", name, f"{channel}: {target}")
        flash(f"Test notification sent to {target}", "success")
    except Exception as e:
        logger.error(f"Test notification for rule {sanitize_log(rule_id)} ({sanitize_log(channel)}) failed: {sanitize_log(repr(e))}")
        flash(f"Test notification failed: {e}", "danger")

    return redirect(url_for("settings.index", tab="notifications"))
