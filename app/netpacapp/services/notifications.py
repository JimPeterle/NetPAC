"""E-mail and Matrix notifications when a job has finished."""

import json
import re
import smtplib
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from markupsafe import Markup

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, logger, sanitize_log


NOTIFY_STATUSES = ('completed', 'failed', 'timeout', 'cancelled')

NOTIFY_STATUS_ICONS = {'completed': '✅', 'failed': '❌', 'timeout': '⏱️', 'cancelled': '⛔'}

NOTIFY_CHANNELS = ('email', 'matrix')

NOTIFY_JOB_TYPES = ('all', 'python', 'ansible')

NOTIFY_SMTP_SECURITY = ('starttls', 'ssl', 'none')

NOTIFY_SEND_TIMEOUT = 10

NOTIFY_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+\Z')

NOTIFY_MATRIX_ROOM_RE = re.compile(r'^![^:\s]+(:\S+)?$')


def load_notification_settings(with_secrets=False):
    """Loads SMTP/Matrix settings, optionally with decrypted password and token."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT smtp_host, smtp_port, smtp_security, smtp_user, smtp_encrypted_password, smtp_from,
                   matrix_homeserver, matrix_encrypted_token, base_url
            FROM notification_settings WHERE id = 1
        """)
        row = cur.fetchone()
    except Exception as e:
        logger.error(f"Could not load notification settings: {e}")
        row = None
    finally:
        cur.close()
        conn.close()

    if not row:
        row = (None,) * 9

    smtp_host, smtp_port, smtp_security, smtp_user, smtp_pw_enc, smtp_from, matrix_hs, matrix_token_enc, base_url = row
    cfg = {
        'smtp_host': smtp_host or '',
        'smtp_port': smtp_port or 587,
        'smtp_security': smtp_security or 'starttls',
        'smtp_user': smtp_user or '',
        'smtp_password_set': bool(smtp_pw_enc),
        'smtp_from': smtp_from or '',
        'matrix_homeserver': matrix_hs or '',
        'matrix_token_set': bool(matrix_token_enc),
        'base_url': base_url or '',
    }

    if with_secrets:
        for key, enc in (('smtp_password', smtp_pw_enc), ('matrix_token', matrix_token_enc)):
            cfg[key] = None
            if enc:
                try:
                    cfg[key] = encryption.decrypt(enc)
                except Exception as e:
                    logger.error(f"Failed to decrypt notification {key}: {e}")
    return cfg


def send_notification_mail(cfg, to_addr, subject, body):
    """Sends a notification e-mail via SMTP."""

    if not cfg['smtp_host'] or not cfg['smtp_from']:
        raise ValueError("SMTP host and sender address are not configured")

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = cfg['smtp_from']
    msg['To'] = to_addr
    msg.set_content(body)

    context = ssl.create_default_context()
    if cfg['smtp_security'] == 'ssl':
        server = smtplib.SMTP_SSL(cfg['smtp_host'], cfg['smtp_port'], timeout=NOTIFY_SEND_TIMEOUT, context=context)
    else:
        server = smtplib.SMTP(cfg['smtp_host'], cfg['smtp_port'], timeout=NOTIFY_SEND_TIMEOUT)

    with server:
        if cfg['smtp_security'] == 'starttls':
            server.starttls(context=context)
        if cfg['smtp_user']:
            if not cfg.get('smtp_password'):
                raise ValueError("SMTP user is set but no password is saved")
            server.login(cfg['smtp_user'], cfg['smtp_password'])
        server.send_message(msg)


def send_notification_matrix(cfg, room_id, body, html_body, txn_id):
    """Sends a notification message to a Matrix room."""

    if not cfg['matrix_homeserver'] or not cfg.get('matrix_token'):
        raise ValueError("Matrix homeserver and access token are not configured")

    url = (f"{cfg['matrix_homeserver'].rstrip('/')}/_matrix/client/v3/rooms/"
           f"{urllib.parse.quote(room_id, safe='')}/send/m.room.message/{urllib.parse.quote(txn_id, safe='')}")
    payload = {
        "msgtype": "m.text",
        "body": body,
        "format": "org.matrix.custom.html",
        "formatted_body": html_body,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        method="PUT",
        headers={"Authorization": f"Bearer {cfg['matrix_token']}", "Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=NOTIFY_SEND_TIMEOUT) as resp:  # nosec B310 # URL checked for http(s) in settings
            resp.read()
    except urllib.error.HTTPError as e:
        try:
            details = json.loads(e.read().decode(errors="replace"))
            reason = f"{details.get('errcode', 'unknown')}: {details.get('error', '')}".strip(": ")
        except Exception:
            reason = e.reason
        raise RuntimeError(f"Matrix server returned HTTP {e.code} ({reason})") from None


def send_notification(cfg, channel, target, subject, body, html_body, txn_id):
    """Sends a notification via the given channel (email or matrix)."""

    if channel == 'email':
        send_notification_mail(cfg, target, subject, body)
    elif channel == 'matrix':
        send_notification_matrix(cfg, target, body, html_body, txn_id)
    else:
        raise ValueError(f"Unknown notification channel: {channel}")


def format_duration(seconds):
    """Formats seconds as a short duration like '1m 23s'."""

    if seconds is None:
        return "-"
    minutes, sec = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m {sec}s"
    if minutes:
        return f"{minutes}m {sec}s"
    return f"{sec}s"


def build_job_notification(cfg, job_id, job):
    """Builds subject, plain text and HTML of a job notification."""

    status = job['status']
    dry_run = " (dry run)" if job['ansible_dry_run'] else ""
    is_ansible = job['job_type'] == 'ansible'
    mode = "Ansible" if is_ansible else "Python"
    subject = f"[NetPAC] {NOTIFY_STATUS_ICONS.get(status, '')} {status} – {job['script_name']}{dry_run} (#{job_id})"

    fields = [
        ("Playbook" if is_ansible else "Script", f"{job['script_name']}{dry_run}"),
        ("Target", job['target'] or "-"),
        ("Started by", job['user_id']),
        ("Started", str(job['started_at'] or "-")),
        ("Finished", str(job['finished_at'] or "-")),
        ("Duration", format_duration(job['duration'])),
    ]
    link = f"{cfg['base_url'].rstrip('/')}/history/{job_id}" if cfg['base_url'] else None

    lines = [f"NetPAC {mode} job #{job_id} {status}", ""]
    lines += [f"{label + ':':<12} {value}" for label, value in fields]
    if link:
        lines += ["", f"Details: {link}"]
    body = "\n".join(lines)

    html = [f"<b>{NOTIFY_STATUS_ICONS.get(status, '')} NetPAC {mode} job #{job_id} {Markup.escape(status)}</b><br>"]
    html += [f"<b>{label}:</b> {Markup.escape(value)}<br>" for label, value in fields]
    if link:
        html.append(f'<a href="{Markup.escape(link)}">Open job details</a>')
    return subject, body, "".join(html)


def _notify_job_finished_worker(job_id):
    """Sends the notifications for a finished job (once per job)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            UPDATE history_jobs SET notified_at = NOW()
            WHERE job_id = %s AND notified_at IS NULL AND status IN %s
        """, (job_id, NOTIFY_STATUSES))
        conn.commit()
        if cur.rowcount != 1:
            return

        cur.execute("""
            SELECT script_name, user_id, target, status, started_at, finished_at, duration, job_type, ansible_dry_run
            FROM history_jobs WHERE job_id = %s
        """, (job_id,))
        row = cur.fetchone()
        if not row:
            return
        job = dict(zip(['script_name', 'user_id', 'target', 'status', 'started_at', 'finished_at',
                        'duration', 'job_type', 'ansible_dry_run'], row))

        if job['status'] not in NOTIFY_STATUSES:
            return
        status_column = f"on_{job['status']}"
        cur.execute(f"""
            SELECT rule_id, name, channel, target FROM notification_rules
            WHERE is_active = 1 AND {status_column} = 1
            AND (job_type IS NULL OR job_type IN ('all', %s))
        """, (job['job_type'],))
        rules = cur.fetchall()
    except Exception as e:
        exec_logger.error(f"Notification lookup for job {job_id} failed: {e}")
        return
    finally:
        cur.close()
        conn.close()

    if not rules:
        return

    cfg = load_notification_settings(with_secrets=True)
    subject, body, html_body = build_job_notification(cfg, job_id, job)

    for rule_id, rule_name, channel, target in rules:
        try:
            send_notification(cfg, channel, target, subject, body, html_body, f"netpac-{job_id}-{rule_id}")
            exec_logger.info(f"Notification for job {job_id} ({job['status']}) sent via rule '{sanitize_log(rule_name)}' ({channel})")
        except Exception as e:
            exec_logger.error(f"Notification for job {job_id} via rule '{sanitize_log(rule_name)}' ({channel}) failed: {sanitize_log(repr(e))}")


def notify_job_finished(job_id):
    """Starts sending the notifications for a finished job in the background."""

    thread = threading.Thread(target=_notify_job_finished_worker, args=(job_id,), daemon=True)
    thread.start()
