"""E-mail and Matrix notifications when a job or a workflow has finished or a workflow waits for approval."""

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
from netpacapp.services.workflow_rules import topological_order


NOTIFY_STATUSES = ('completed', 'failed', 'timeout', 'cancelled')

# What a rule can be set to (columns on_<event>); 'approval': a workflow waits for a person
NOTIFY_EVENTS = (*NOTIFY_STATUSES, 'approval')

NOTIFY_STATUS_ICONS = {'completed': '✅', 'failed': '❌', 'timeout': '⏱️', 'cancelled': '⛔'}

NOTIFY_CHANNELS = ('email', 'matrix')

# 'none': the rule is only for workflows
NOTIFY_JOB_TYPES = ('all', 'python', 'ansible', 'none')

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


def job_rules(cur, job_id, job):
    """Returns the rules that want a message about a finished job.

    Rules with workflows get one message at the end of a workflow, so they skip the jobs of its steps.
    """

    cur.execute("SELECT COUNT(*) FROM workflow_run_nodes WHERE job_id = %s", (job_id,))
    is_step = cur.fetchone()[0] > 0
    cur.execute(f"""
        SELECT rule_id, name, channel, target FROM notification_rules
        WHERE is_active = 1 AND on_{job['status']} = 1
        AND (job_type IS NULL OR job_type IN ('all', %s)) {'AND workflows = 0' if is_step else ''}
    """, (job['job_type'],))
    return cur.fetchall()


def send_to_rules(rules, label, message, txn_prefix):
    """Sends a message (subject, text, HTML) to the targets of all rules."""

    if not rules:
        return
    cfg = load_notification_settings(with_secrets=True)
    subject, body, html_body = message(cfg)
    for rule_id, rule_name, channel, target in rules:
        try:
            send_notification(cfg, channel, target, subject, body, html_body, f"{txn_prefix}-{rule_id}")
            exec_logger.info(f"Notification for {label} sent via rule '{sanitize_log(rule_name)}' ({channel})")
        except Exception as e:
            exec_logger.error(f"Notification for {label} via rule '{sanitize_log(rule_name)}' ({channel}) failed: {sanitize_log(repr(e))}")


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
        rules = job_rules(cur, job_id, job)
    except Exception as e:
        exec_logger.error(f"Notification lookup for job {job_id} failed: {e}")
        return
    finally:
        cur.close()
        conn.close()

    send_to_rules(rules, f"job {job_id} ({job['status']})", lambda cfg: build_job_notification(cfg, job_id, job),
                  f"netpac-{job_id}")


def notify_job_finished(job_id):
    """Starts sending the notifications for a finished job in the background."""

    thread = threading.Thread(target=_notify_job_finished_worker, args=(job_id,), daemon=True)
    thread.start()


def workflow_notify_statuses(run_status, step_statuses):
    """Returns the statuses a workflow run counts for, in the order of NOTIFY_STATUSES.

    A step that failed counts too, so a successful rollback doesn't hide that the update before it failed.
    """

    found = {run_status, *(status for status in step_statuses if status in ('failed', 'timeout', 'cancelled'))}
    return [status for status in NOTIFY_STATUSES if status in found]


def build_workflow_notification(cfg, run_id, run, steps):
    """Builds subject, plain text and HTML for a finished workflow; steps: list of (name, status, job id, message)."""

    status = run['status']
    icon = NOTIFY_STATUS_ICONS.get(status, '')
    failed = sum(1 for _, step_status, _, _ in steps if step_status in ('failed', 'timeout'))
    result = f"{status} with {failed} failed step(s)" if status == 'completed' and failed else status
    if status == 'completed' and failed:
        icon = '⚠️'
    subject = f"[NetPAC] {icon} {result} – workflow {run['name']} (run #{run_id})"

    fields = [
        ("Workflow", run['name']),
        ("Started by", run['user_id']),
        ("Started", str(run['started_at'] or "-")),
        ("Finished", str(run['finished_at'] or "-")),
    ]
    if run['started_at'] and run['finished_at']:
        fields.append(("Duration", format_duration((run['finished_at'] - run['started_at']).total_seconds())))
    step_lines = [f"{NOTIFY_STATUS_ICONS.get(step_status, '⏭️')} {name}: {step_status}" + (f" (job #{job_id})" if job_id else "")
                  + (f" – {message}" if message else "") for name, step_status, job_id, message in steps]
    link = f"{cfg['base_url'].rstrip('/')}/workflows/runs/{run_id}" if cfg['base_url'] else None

    lines = [f"NetPAC workflow run #{run_id} {result}", ""]
    lines += [f"{label + ':':<12} {value}" for label, value in fields]
    lines += ["", "Steps:", *step_lines]
    if link:
        lines += ["", f"Details: {link}"]

    html = [f"<b>{icon} NetPAC workflow run #{run_id} {Markup.escape(result)}</b><br>"]
    html += [f"<b>{label}:</b> {Markup.escape(value)}<br>" for label, value in fields]
    html += ["<b>Steps:</b><br>", *(f"{Markup.escape(line)}<br>" for line in step_lines)]
    if link:
        html.append(f'<a href="{Markup.escape(link)}">Open workflow run</a>')
    return " ".join(subject.split()), "\n".join(lines), "".join(html)


def _notify_workflow_finished_worker(run_id):
    """Sends the notifications for a finished workflow (once per run)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE workflow_runs SET notified_at = NOW() "
                    "WHERE run_id = %s AND notified_at IS NULL AND status <> 'running'", (run_id,))
        if cur.rowcount != 1:
            return
        cur.execute("SELECT name, user_id, status, started_at, finished_at, edges FROM workflow_runs WHERE run_id = %s", (run_id,))
        run = dict(zip(('name', 'user_id', 'status', 'started_at', 'finished_at', 'edges'), cur.fetchone()))
        cur.execute("SELECT node_key, name, status, job_id, message FROM workflow_run_nodes "
                    "WHERE run_id = %s ORDER BY node_key", (run_id,))
        nodes = {row[0]: row[1:] for row in cur.fetchall()}
        steps = [nodes[key] for key in topological_order(nodes, json.loads(run['edges']))]
        wanted = " OR ".join(f"on_{status} = 1" for status in workflow_notify_statuses(run['status'], [s[1] for s in steps]))
        cur.execute(f"SELECT rule_id, name, channel, target FROM notification_rules "
                    f"WHERE is_active = 1 AND workflows = 1 AND ({wanted})")
        rules = cur.fetchall()
    except Exception as e:
        exec_logger.error(f"Notification lookup for workflow run {run_id} failed: {e}")
        return
    finally:
        cur.close()
        conn.close()

    send_to_rules(rules, f"workflow run {run_id} ({run['status']})",
                  lambda cfg: build_workflow_notification(cfg, run_id, run, steps), f"netpac-workflow-{run_id}")


def notify_workflow_finished(run_id):
    """Starts sending the notifications for a finished workflow in the background."""

    threading.Thread(target=_notify_workflow_finished_worker, args=(run_id,), daemon=True).start()


def build_approval_notification(cfg, run_id, run_name, user_id, step_name, instructions, timeout_hours):
    """Builds subject, plain text and HTML for a workflow step that waits for a person."""

    fields = [("Workflow", run_name), ("Started by", user_id), ("Step", step_name)]
    if timeout_hours:
        fields.append(("Decide within", f"{timeout_hours} hour(s)"))
    link = f"{cfg['base_url'].rstrip('/')}/workflows/runs/{run_id}" if cfg['base_url'] else None

    lines = [f"NetPAC workflow run #{run_id} is waiting for approval", ""]
    lines += [f"{label + ':':<14} {value}" for label, value in fields]
    html = [f"<b>✋ NetPAC workflow run #{run_id} is waiting for approval</b><br>"]
    html += [f"<b>{label}:</b> {Markup.escape(value)}<br>" for label, value in fields]
    if instructions:
        lines += ["", instructions]
        html.append("<br>" + "<br>".join(str(Markup.escape(line)) for line in instructions.splitlines()) + "<br>")
    if link:
        lines += ["", f"Approve or reject: {link}"]
        html.append(f'<a href="{Markup.escape(link)}">Approve or reject</a>')
    subject = f"[NetPAC] ✋ approval needed – {step_name}, workflow {run_name} (run #{run_id})"
    return " ".join(subject.split()), "\n".join(lines), "".join(html)


def _notify_approval_needed_worker(run_id, node_key):
    """Sends the notifications for a step that has just started to wait for approval."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT r.name, r.user_id, n.name, n.instructions, n.timeout_hours
            FROM workflow_run_nodes n JOIN workflow_runs r ON r.run_id = n.run_id
            WHERE n.run_id = %s AND n.node_key = %s AND n.status = 'approval'
        """, (run_id, node_key))
        step = cur.fetchone()
        if not step:
            return
        cur.execute("SELECT rule_id, name, channel, target FROM notification_rules "
                    "WHERE is_active = 1 AND workflows = 1 AND on_approval = 1")
        rules = cur.fetchall()
    except Exception as e:
        exec_logger.error(f"Notification lookup for the approval in workflow run {run_id} failed: {e}")
        return
    finally:
        cur.close()
        conn.close()

    send_to_rules(rules, f"approval in workflow run {run_id}", lambda cfg: build_approval_notification(cfg, run_id, *step),
                  f"netpac-approval-{run_id}-{node_key}")


def notify_approval_needed(run_id, node_key):
    """Starts sending the notifications for a step that waits for approval in the background."""

    threading.Thread(target=_notify_approval_needed_worker, args=(run_id, node_key), daemon=True).start()
