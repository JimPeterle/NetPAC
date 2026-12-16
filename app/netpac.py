# --------------------
#   Import library
# --------------------
from flask import Flask, render_template, request, redirect, url_for, flash, session, make_response, send_from_directory
from flask import has_request_context, g
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from pyrad.client import Client, Timeout as RadiusTimeout
from pyrad.dictionary import Dictionary
import pyrad.packet
import pymysql
import os
import subprocess
from dotenv import dotenv_values
import markdown
from markupsafe import Markup
from flask_bcrypt import Bcrypt
import logging
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from flask_limiter import Limiter
from flask import abort
from flask_wtf.csrf import CSRFProtect
import tempfile
import uuid
from werkzeug.middleware.proxy_fix import ProxyFix
import re
import threading
import json
import functools
import csv
import hashlib
import hmac
import traceback
from cryptography.fernet import Fernet
import base64
import inspect
from datetime import date, datetime, timedelta, timezone
import pyotp
import qrcode
import io
import shutil
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.triggers.cron import CronTrigger
import glob
import pwd
import signal
import time
from flask import jsonify
import urllib
import urllib.parse
import urllib.request
import urllib.error
import smtplib
import ssl
from email.message import EmailMessage
from db_migrations import run_migrations, MigrationError
from queue_rules import jobs_conflict
from secret_backends import (BACKEND_TYPES, VAULT_AUTH_METHODS, SECRET_SOURCES, SecretBackendError,
                            parse_backend_form, clean_reference, make_client)
from metrics import (METRICS_CACHE_SECONDS, METRICS_ENABLED_SETTING, METRICS_TOKEN_SETTING, JOB_TYPES, FINAL_STATUSES,
                     new_metrics_token, metrics_token_valid, labels_key, render as render_metrics)
from retention import HISTORY_RETENTION_SETTING, parse_retention_days, stored_retention_days
from validation import (MAX_SCRIPT_VARS, MAX_FORKS, validate_hostname, parse_var_count, validate_password, parse_extra_vars,
                        parse_forks, forks_info, forks_args)
from host_vars import (parse_host_vars, load_host_vars, host_vars_text, dump_vars, group_vars, merge_vars, show_value,
                       build_inventory, dump_inventory)
from graph_builder import GraphError, build_playbook_dot
from netbox_sync import (FILTER_KEYS, NetBoxError, clean_token, clean_url, parse_filter, parse_platform_map, format_platform_map,
                         fetch_objects, to_host, plan_sync, netbox_vars, load_data)
from redaction import REDACTED_VALUE, SENSITIVE_VAR_RE, history_variables, csv_safe, hide_sensitive
from survey import parse_template_fields, collect_survey_values, survey_defaults_form, survey_env_value
from job_output import JobOutput
from roles import ROLE_LEVELS, ROLE_LABELS, PROTECTED_ADMIN, ROLE_DENIED_MESSAGES, effective_role, role_at_least
from api_rules import (TOKEN_DAYS, new_token, hash_token, bearer_token, token_expiry, may_use_api, may_create_token,
                       validate_token_name, vars_to_dict, clean_host, clean_group)


# --------------------
#   Configuration variables
# --------------------
dir_path = os.path.dirname(os.path.realpath(__file__))
BASE_DIR = os.path.dirname(dir_path)
CONFIG_DIR = os.path.join(BASE_DIR, "config")
STATE_DIR = os.environ.get("NETPAC_STATE_DIR") or CONFIG_DIR


def config_path(name, folder=CONFIG_DIR):
    """Returns the path of a local config file; falls back to its old place in the main folder (before 7.0.0)."""

    path = os.path.join(folder, name)
    legacy = os.path.join(BASE_DIR, name)
    return legacy if not os.path.exists(path) and os.path.exists(legacy) else path


APP_VERSION = "9.6.1"
DEFAULT_PASSWORD = "admin"
db_database = "netpac_db"
SSL_CERT_DIR = "/etc/netpac/certs"
IN_DOCKER = os.environ.get("NETPAC_DOCKER") == "1"
BACKUP_DIR = os.path.join(os.path.dirname(BASE_DIR), "netpac_backups")
SECRET_FILE = config_path("secret.env")
DB_CNF_FILE = config_path("db_secrets.cnf")
VENV_DIR = os.path.join(BASE_DIR, "venv")


# --------------------
#   Initialize Logger 
# --------------------
class OneLineFormatter(logging.Formatter):
    """Writes every log record on one line: line breaks inside are escaped, so nobody can forge extra log lines."""

    def format(self, record):
        """Formats the record and escapes CR and LF."""

        return super().format(record).replace("\r", "\\r").replace("\n", "\\n")


logger = logging.getLogger()
file_handler = logging.FileHandler("/var/log/netpac/netpac.log", mode="a", encoding="utf-8")
logger.addHandler(file_handler)
logger.setLevel("INFO")
formatter = OneLineFormatter("{asctime} - {levelname} - {message}", style="{", datefmt="%Y-%m-%d %H:%M")
file_handler.setFormatter(formatter)

# --------------------
#   Initialize schedule logger 
# --------------------
scheduler_logger = logging.getLogger('netpac_scheduler')
scheduler_logger.propagate = False
scheduler_handler = logging.FileHandler('/var/log/netpac/scheduler.log')
scheduler_handler.setFormatter(OneLineFormatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M'))
scheduler_logger.addHandler(scheduler_handler)
scheduler_logger.setLevel(logging.INFO)

# --------------------
#   Initialize execution logger 
# --------------------
exec_logger = logging.getLogger('netpac_execution')
exec_logger.propagate = False
exec_handler = logging.FileHandler('/var/log/netpac/execution.log')
exec_handler.setFormatter(OneLineFormatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M'))
exec_logger.addHandler(exec_handler)
exec_logger.setLevel(logging.INFO)


# ---------------------------------------
#   Log level adjustment 
# ---------------------------------------
logging.getLogger('werkzeug').propagate = False

logging.getLogger('apscheduler').setLevel(logging.WARNING)

def sanitize_log(value) -> str:
    """Removes line breaks from a value so it can't forge extra log lines."""

    return str(value).replace('\n', ' ').replace('\r', ' ').strip()


# -------------------------------------------------
#   Filter for removce traceback logs from logfile
# -------------------------------------------------
class TracebackInfoFilter(logging.Filter):
    """Logging filter that keeps tracebacks out of the log file."""

    def __init__(self, clear=True):
        """Sets whether tracebacks are hidden (True) or restored (False)."""

        self.clear = clear
    def filter(self, record):
        """Hides or restores the traceback of a log record."""

        if self.clear:
            record._exc_info_hidden, record.exc_info = record.exc_info, None
            record.exc_text = None
        elif hasattr(record, "_exc_info_hidden"):
            record.exc_info = record._exc_info_hidden
            del record._exc_info_hidden
        return True

file_handler.addFilter(TracebackInfoFilter())


# -----------------------------------------
#   Load .env file and map them to variable
# -----------------------------------------
secret_config = dotenv_values(SECRET_FILE)


# -----------------------------------------
#   Encryption Key Management (Used to encrypt passwords in the database)
# -----------------------------------------
def ensure_encryption_key():
    """Returns the ENCRYPTION_KEY from secret.env if it is a valid Fernet key, else None."""

    existing_key = secret_config.get("ENCRYPTION_KEY")
    if not existing_key:
        logger.error("ENCRYPTION_KEY not found in secret.env")
        logger.error("The Secrets feature will be disabled.")
        logger.error("To use Secrets, generate a key and add to secret.env.")
        return None
    
    try:
        Fernet(existing_key.encode())
        return existing_key
    except Exception as e:
        logger.error(f"ENCRYPTION_KEY has an invalid format: {e}")
        logger.error("The Secrets feature will be disabled.")
        logger.error("To use Secrets, generate a key and add to secret.env.")
        return None

encryption_key = ensure_encryption_key()


# --------------------
#   Secret Encryption
# --------------------
class SecretEncryption:
    """Encrypts and decrypts stored secrets with the Fernet key."""

    def __init__(self, key):
        """Initialises the cipher; encryption is disabled if the key is missing or invalid."""

        if key is None:
            self.cipher = None
            logger.warning("Encryption NOT initialized - Secrets feature disabled")
            return
            
        try:
            self.cipher = Fernet(key.encode())
        except Exception as e:
            self.cipher = None
            logger.error(f"Error initializing encryption: {e}")
    
    def is_available(self):
        """Returns True if encryption can be used."""

        return self.cipher is not None
    
    def encrypt(self, password: str) -> str:
        """Encrypts a plain text value."""

        if not self.is_available():
            raise ValueError("Encryption not available - ENCRYPTION_KEY is missing or invalid")
        try:
            return self.cipher.encrypt(password.encode()).decode()
        except Exception as e:
            logger.error(f"Encryption error: {e}")
            raise
    
    def decrypt(self, encrypted_password: str) -> str:
        """Decrypts a value encrypted with encrypt()."""

        if not self.is_available():
            raise ValueError("Decryption not available - ENCRYPTION_KEY is missing or invalid")
        try:
            return self.cipher.decrypt(encrypted_password.encode()).decode()
        except Exception as e:
            logger.error(f"Decryption error: {e}")
            raise


# --------------------
#   secret.env parameter
# --------------------
encryption = SecretEncryption(encryption_key)


# --------------------
#   TOTP secret storage
# --------------------
TOTP_PLAIN_RE = re.compile(r'^[A-Z2-7]{16,64}=*$')

def encrypt_totp_secret(secret):
    """Encrypts a TOTP secret for storage (plain text if no key is configured)."""

    if encryption.is_available():
        return encryption.encrypt(secret)
    logger.warning("ENCRYPTION_KEY missing — TOTP secret is stored unencrypted")
    return secret


def decrypt_totp_secret(stored):
    """Returns (secret, needs_reencrypt) for a stored TOTP secret."""

    if not stored:
        return None, False
    if TOTP_PLAIN_RE.match(stored):
        return stored, encryption.is_available()
    try:
        return encryption.decrypt(stored), False
    except Exception as e:
        logger.critical(
            f"Cannot decrypt TOTP secret ({type(e).__name__}) — ENCRYPTION_KEY in secret.env is missing or was changed. "
            "Affected users can't log in until their TOTP is reset, see docs/troubleshooting.md 'Lost or changed ENCRYPTION_KEY'."
        )
        return None, False


TOTP_VALID_WINDOW = 1

def match_totp_counter(secret, code):
    """Returns the time step a TOTP code belongs to (±1 step), or None."""

    code = (code or "").strip()
    if not re.fullmatch(r'\d{6}', code):
        return None
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // totp.interval
    for counter in range(current - TOTP_VALID_WINDOW, current + TOTP_VALID_WINDOW + 1):
        if hmac.compare_digest(totp.generate_otp(counter), code):
            return counter
    return None


def consume_totp_code(cur, username, secret, code):
    """Checks a TOTP code and marks it as used, so it can't be used twice."""

    counter = match_totp_counter(secret, code)
    if counter is None:
        return False
    cur.execute("""
        UPDATE user SET totp_last_counter = %s
        WHERE name = %s AND (totp_last_counter IS NULL OR totp_last_counter < %s)
    """, (counter, username, counter))
    return cur.rowcount == 1


REQUIRED_SETTINGS = ("FLASK_KEY", "DB_USER", "DB_PW", "DB_IP", "DB_PORT")

missing_settings = [key for key in REQUIRED_SETTINGS if not secret_config.get(key)]
if missing_settings:
    logger.critical(f"secret.env is missing required values: {', '.join(missing_settings)} — NetPAC can't start")
    raise SystemExit(f"NetPAC: secret.env is missing required values: {', '.join(missing_settings)}")

try:
    db_port = int(secret_config["DB_PORT"])
except ValueError:
    logger.critical("DB_PORT in secret.env is not a number — NetPAC can't start")
    raise SystemExit("NetPAC: DB_PORT in secret.env must be a number")

flask_key = secret_config["FLASK_KEY"]
db_user = secret_config["DB_USER"]
db_pw = secret_config["DB_PW"]
db_ip = secret_config["DB_IP"]


# --------------------
#   Flask parameter
# --------------------
app = Flask(__name__)
bcrypt = Bcrypt(app)
DUMMY_PASSWORD_HASH = bcrypt.generate_password_hash(uuid.uuid4().hex).decode('utf-8')
app.secret_key = flask_key
app.config['ENV'] = 'production'
app.config['DEBUG'] = False
app.config['TESTING'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['SESSION_COOKIE_HTTPONLY'] = True  
app.config['SESSION_COOKIE_SECURE'] = True     
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax' 
app.jinja_env.filters['fromjson'] = json.loads


# --------------------
#   Local frontend libraries (static/vendor, see update_vendor.py)
# --------------------
def load_vendor_manifest():
    """Loads the list of local frontend libraries from static/vendor/manifest.json."""

    try:
        with open(os.path.join(dir_path, "static", "vendor", "manifest.json"), "r", encoding="utf-8") as f:
            return {name: lib for name, lib in json.load(f).items() if not name.startswith("_")}
    except Exception as e:
        logger.error(f"Could not load static/vendor/manifest.json: {e}")
        return {}

VENDOR_LIBS = load_vendor_manifest()


_static_hashes = {}

def static_file_hash(filename):
    """Returns a short content hash of a static file for cache busting."""

    if filename not in _static_hashes:
        try:
            with open(os.path.join(dir_path, "static", filename), "rb") as f:
                _static_hashes[filename] = hashlib.sha256(f.read()).hexdigest()[:10]
        except OSError as e:
            logger.error(f"Could not hash static file {filename}: {e}")
            _static_hashes[filename] = APP_VERSION
    return _static_hashes[filename]


@app.context_processor
def inject_app_info():
    """Provides version, static_file() and limits to all templates."""

    def static_file(filename):
        """Returns the URL of a static file with its cache-busting hash."""

        return url_for("static", filename=filename, v=static_file_hash(filename))
    def can(role):
        """True if the logged-in user has at least the given role."""

        return current_user.is_authenticated and current_user.has_role(role)

    return {"app_version": APP_VERSION, "static_file": static_file, "can": can, "role_labels": ROLE_LABELS,
            "max_script_vars": MAX_SCRIPT_VARS, "max_username_length": MAX_USERNAME_LENGTH, "max_forks": MAX_FORKS}


app.add_template_filter(hide_sensitive, "hide_sensitive")


@app.template_filter("filesize")
def filesize_filter(size):
    """Formats a byte count as B, KB or MB."""

    if size is None:
        return ""
    for unit in ("B", "KB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} MB"


@app.context_processor
def inject_vendor():
    """Provides vendor() to all templates."""

    def vendor(name, key):
        """Returns the URL of a file from a local frontend library."""

        lib = VENDOR_LIBS.get(name)
        if not lib or key not in lib.get("files", {}):
            logger.error(f"Unknown vendor file: {name}/{key}")
            return ""
        return url_for("static", filename=f"vendor/{name}-{lib['version']}/{lib['files'][key]}")
    return {"vendor": vendor}
csrf = CSRFProtect(app)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=0,
    x_prefix=0
)

def get_real_ip():
    """Returns the client IP (behind nginx, resolved by ProxyFix)."""

    return sanitize_log(request.remote_addr or "")

limiter = Limiter(
    app=app,
    key_func=get_real_ip,
    default_limits=[],
    storage_uri="memory://"
)

# --------------------
#   Define Radius
# --------------------
def load_radius_config():
    """Loads the RADIUS settings (without the secret)."""

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT server, port, encrypted_secret, timeout FROM radius WHERE id = 1")
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        return {'server_host': '', 'server_port': 1812, 'secret_set': False, 'timeout': 5}

    server_host, server_port, encrypted_secret, timeout = row
    return {
        'server_host': server_host or '',
        'server_port': server_port or 1812,
        'secret_set': bool(encrypted_secret),
        'timeout': timeout or 5
    }


RADIUS_ENFORCE_MA = "enforce_ma" in inspect.signature(Client.__init__).parameters
RADIUS_TIMEOUT_HINT = ("No valid reply from the RADIUS server — it is unreachable, the shared secret is wrong, "
                       "or the server doesn't send a Message-Authenticator (required against BlastRADIUS)")

RADIUS_CAN_VERIFY_MA = hasattr(pyrad.packet.Packet, "verify_message_authenticator")
RADIUS_MA_MISSING_HINT = ("The RADIUS reply has no valid Message-Authenticator — enable it on the RADIUS server "
                          "(required against BlastRADIUS, CVE-2024-3596)")

if not RADIUS_ENFORCE_MA and not RADIUS_CAN_VERIFY_MA:
    logger.warning("The installed pyrad version can't verify the Message-Authenticator of RADIUS replies "
                   "(BlastRADIUS, CVE-2024-3596). Update pyrad to close this.")


def make_radius_client(server_host, server_port, secret, timeout):
    """Creates a RADIUS client that requires a Message-Authenticator if supported."""

    options = {"enforce_ma": True} if RADIUS_ENFORCE_MA else {}
    return Client(
        server=server_host,
        authport=server_port,
        secret=secret.encode(),
        dict=Dictionary(os.path.join(CONFIG_DIR, "dictionary")),
        timeout=timeout,
        **options
    )


def radius_reply_is_authentic(req, reply, secret):
    """Returns True if a RADIUS reply carries a valid Message-Authenticator (BlastRADIUS protection)."""

    if RADIUS_ENFORCE_MA or not RADIUS_CAN_VERIFY_MA:
        return True
    if not getattr(reply, "message_authenticator", None):
        return False
    try:
        return reply.verify_message_authenticator(secret=secret.encode(),
                                                  original_authenticator=req.authenticator,
                                                  original_code=req.code)
    except Exception as e:
        logger.error(f"RADIUS Message-Authenticator check failed: {e}")
        return False


def get_radius_secret():
    """Returns the decrypted RADIUS shared secret, or None."""

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT encrypted_secret FROM radius WHERE id = 1")
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row[0]:
        return None

    try:
        return encryption.decrypt(row[0])
    except Exception as e:
        logger.error(f"Failed to decrypt RADIUS secret: {e}")
        return None


# --------------------
#   Notifications
# --------------------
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


# --------------------
#   SQL Config
# --------------------
def get_db():
    """Opens a new database connection."""

    return pymysql.connect(
        user=db_user,
        password=db_pw,
        host=db_ip,
        database=db_database,
        port=db_port,
        autocommit=True
)


# --------------------
#   Database migrations
# --------------------
try:
    run_migrations(get_db, logger, DB_CNF_FILE, BACKUP_DIR, db_database)
except MigrationError as e:
    logger.critical(f"Database migration failed — NetPAC can't start: {e}")
    raise SystemExit(f"NetPAC: database migration failed: {e}")


# --------------------
#   Audit log
# --------------------
AUDIT_RETENTION_DAYS = 365


def audit(action, target=None, details=None, user=None):
    """Writes an entry to the audit log; never raises, so it can't break the action itself."""

    try:
        ip = None
        if has_request_context():
            ip = get_real_ip()
            if user is None and current_user and current_user.is_authenticated:
                user = current_user.id
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "INSERT INTO audit_log (username, ip, action, target, details) VALUES (%s, %s, %s, %s, %s)",
                (str(user or "-")[:100], ip, action, str(target)[:255] if target else None,
                 str(details) if details else None)
            )
        finally:
            cur.close()
            conn.close()
    except Exception as e:
        logger.error(f"Audit log entry '{action}' failed: {e}")


def add_archived_counts(cur, counts):
    """Adds {(metric, labels key): value} to the archived counts, so metric counters survive the cleanup."""

    rows = [(metric, labels, value) for (metric, labels), value in counts.items() if value]
    if rows:
        cur.executemany("INSERT INTO metric_counters (metric, labels, value) VALUES (%s, %s, %s) "
                        "ON DUPLICATE KEY UPDATE value = value + VALUES(value)", rows)


def cleanup_audit_log():
    """Deletes audit log entries older than AUDIT_RETENTION_DAYS."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'login.failed' "
                    "AND created_at < DATE_SUB(NOW(), INTERVAL %s DAY)", (AUDIT_RETENTION_DAYS,))
        add_archived_counts(cur, {("login_failures", labels_key({})): cur.fetchone()[0]})
        cur.execute("DELETE FROM audit_log WHERE created_at < DATE_SUB(NOW(), INTERVAL %s DAY)", (AUDIT_RETENTION_DAYS,))
        conn.commit()
        if cur.rowcount:
            scheduler_logger.info(f"Audit log cleanup: {cur.rowcount} entries older than {AUDIT_RETENTION_DAYS} days deleted")
    except Exception as e:
        conn.rollback()
        scheduler_logger.error(f"Audit log cleanup failed: {e}")
    finally:
        cur.close()
        conn.close()


# --------------------
#   Schedule Config
# --------------------
jobstore_url = (f"mysql+pymysql://{urllib.parse.quote_plus(db_user or '')}:{urllib.parse.quote_plus(db_pw or '')}"
                f"@{db_ip}:{db_port}/{db_database}")
jobstores = {'default': SQLAlchemyJobStore(url=jobstore_url)}

scheduler = BackgroundScheduler(jobstores=jobstores)
scheduler.start(paused=True)
scheduler_logger.info("Scheduler initialized in paused mode (web worker) — job execution handled by netpac-scheduler.service")

def parse_schedule(expression):
    """Splits a cron expression into the fields APScheduler expects."""

    parts = expression.split()
    return {
        'minute': parts[0],
        'hour': parts[1],
        'day': parts[2],
        'month': parts[3],
        'day_of_week': parts[4]
    }

def schedule_owner_allowed(cur, username):
    """True if the owner of a schedule still exists and has at least the operator role."""

    if username == PROTECTED_ADMIN:
        return True
    cur.execute("SELECT role FROM user WHERE name = %s", (username,))
    row = cur.fetchone()
    return bool(row) and role_at_least(row[0], "operator")


def pause_user_schedules(cur, username):
    """Deactivates all schedules of a user (deleted or downgraded to viewer); returns their ids."""

    cur.execute("SELECT job_id FROM schedule_jobs WHERE user_id = %s AND is_active = TRUE", (username,))
    ids = [row[0] for row in cur.fetchall()]
    for schedule_id in ids:
        cur.execute("UPDATE schedule_jobs SET is_active = FALSE WHERE job_id = %s", (schedule_id,))
        try:
            scheduler.remove_job(str(schedule_id))
        except Exception:
            # the schedule is not registered (any more), nothing to remove
            pass
    return ids


def trigger_schedule_job(job_id, script_name, user_id, target, variables, secrets_json, use_venv=False, job_type='python'):
    """Queues a scheduled script or playbook (called by the scheduler); the executor runs it."""

    conn = get_db()
    cur = conn.cursor()
    vars_dict = json.loads(variables) if variables else {}
    
    try:
        cur.execute("SELECT GET_LOCK(%s, 0)", (f"job_{script_name}",))
        lock = cur.fetchone()[0]
        
        if lock != 1:
            return

        cur.execute("SELECT is_active, user_id, template_id FROM schedule_jobs WHERE job_id = %s", (job_id,))
        active_row = cur.fetchone()
        if not active_row or not active_row[0]:
            scheduler_logger.info(f"Job {job_id} ({script_name}) is inactive in DB — removing from scheduler and skipping")
            try:
                scheduler.remove_job(str(job_id))
            except Exception:
                # the schedule is not registered (any more), nothing to remove
                pass
            return

        user_id = active_row[1]
        if not schedule_owner_allowed(cur, user_id):
            cur.execute("UPDATE schedule_jobs SET is_active = FALSE WHERE job_id = %s", (job_id,))
            conn.commit()
            try:
                scheduler.remove_job(str(job_id))
            except Exception:
                # the schedule is not registered (any more), nothing to remove
                pass
            scheduler_logger.warning(f"Schedule #{job_id} ({script_name}) paused: owner '{user_id}' no longer exists or is not an operator")
            audit("schedule.paused", f"#{job_id}", f"owner {user_id} no longer exists or is not an operator", user="scheduler")
            return

        template = None
        if active_row[2]:
            template, error = build_template_job(cur, active_row[2])
            if error:
                scheduler_logger.warning(f"Schedule #{job_id} skipped: {error}")
                audit("schedule.skipped", f"#{job_id}", error, user="scheduler")
                return
            script_name, target, secrets_json = template["script_name"], template["target"], template["secrets_json"]
            job_type = template["job_type"]

        cur.execute("""
            SELECT COUNT(*) FROM history_jobs
            WHERE script_name = %s AND COALESCE(target, '') = %s AND job_type = %s AND status = 'planned'
        """, (script_name, target or "", job_type))
        if cur.fetchone()[0] > 0:
            exec_logger.info(f"Schedule #{job_id} ({sanitize_log(script_name)}) is still queued from its last run, skipping")
            return

        history_vars = variables
        if template:
            payload = template["payload"]
            history_vars = template["variables"]
        elif job_type == 'ansible':
            extra_vars = vars_dict.get('extra_vars') or {}
            payload = {"extra_vars": json.dumps(extra_vars) if extra_vars else "", **forks_info(vars_dict.get('forks'))}
            history_vars = history_variables(extra_vars, **{k: v for k, v in vars_dict.items() if k != 'extra_vars'})
        else:
            payload = {"variables": variables, "use_venv": bool(use_venv)}
        queued_id = enqueue_job(script_name, user_id, target, history_vars, secrets_json, job_type, payload)
        exec_logger.info(f"Schedule #{job_id} ({sanitize_log(script_name)}) queued as job #{queued_id}")
    finally:
        cur.execute("SELECT RELEASE_LOCK(%s)", (f"job_{script_name}",))
        cur.close()
        conn.close()


SCHEDULE_JOB_COLUMNS = "job_id, script_name, user_id, target, variables, credential, use_venv, job_type, schedule_expression"

def register_schedule_job(job_id, script_name, user_id, target, variables, secrets_json, use_venv, job_type, schedule_expression):
    """Adds or replaces a schedule in APScheduler."""

    scheduler.add_job(
        trigger_schedule_job,
        trigger='cron',
        id=str(job_id),
        max_instances=1,
        replace_existing=True,
        kwargs={
            'job_id': job_id,
            'script_name': script_name,
            'user_id': user_id,
            'target': target,
            'variables': variables,
            'secrets_json': secrets_json,
            'use_venv': bool(use_venv),
            'job_type': job_type or 'python'
        },
        **parse_schedule(schedule_expression)
    )


def load_jobs_from_db():
    """Registers all active schedules from the database (scheduler start)."""

    scheduler_logger.info("Loading jobs from DB...")
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(f"SELECT {SCHEDULE_JOB_COLUMNS} FROM schedule_jobs WHERE is_active = TRUE")
        jobs = cur.fetchall()
        scheduler_logger.info(f"Found {len(jobs)} active jobs")
        cur.close()
        conn.close()

        for job in jobs:
            try:
                register_schedule_job(*job)
                scheduler_logger.info(f"Job-ID {job[0]} loaded: {job[1]} with schedule plan {job[8]}")
            except Exception as e:
                scheduler_logger.error(f"Error loading job {job[0]}: {e}")

    except Exception as e:
        scheduler_logger.error(f"Error in load_jobs_from_db: {e}")


# --------------------
#   Environment for child processes
# --------------------
TOOL_PATH_PREFIX = '/usr/bin:/usr/local/bin:'

JOB_ENV_WHITELIST = (
    'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LANGUAGE', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR',
    'http_proxy', 'https_proxy', 'no_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY',
    'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
    'ANSIBLE_CONFIG', 'ANSIBLE_COLLECTIONS_PATH', 'ANSIBLE_COLLECTIONS_PATHS',
)

def tool_env(**extra):
    """Environment for NetPAC's own tools (pip, git, ansible-galaxy, mysqldump)."""

    env = os.environ.copy()
    env['PATH'] = TOOL_PATH_PREFIX + env.get('PATH', '')
    env.update(extra)
    return env


def job_env(**extra):
    """Minimal environment for user scripts and playbooks (whitelist only)."""

    env = {key: value for key, value in os.environ.items() if key in JOB_ENV_WHITELIST}
    env['PATH'] = TOOL_PATH_PREFIX + env.get('PATH', '')
    env['NETPAC_DATA_DIR'] = DATA_DIR
    env.update(extra)
    return env


# --------------------
#   Validate path
# --------------------
SCRIPTS_DIR = "/var/lib/netpac/scripts"
PLAYBOOKS_DIR = "/var/lib/netpac/playbooks"
GIT_DIR = "/var/lib/netpac/git"
DATA_DIR = "/var/lib/netpac/data"
PLAYBOOK_EXTENSIONS = ('.yml', '.yaml')

def is_safe_path(target: str, base_dir: str) -> bool:
    """Returns True if a path stays inside base_dir (symlinks resolved)."""

    base_dir = os.path.realpath(base_dir)
    target = os.path.realpath(target)
    return target == base_dir or target.startswith(base_dir + os.sep)


def resolve_repo_path(subpath, local_dir):
    """Maps a UI path (local or git/...) to (base_dir, real path); real path is None if unsafe."""

    if subpath == "git" or subpath.startswith("git/"):
        base_dir = os.path.realpath(GIT_DIR)
        rel_path = subpath[len("git"):].lstrip("/")
    else:
        base_dir = os.path.realpath(local_dir)
        rel_path = subpath

    target = os.path.realpath(os.path.join(base_dir, rel_path))
    if target == base_dir:
        return base_dir, base_dir
    if not target.startswith(base_dir + os.sep):
        return base_dir, None
    if is_in_git_metadata(target, base_dir):
        return base_dir, None
    return base_dir, target


def is_in_git_metadata(path, base_dir):
    """Returns True if a path lies inside a .git folder."""

    return ".git" in os.path.relpath(path, base_dir).split(os.sep)


def is_listable(path, base_dir):
    """Returns True if a file may be shown in lists (no symlink out of the folder or into .git)."""

    real = os.path.realpath(path)
    return is_safe_path(real, base_dir) and not is_in_git_metadata(real, os.path.realpath(base_dir))


def list_repo_files(local_dir, extensions):
    """Lists all matching files of a folder and the Git checkout (prefixed 'git/')."""

    result = []
    roots = [(local_dir, "")]
    if os.path.exists(GIT_DIR):
        roots.append((GIT_DIR, "git/"))

    for base, prefix in roots:
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d != '.git']
            for file in files:
                full_path = os.path.join(root, file)
                if file.endswith(extensions) and is_listable(full_path, base):
                    result.append(prefix + os.path.relpath(full_path, base))
    return sorted(result)


def file_entry(full_path, name, path, extensions=None):
    """Returns name, path and details (item count or size, last change) of a file or folder."""

    is_dir = os.path.isdir(full_path)
    entry = {"name": name, "path": path, "is_dir": is_dir, "count": None, "size": None, "modified": None}
    try:
        entry["modified"] = datetime.fromtimestamp(os.stat(full_path).st_mtime)
        if is_dir:
            entry["count"] = len([n for n in os.listdir(full_path)
                                  if n != '.git' and (extensions is None or n.endswith(extensions)
                                                      or os.path.isdir(os.path.join(full_path, n)))])
        else:
            entry["size"] = os.path.getsize(full_path)
    except OSError:
        # the file vanished or can't be read, it is listed without details
        pass
    return entry


def sort_entries(entries):
    """Sorts folders first, then files, each alphabetically."""

    return sorted(entries, key=lambda e: (not e["is_dir"], e["name"].lower()))


def repo_file_entries(local_dir, extensions):
    """Like list_repo_files(), but with details for each file (for the search lists)."""

    entries = []
    for rel in list_repo_files(local_dir, extensions):
        full = os.path.join(GIT_DIR, rel[4:]) if rel.startswith("git/") else os.path.join(local_dir, rel)
        entries.append(file_entry(full, rel, rel))
    return entries


def list_dir_entries(target, subpath, base_dir, extensions):
    """Lists the folders and the files with the given extensions of one folder for the file browser."""

    entries = []
    for name in (os.listdir(target) if os.path.isdir(target) else []):
        full = os.path.join(target, name)
        if name == '.git' or not is_listable(full, base_dir):
            continue
        if not os.path.isdir(full) and not name.endswith(extensions):
            continue
        entries.append(file_entry(full, name, os.path.join(subpath, name) if subpath else name, extensions))
    return sort_entries(entries)


def load_secret_choices():
    """Returns name and username of all secrets for selection fields."""

    if not encryption.is_available():
        return []
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name, username, secret_type FROM secrets ORDER BY name")
        return [{'name': row[0], 'username': row[1], 'type': row[2], 'type_label': SECRET_TYPES.get(row[2], row[2])}
                for row in cur.fetchall()]
    finally:
        cur.close()
        conn.close()


# --------------------
#   Job output limit and timeout
# --------------------
JOB_TIMEOUT_SECONDS = 4 * 3600
JOB_OUTPUT_READ_CHUNK = 64 * 1024
JOB_KILL_GRACE_SECONDS = 10


def stop_process_group(process):
    """Stops a job's process group: SIGTERM first, SIGKILL for whatever is left after a grace period."""

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=JOB_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        # still running after the grace period, it is killed below
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        # the process has already ended
        pass


def stream_job_output(process, job_id, append_live_output):
    """Reads a job's output with size limit and timeout; returns (output, timed_out)."""

    output = JobOutput()
    expired = threading.Event()
    with EXECUTOR_JOBS_LOCK:
        EXECUTOR_JOBS[job_id] = process

    def on_timeout():
        """Stops the job when JOB_TIMEOUT_SECONDS is exceeded."""

        expired.set()
        exec_logger.warning(f"Job {job_id} (PID {process.pid}) exceeded {JOB_TIMEOUT_SECONDS // 3600} h and is stopped")
        stop_process_group(process)

    timer = threading.Timer(JOB_TIMEOUT_SECONDS, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        last_update = time.time()
        for chunk in iter(lambda: process.stdout.readline(JOB_OUTPUT_READ_CHUNK), ""):
            output.add(chunk)
            if time.time() - last_update >= 1:
                live = output.take_live()
                if live:
                    append_live_output(live)
                last_update = time.time()
        process.wait()
    finally:
        timer.cancel()

    text = output.text()
    if expired.is_set():
        text += f"\n[NetPAC] Job was stopped after {JOB_TIMEOUT_SECONDS // 3600} hours (timeout).\n"
    return text, expired.is_set()


JOB_OUTPUT_FALLBACK_BYTES = 1024 * 1024


def save_job_result(job_id, status, output, duration):
    """Stores the final status and output of a job; stores only the end of the output if the full text is rejected."""

    attempts = (
        output,
        "[NetPAC] The output could not be stored completely, only the end is shown.\n\n" + output[-JOB_OUTPUT_FALLBACK_BYTES:],
        "[NetPAC] The output could not be stored.\n",
    )
    for text in attempts:
        try:
            conn = get_db()
        except Exception as e:
            exec_logger.error(f"Failed to store the result of job {job_id}: {e}")
            return
        cur = conn.cursor()
        try:
            cur.execute("""
                UPDATE history_jobs
                SET status = IF(status = 'cancelled', 'cancelled', %s),
                    output = CONCAT(%s, IF(status = 'cancelled', %s, '')),
                    finished_at = NOW(), duration = %s
                WHERE job_id = %s
            """, (status, text, JOB_CANCELLED_NOTE, duration, job_id))
            conn.commit()
            return
        except Exception as e:
            exec_logger.error(f"Failed to store the result of job {job_id} ({len(text)} characters): {e}")
        finally:
            try:
                cur.close()
                conn.close()
            except Exception:
                # the connection is already broken, nothing left to close
                pass


# --------------------
#   Stale job cleanup
# --------------------
JOB_CANCELLED_NOTE = "\n[NetPAC] Job was cancelled.\n"
JOB_INTERRUPTED_NOTE = "\n[NetPAC] Job was interrupted (process no longer running, e.g. after a NetPAC restart).\n"
EXECUTOR_JOBS = {}
EXECUTOR_JOBS_LOCK = threading.Lock()
EXECUTOR_STOPPING = set()


def reap_stale_jobs(startup=False):
    """Marks running jobs the executor does not own (anymore) as failed; at startup all running jobs are stale."""

    with EXECUTOR_JOBS_LOCK:
        owned = set(EXECUTOR_JOBS)
    conn = get_db()
    cur = conn.cursor()
    reaped = []
    try:
        cur.execute("SELECT job_id FROM history_jobs WHERE status = 'running'")
        for (job_id,) in cur.fetchall():
            if not startup and job_id in owned:
                continue
            cur.execute("""
                UPDATE history_jobs
                SET status = 'failed',
                    finished_at = NOW(),
                    duration = TIMESTAMPDIFF(SECOND, started_at, NOW()),
                    output = CONCAT(COALESCE(output, ''), %s)
                WHERE job_id = %s AND status = 'running'
            """, (JOB_INTERRUPTED_NOTE, job_id))
            if cur.rowcount == 1:
                exec_logger.warning(f"Job {job_id} marked as failed: its process is no longer running")
                reaped.append(job_id)
        conn.commit()
    except Exception as e:
        exec_logger.error(f"Error while cleaning up stale jobs: {e}")
        reaped = []
    finally:
        cur.close()
        conn.close()

    for job_id in reaped:
        notify_job_finished(job_id)


def stop_cancelled_jobs():
    """Stops the processes of jobs that were cancelled in the web interface."""

    with EXECUTOR_JOBS_LOCK:
        candidates = [job_id for job_id, process in EXECUTOR_JOBS.items()
                      if process is not None and job_id not in EXECUTOR_STOPPING]
    if not candidates:
        return

    conn = get_db()
    cur = conn.cursor()
    try:
        placeholders = ", ".join(["%s"] * len(candidates))
        cur.execute(f"SELECT job_id FROM history_jobs WHERE status = 'cancelled' AND job_id IN ({placeholders})", candidates)
        cancelled = [row[0] for row in cur.fetchall()]
    finally:
        cur.close()
        conn.close()

    for job_id in cancelled:
        with EXECUTOR_JOBS_LOCK:
            process = EXECUTOR_JOBS.get(job_id)
            if process is None or job_id in EXECUTOR_STOPPING:
                continue
            EXECUTOR_STOPPING.add(job_id)
        exec_logger.info(f"Stopping cancelled job {job_id} (PID {process.pid})")
        threading.Thread(target=stop_process_group, args=(process,), daemon=True).start()


def run_owned_job(job_id, target_fn, args):
    """Runs a job in the executor and releases it afterwards."""

    try:
        target_fn(*args)
    finally:
        with EXECUTOR_JOBS_LOCK:
            EXECUTOR_JOBS.pop(job_id, None)
            EXECUTOR_STOPPING.discard(job_id)


# --------------------
#   Job queue and executor
# --------------------

MAX_PARALLEL_JOBS = 5
EXECUTOR_POLL_SECONDS = 1
EXECUTOR_LOCK = "netpac_executor_claim"


def encode_payload(data):
    """Serializes the run parameters of a queued job (encrypted when a key is configured)."""

    text = json.dumps(data)
    return encryption.encrypt(text) if encryption.is_available() else text


def decode_payload(raw):
    """Reads the run parameters stored by encode_payload()."""

    if not raw:
        return {}
    return json.loads(raw if raw.startswith("{") else encryption.decrypt(raw))


def enqueue_job(script_name, user_id, target, variables, credential, job_type, payload, dry_run=False):
    """Adds a job to the queue (status 'planned'); the executor service starts it. Returns the job id."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO history_jobs
            (script_name, user_id, target, variables, status, started_at, credential, job_type, ansible_dry_run, run_payload)
            VALUES (%s, %s, %s, %s, 'planned', NOW(), %s, %s, %s, %s)
        """, (script_name, user_id, target, variables, credential, job_type, bool(dry_run), encode_payload(payload)))
        conn.commit()
        return cur.lastrowid
    finally:
        cur.close()
        conn.close()


def resolve_job_hosts(cur, target, job_type):
    """Returns the hostnames a job targets, using the same rules as the job execution."""

    if job_type == "ansible" and target == "localhost":
        return {"localhost"}

    hosts = set()
    for item in (target or "").split(","):
        item = item.strip()
        if not item:
            continue
        cur.execute("""
            SELECT DISTINCT h.hostname FROM hosts h
            JOIN host_group_membership m ON h.host_id = m.host_id
            JOIN host_groups g ON m.group_id = g.group_id
            WHERE g.name = %s AND h.is_active = TRUE AND h.netbox_missing = 0
        """, (item,))
        group_hosts = {row[0] for row in cur.fetchall()}
        if group_hosts:
            hosts |= group_hosts
            continue
        cur.execute("SELECT hostname FROM hosts WHERE hostname = %s AND is_active = TRUE AND netbox_missing = 0", (item,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Target '{item}' not found in database")
        hosts.add(row[0])
    return hosts


def fail_queued_job(cur, job_id, message):
    """Marks a queued job as failed before it started (e.g. its target no longer exists)."""

    cur.execute("""
        UPDATE history_jobs
        SET status = 'failed', finished_at = NOW(), duration = 0, run_payload = NULL,
            output = CONCAT(COALESCE(output, ''), %s)
        WHERE job_id = %s AND status IN ('planned', 'running')
    """, (f"ERROR: {message}\n", job_id))


def claim_next_jobs():
    """Starts queued jobs in order, up to MAX_PARALLEL_JOBS; a job waits while one of its hosts is busy or reserved."""

    started, failed = [], []
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT GET_LOCK(%s, 5)", (EXECUTOR_LOCK,))
        if cur.fetchone()[0] != 1:
            return
        try:
            cur.execute("SELECT script_name, resolved_hosts FROM history_jobs WHERE status = 'running'")
            running = list(cur.fetchall())
            free_slots = MAX_PARALLEL_JOBS - len(running)
            if free_slots <= 0:
                return

            cur.execute("""
                SELECT job_id, script_name, target, job_type FROM history_jobs
                WHERE status = 'planned' ORDER BY job_id
            """)
            waiting = []
            for job_id, script_name, target, job_type in cur.fetchall():
                if free_slots <= 0:
                    break
                try:
                    hosts = resolve_job_hosts(cur, target, job_type)
                except ValueError as e:
                    fail_queued_job(cur, job_id, str(e))
                    failed.append(job_id)
                    continue

                host_key = "\n".join(sorted(hosts))
                if any(jobs_conflict(name, other, script_name, host_key) for name, other in running + waiting):
                    waiting.append((script_name, host_key))
                    continue

                cur.execute("""
                    UPDATE history_jobs SET status = 'running', started_at = NOW(), resolved_hosts = %s
                    WHERE job_id = %s AND status = 'planned'
                """, (host_key, job_id))
                if cur.rowcount == 1:
                    with EXECUTOR_JOBS_LOCK:
                        EXECUTOR_JOBS[job_id] = None
                    running.append((script_name, host_key))
                    started.append(job_id)
                    free_slots -= 1
            conn.commit()
        finally:
            cur.execute("SELECT RELEASE_LOCK(%s)", (EXECUTOR_LOCK,))
    finally:
        cur.close()
        conn.close()

    for job_id in failed:
        notify_job_finished(job_id)
    for job_id in started:
        start_claimed_job(job_id)


def start_claimed_job(job_id):
    """Loads a claimed job and runs it in a background thread of the executor."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT script_name, target, credential, job_type, ansible_dry_run, run_payload, variables
            FROM history_jobs WHERE job_id = %s
        """, (job_id,))
        script_name, target, credential, job_type, dry_run, payload_raw, history_vars = cur.fetchone()
        try:
            payload = decode_payload(payload_raw)
        except Exception as e:
            fail_queued_job(cur, job_id, f"Run parameters could not be read ({type(e).__name__})")
            conn.commit()
            with EXECUTOR_JOBS_LOCK:
                EXECUTOR_JOBS.pop(job_id, None)
            notify_job_finished(job_id)
            return
        if '"redacted_fields"' not in (history_vars or ""):
            cur.execute("UPDATE history_jobs SET run_payload = NULL WHERE job_id = %s", (job_id,))
            conn.commit()
    finally:
        cur.close()
        conn.close()

    secrets = json.loads(credential) if credential else {}
    secret_args = (secrets.get("secret_1", ""), secrets.get("secret_2", ""), secrets.get("secret_3", ""))
    if job_type == "ansible":
        target_fn = execute_playbook_background
        args = (job_id, script_name, target, payload.get("extra_vars", ""), *secret_args, bool(dry_run), payload.get("forks"))
    else:
        target_fn = execute_script_background
        args = (job_id, script_name, target, payload.get("variables", "{}"), payload.get("use_venv", False), *secret_args,
                payload.get("env"))

    threading.Thread(target=run_owned_job, args=(job_id, target_fn, args), daemon=True).start()
    exec_logger.info(f"Job #{job_id} ({sanitize_log(script_name)}) started by the executor")


EXECUTOR_REAP_SECONDS = 10
HEARTBEAT_SECONDS = 10
HEARTBEAT_MAX_AGE = 90


def record_heartbeat(service, info=None):
    """Stores that a background service is alive (shown on the health page)."""

    try:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("""
                INSERT INTO service_heartbeat (service, last_seen, info) VALUES (%s, NOW(), %s)
                ON DUPLICATE KEY UPDATE last_seen = NOW(), info = VALUES(info)
            """, (service, info))
            conn.commit()
        finally:
            cur.close()
            conn.close()
    except Exception as e:
        logger.error(f"Could not store heartbeat of {service}: {e}")


def service_hint(service):
    """Returns the command to restart a NetPAC service, matching the deployment (systemd or Docker)."""

    if IN_DOCKER:
        return f"docker compose restart {service}"
    return f"sudo systemctl restart netpac-{service}"


def service_down_message(service, age):
    """Describes a missing heartbeat for the health page."""

    state = "has never reported" if age is None else f"last reported {age} s ago"
    return f"The {service} {state} — check it: {service_hint(service)}"


def heartbeat_age(cur, service):
    """Returns the seconds since the last heartbeat of a service, or None if it never reported."""

    cur.execute("SELECT TIMESTAMPDIFF(SECOND, last_seen, NOW()) FROM service_heartbeat WHERE service = %s", (service,))
    row = cur.fetchone()
    return row[0] if row else None


def run_executor():
    """Main loop of the netpac-executor service."""

    exec_logger.info(f"Executor started (max. {MAX_PARALLEL_JOBS} parallel jobs)")
    reap_stale_jobs(startup=True)
    last_reap = last_heartbeat = 0.0
    while True:
        try:
            now = time.time()
            if now - last_heartbeat >= HEARTBEAT_SECONDS:
                with EXECUTOR_JOBS_LOCK:
                    running = len(EXECUTOR_JOBS)
                record_heartbeat("executor", f"{running} running")
                last_heartbeat = now
            if now - last_reap >= EXECUTOR_REAP_SECONDS:
                reap_stale_jobs()
                last_reap = now
            stop_cancelled_jobs()
            claim_next_jobs()
        except Exception as e:
            exec_logger.error(f"Executor loop error: {e}")
        time.sleep(EXECUTOR_POLL_SECONDS)


HISTORY_CLEANUP_BATCH = 1000


def get_app_setting(name):
    """Returns a value from the app_settings table, or None if it isn't set."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT value FROM app_settings WHERE name = %s", (name,))
        row = cur.fetchone()
        return row[0] if row else None
    finally:
        cur.close()
        conn.close()


def set_app_setting(name, value):
    """Stores a value in the app_settings table."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO app_settings (name, value) VALUES (%s, %s) "
                    "ON DUPLICATE KEY UPDATE value = VALUES(value)", (name, str(value)))
        conn.commit()
    finally:
        cur.close()
        conn.close()


def get_history_retention_days():
    """Returns how many days finished jobs are kept; 0 means forever."""

    return stored_retention_days(get_app_setting(HISTORY_RETENTION_SETTING))


def cleanup_job_history():
    """Deletes finished jobs older than the configured retention from the job history."""

    try:
        retention_days = get_history_retention_days()
    except Exception as e:
        scheduler_logger.error(f"Job history cleanup skipped, retention could not be read: {e}")
        return 0
    if retention_days == 0:
        return 0

    deleted = 0
    conn = get_db()
    cur = conn.cursor()
    try:
        while True:
            cur.execute("""
                SELECT job_id, job_type, status, COALESCE(duration, 0) FROM history_jobs
                WHERE status NOT IN ('running', 'planned')
                AND COALESCE(finished_at, started_at) < DATE_SUB(NOW(), INTERVAL %s DAY)
                ORDER BY job_id
                LIMIT %s
            """, (retention_days, HISTORY_CLEANUP_BATCH))
            rows = cur.fetchall()
            if not rows:
                break
            counts = {}
            for _, job_type, status, duration in rows:
                job_type = job_type or "python"
                jobs_key = ("jobs", labels_key({"status": status, "type": job_type}))
                duration_key = ("job_duration_seconds", labels_key({"type": job_type}))
                counts[jobs_key] = counts.get(jobs_key, 0) + 1
                counts[duration_key] = counts.get(duration_key, 0) + duration
            add_archived_counts(cur, counts)
            cur.execute(f"DELETE FROM history_jobs WHERE job_id IN ({', '.join(['%s'] * len(rows))})",
                        [row[0] for row in rows])
            conn.commit()
            deleted += len(rows)
            if len(rows) < HISTORY_CLEANUP_BATCH:
                break
    except Exception as e:
        conn.rollback()
        scheduler_logger.error(f"Job history cleanup failed: {e}")
    finally:
        cur.close()
        conn.close()

    if deleted:
        scheduler_logger.info(f"Job history cleanup: {deleted} jobs older than {retention_days} days deleted")
    return deleted


# --------------------
#   Input validation
# --------------------
MAX_USERNAME_LENGTH = 100

PIP_INSTALL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._\-\[\],<>=!~]*\Z')
PIP_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._\-]*\Z')
COLLECTION_INSTALL_RE = re.compile(r'^[A-Za-z0-9_]+\.[A-Za-z0-9_]+(:[A-Za-z0-9._<>=!*,\-]+)?\Z')
COLLECTION_NAME_RE = re.compile(r'^[A-Za-z0-9_]+\.[A-Za-z0-9_]+\Z')


# --------------------
#   Loginmanager
# --------------------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"


# --------------------
#   Define user
# --------------------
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


def safe_back_url(fallback="dashboard"):
    """Returns the page the user came from (same site only), else the fallback page."""

    referrer = request.referrer
    if referrer:
        parsed = urllib.parse.urlparse(referrer)
        path = urllib.parse.unquote(parsed.path)
        if parsed.netloc == request.host and path != request.path:
            try:
                endpoint, args = app.url_map.bind(request.host).match(path, method="GET")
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
            return redirect(url_for("settings", tab=tab) if tab else safe_back_url())
        return wrapper
    return decorator


# --------------------
#   Load user
# --------------------
def auth_fingerprint(password_hash, totp_secret):
    """Returns a fingerprint that changes when password or TOTP secret change."""

    data = f"{password_hash or ''}|{totp_secret or ''}".encode()
    return hmac.new(flask_key.encode(), data, hashlib.sha256).hexdigest()[:32]


def load_auth_row(cur, username):
    """Loads password hash, TOTP secret and role of a user."""

    cur.execute("SELECT password, totp_secret, role FROM user WHERE name = %s", (username,))
    return cur.fetchone()


def remember_auth_state(username):
    """Stores the current fingerprint in the session."""

    conn = get_db()
    cur = conn.cursor()
    try:
        row = load_auth_row(cur, username)
    finally:
        cur.close()
        conn.close()
    if row:
        session["auth_fp"] = auth_fingerprint(row[0], row[1])


@login_manager.user_loader
def load_user(user_id):
    """Loads the user for each request; logs out sessions with an outdated fingerprint."""

    conn = get_db()
    cur = conn.cursor()
    try:
        row = load_auth_row(cur, user_id)
    finally:
        cur.close()
        conn.close()

    if row is None:
        return None

    if not hmac.compare_digest(session.get("auth_fp", ""), auth_fingerprint(row[0], row[1])):
        return None

    return User(user_id, row[2])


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

        path = os.path.join(dir_path, "static", filename)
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
@app.route("/groups")
@login_required
def groups():
    """Lists all host groups."""

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT g.group_id, g.name, COUNT(m.host_id) as host_count, g.ansible_vars
        FROM host_groups g
        LEFT JOIN host_group_membership m ON g.group_id = m.group_id
        GROUP BY g.group_id, g.name, g.ansible_vars
        ORDER BY g.name
    """)
    groups = cur.fetchall()

    cur.close()
    conn.close()

    return render_template("groups.html", groups=groups)


def normalize_group_vars(raw):
    """Normalises group variables to one 'key=value' per line."""

    return "\n".join(line.strip() for line in raw.splitlines() if "=" in line and line.strip())


@app.route("/groups", methods=["POST"])
@login_required
@role_required("operator")
def add_group():
    """Creates a host group."""

    name = request.form.get("name", "").strip()
    ansible_vars = normalize_group_vars(request.form.get("ansible_vars", ""))

    if not name:
        flash("Group name is required", "danger")
        return redirect(url_for("groups"))

    if not re.match(r'^[a-zA-Z0-9_]+$', name):
        flash("Group name can only contain letters, numbers, and underscores (no spaces or special characters)", "danger")
        return redirect(url_for("groups"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (name, ansible_vars))
        conn.commit()
        logger.info(f"Group '{sanitize_log(name)}' created by {current_user.id}")
        audit("group.create", name)
        flash(f"Group '{name}' created", "success")
    except pymysql.IntegrityError:
        flash(f"Group '{name}' already exists", "danger")
    except Exception as e:
        logger.error(f"Error creating group: {e}")
        flash("Error creating group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups"))


@app.route("/groups/edit/<int:group_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit_group(group_id):
    """Updates the Ansible variables of a group."""

    ansible_vars = normalize_group_vars(request.form.get("ansible_vars", ""))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        row = cur.fetchone()
        if not row:
            flash("Group not found", "danger")
            return redirect(url_for("groups"))

        cur.execute(
            "UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s",
            (ansible_vars, group_id)
        )
        conn.commit()
        logger.info(f"Group '{sanitize_log(row[0])}' updated by {current_user.id}")
        audit("group.update", row[0])
        flash(f"Group '{row[0]}' updated", "success")
    except Exception as e:
        logger.error(f"Error updating group: {e}")
        conn.rollback()
        flash("Error updating group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups"))


@app.route("/groups/delete", methods=["POST"])
@login_required
@role_required("operator")
def delete_group():
    """Deletes a host group."""

    group_id = request.form.get("group_id", "").strip()

    if not group_id:
        return redirect(url_for("groups"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        row = cur.fetchone()
        if not row:
            flash("Group not found", "warning")
            return redirect(url_for("groups"))

        cur.execute("DELETE FROM host_groups WHERE group_id = %s", (group_id,))
        conn.commit()
        logger.info(f"Group '{sanitize_log(row[0])}' deleted by {current_user.id}")
        audit("group.delete", row[0])
        flash(f"Group '{row[0]}' deleted", "success")
    except Exception as e:
        logger.error(f"Error deleting group: {e}")
        conn.rollback()
        flash("Error deleting group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups"))


def load_host_group_names(cur, group_id=None):
    """Returns {hostname: 'group1,group2'}, optionally for one group only."""

    sql = """
        SELECT h.hostname, COALESCE(GROUP_CONCAT(g.name ORDER BY g.name SEPARATOR ','), '')
        FROM hosts h
        LEFT JOIN host_group_membership m ON h.host_id = m.host_id
        LEFT JOIN host_groups g ON m.group_id = g.group_id
    """
    params = ()
    if group_id is not None:
        sql += " WHERE h.host_id IN (SELECT host_id FROM host_group_membership WHERE group_id = %s)"
        params = (group_id,)
    sql += " GROUP BY h.host_id, h.hostname"
    cur.execute(sql, params)
    return {row[0]: row[1] for row in cur.fetchall()}


# Columns of the host list: 0 id, 1 hostname, 2 description, 3 active, 4 type, 5 host vars, 6 NetBox data, 7 missing in NetBox
HOST_LIST_COLUMNS = "h.host_id, h.hostname, h.description, h.is_active, h.type, h.host_vars, h.netbox_data, h.netbox_missing"


def host_page_netbox(hosts):
    """Returns the NetBox details of the listed hosts and whether a sync is possible, for the host page."""

    config = load_netbox_settings()
    return {"netbox_info": {row[0]: load_data(row[6]) for row in hosts if row[4] == "netbox"},
            "netbox_enabled": config["enabled"], "netbox_last_sync": config["last_sync_at"],
            "netbox_last_result": config["last_sync_result"]}


# ------------------------
#   Hosts by Group route
# ------------------------
@app.route("/hosts/<int:group_id>")
@login_required
def hosts_by_group(group_id):
    """Lists the hosts of one group."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        group_row = cur.fetchone()
        if not group_row:
            abort(404)
        group_name = group_row[0]

        cur.execute(f"""
            SELECT {HOST_LIST_COLUMNS}
            FROM hosts h
            JOIN host_group_membership m ON h.host_id = m.host_id
            WHERE m.group_id = %s
            ORDER BY h.hostname
        """, (group_id,))
        all_hosts = cur.fetchall()

        host_groups = load_host_group_names(cur, group_id)

        cur.execute("SELECT group_id, name, ansible_vars FROM host_groups ORDER BY name")
        available_groups = cur.fetchall()

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Exception on hosts_by_group: {type(e).__name__}: {e}")
        all_hosts = []
        host_groups = {}
        group_name = ""
        available_groups = []
    finally:
        cur.close()
        conn.close()

    return render_template("hosts.html", hosts=all_hosts, host_groups=host_groups, filtered_group=group_name,
                           available_groups=available_groups, **host_page_netbox(all_hosts))


# --------------------
#   Host page (details and variables)
# --------------------
def load_host_page(hostname):
    """Returns the data of the host page, or None if the host doesn't exist."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT {HOST_LIST_COLUMNS} FROM hosts h WHERE h.hostname = %s", (hostname,))
        row = cur.fetchone()
        if not row:
            return None
        cur.execute("""
            SELECT g.group_id, g.name, g.ansible_vars FROM host_groups g
            JOIN host_group_membership m ON g.group_id = m.group_id
            WHERE m.host_id = %s ORDER BY g.name
        """, (row[0],))
        groups = cur.fetchall()
    finally:
        cur.close()
        conn.close()

    netbox = load_data(row[6]) if row[4] == "netbox" else None
    platform_map = parse_platform_map(load_netbox_settings()["platform_map"])[0] or {}
    layers = [(f"group {name}", group_vars(variables)) for _, name, variables in groups]
    if netbox:
        layers.append(("NetBox", netbox_vars(netbox, platform_map)))
    layers.append(("host", load_host_vars(row[5])))
    effective = [{"name": name, "value": show_value(item["value"]), "source": item["source"],
                  "overridden": item["overridden"]} for name, item in merge_vars(layers).items()]
    return {"host": {"id": row[0], "hostname": row[1], "description": row[2] or "", "is_active": bool(row[3]),
                     "type": row[4], "missing": bool(row[7])},
            "netbox": netbox, "groups": [(group_id, name) for group_id, name, _ in groups],
            "vars_text": host_vars_text(row[5]), "effective": effective}


@app.route("/host/<hostname>")
@login_required
def host_detail(hostname):
    """Shows a host with its variables and the variables Ansible gets for it."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    return render_template("host.html", **data)


@app.route("/host/<hostname>/vars", methods=["POST"])
@login_required
@role_required("operator")
def save_host_vars(hostname):
    """Saves the variables of a host (YAML); on an error the text stays in the editor."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    text = request.form.get("host_vars", "").replace("\r\n", "\n").strip()
    _, error = parse_host_vars(text)
    if error:
        flash(error, "danger")
        return render_template("host.html", **{**data, "vars_text": text})

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (text or None, data["host"]["id"]))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"Variables of host '{sanitize_log(hostname)}' saved by {current_user.id}")
    audit("host.vars", hostname)
    flash("Variables saved", "success")
    return redirect(url_for("host_detail", hostname=data["host"]["hostname"]))


# --------------------
#   Hosts route
# --------------------
@app.route("/hosts")
@login_required
def hosts():
    """Lists all hosts."""

    conn = get_db()
    cur = conn.cursor()

    cur.execute(f"SELECT {HOST_LIST_COLUMNS} FROM hosts h ORDER BY h.hostname")
    all_hosts = cur.fetchall()

    host_groups = load_host_group_names(cur)

    cur.execute("SELECT group_id, name, ansible_vars FROM host_groups ORDER BY name")
    available_groups = cur.fetchall()

    cur.close()
    conn.close()

    return render_template("hosts.html", hosts=all_hosts, host_groups=host_groups, available_groups=available_groups,
                           **host_page_netbox(all_hosts))


@app.route("/hosts", methods=["POST"])
@login_required
@role_required("operator")
def add_host():
    """Creates a host with its groups."""

    hostname = request.form.get("Hostname", "").strip()
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    error = validate_hostname(hostname)
    if error:
        flash(error, "danger")
        return redirect(url_for("hosts"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT COUNT(*) FROM hosts WHERE hostname = %s", (hostname,))
        if cur.fetchone()[0] > 0:
            flash(f"Host '{hostname}' already exists", "danger")
            return redirect(url_for("hosts"))

        conn.begin()
        cur.execute("INSERT INTO hosts (hostname, type, description) VALUES (%s, 'netpac', %s)", (hostname, description))
        host_id = cur.lastrowid

        for gid in group_ids:
            if gid:
                cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Host '{sanitize_log(hostname)}' added with groups {sanitize_log(group_ids)} by {current_user.id}")
        audit("host.create", hostname, f"groups: {group_ids}")
        flash(f"Host '{hostname}' added", "success")

    except pymysql.IntegrityError as e:
        logger.error(f"IntegrityError on /hosts [POST]: {e}")
        conn.rollback()
        flash("Error adding host", "danger")
    except Exception as e:
        logger.error(f"Exception on /hosts [POST]: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error adding host", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts"))


@app.route("/update_host", methods=["POST"])
@login_required
@role_required("operator")
def update_host():
    """Updates name, description and groups of a host; name and description of NetBox hosts stay as NetBox has them."""

    original_hostname = request.form.get("OriginalHostname", "").strip()
    hostname = request.form.get("Hostname", "").strip()
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT host_id, hostname, type, description FROM hosts WHERE hostname = %s", (original_hostname,))
        row = cur.fetchone()
        if not row:
            flash("Host not found", "danger")
            return redirect(url_for("hosts"))
        host_id = row[0]
        if row[2] == "netbox":
            hostname, description = row[1], row[3] or ""
        error = validate_hostname(hostname)
        if error:
            flash(error, "danger")
            return redirect(url_for("hosts"))

        conn.begin()
        cur.execute("UPDATE hosts SET hostname = %s, description = %s WHERE host_id = %s", (hostname, description, host_id))

        cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
        for gid in group_ids:
            if gid:
                cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Host '{sanitize_log(original_hostname)}' updated (now '{sanitize_log(hostname)}', groups {sanitize_log(group_ids)}) by {current_user.id}")
        audit("host.update", original_hostname, f"now: {hostname}, groups: {group_ids}")
        flash(f"Host '{hostname}' updated", "success")

    except Exception as e:
        logger.error(f"Exception on update_host: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error updating host", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts"))


@app.route("/hosts/edit/bulk", methods=["POST"])
@login_required
@role_required("operator")
def bulk_update_hosts():
    """Adds groups and/or sets the description for several hosts."""

    host_ids = request.form.getlist("host_ids")
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    if not host_ids:
        flash("No hosts selected for bulk edit", "danger")
        return redirect(url_for("hosts"))

    conn = get_db()
    cur = conn.cursor()

    try:
        conn.begin()
        for host_id in host_ids:
            
            if description:
                cur.execute("UPDATE hosts SET description = %s WHERE host_id = %s AND type = 'netpac'", (description, host_id))
 
            for gid in group_ids:
                if gid:
                    cur.execute("INSERT IGNORE INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Bulk updated hosts {sanitize_log(host_ids)} with description '{sanitize_log(description)}' and groups {sanitize_log(group_ids)} by {current_user.id}")
        audit("host.bulk_update", f"{len(host_ids)} hosts", f"description: {description!r}, groups: {group_ids}")
        flash(f"Bulk updated {len(host_ids)} hosts", "success")

    except Exception as e:
        logger.error(f"Exception on bulk_update_hosts: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error updating hosts in bulk", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts"))


@app.route("/hosts/toggle/<int:host_id>", methods=["POST"])
@login_required
@role_required("operator")
def toggle_host(host_id):
    """Activates or deactivates a host."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT is_active FROM hosts WHERE host_id = %s", (host_id,))
        row = cur.fetchone()

        if not row:
            abort(404)

        cur.execute("UPDATE hosts SET is_active = NOT is_active WHERE host_id = %s", (host_id,))
        conn.commit()

        logger.info(f"Host {sanitize_log(host_id)} {'deactivated' if row[0] else 'activated'} by {current_user.id}")
        audit("host.toggle", str(host_id), "deactivated" if row[0] else "activated")
        flash("Host updated", "success")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error toggling host {sanitize_log(host_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(safe_back_url("hosts"))


@app.route("/hosts/delete", methods=["POST"])
@login_required
@role_required("operator")
def delete_host():
    """Deletes a host."""

    hostname = request.form.get("hostname", "").strip()

    if not hostname:
        return redirect(url_for("hosts"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT host_id, type, netbox_missing FROM hosts WHERE hostname = %s", (hostname,))
        row = cur.fetchone()
        if not row:
            return redirect(url_for("hosts"))
        if row[1] == "netbox" and not row[2]:
            flash(f"'{hostname}' is managed by NetBox — it can be deleted once a sync marks it 'Not in NetBox'", "warning")
            return redirect(url_for("hosts"))

        cur.execute("DELETE FROM hosts WHERE host_id = %s", (row[0],))
        conn.commit()
        logger.info(f"Host '{sanitize_log(hostname)}' deleted by {current_user.id}")
        audit("host.delete", hostname)

    except Exception as e:
        logger.error(f"Error deleting host '{sanitize_log(hostname)}': {e}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts"))


# ---------------------
#   NetBox sync
# ---------------------
def load_inventory_vars(cur, hostnames):
    """Returns {hostname: {variable: value}}: variables from NetBox first, a host's own variables override them."""

    names = [name for name in hostnames if name != "localhost"]
    if not names:
        return {}
    platform_map = parse_platform_map(load_netbox_settings()["platform_map"])[0] or {}
    placeholders = ", ".join(["%s"] * len(names))
    cur.execute(f"SELECT hostname, host_vars, netbox_data FROM hosts WHERE hostname IN ({placeholders})", names)
    return {hostname: {**netbox_vars(load_data(data), platform_map), **load_host_vars(stored)}
            for hostname, stored, data in cur.fetchall()}


def record_netbox_sync(result):
    """Stores time and result of the last NetBox sync."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE netbox_settings SET last_sync_at = NOW(), last_sync_result = %s WHERE id = 1", (result[:255],))
        conn.commit()
    finally:
        cur.close()
        conn.close()


def fetch_netbox_hosts(config):
    """Returns (hosts, objects without a name) from NetBox with the configured filters."""

    filters = {key: parse_filter(config[f"filter_{key}"])[0] or [] for key in FILTER_KEYS}
    kinds = [kind for kind, enabled in (("device", config["include_devices"]), ("vm", config["include_vms"])) if enabled]
    hosts, unnamed = [], 0
    for kind in kinds:
        for item in fetch_objects(config["url"], config["token"], kind, filters, config["verify_tls"]):
            host = to_host(item, kind, config["url"])
            if host:
                hosts.append(host)
            else:
                unnamed += 1
    return hosts, unnamed


def apply_netbox_plan(cur, plan):
    """Writes the changes of a sync plan to the database."""

    for host in plan["create"]:
        cur.execute("""
            INSERT INTO hosts (hostname, type, description, netbox_id, netbox_data, netbox_synced_at)
            VALUES (%s, 'netbox', %s, %s, %s, NOW())
        """, (host["name"], host["description"], host["netbox_id"], json.dumps(host["data"])))
    for host_id, host in plan["update"]:
        cur.execute("""
            UPDATE hosts SET hostname = %s, type = 'netbox', description = %s, netbox_id = %s, netbox_data = %s,
                             netbox_missing = 0, netbox_synced_at = NOW()
            WHERE host_id = %s
        """, (host["name"], host["description"], host["netbox_id"], json.dumps(host["data"]), host_id))
    for host_id in plan["missing"]:
        cur.execute("UPDATE hosts SET netbox_missing = 1 WHERE host_id = %s", (host_id,))


@app.route("/hosts/netbox_sync", methods=["POST"])
@login_required
@role_required("operator")
def netbox_sync():
    """Reads the hosts from NetBox and updates the NetBox hosts in NetPAC."""

    config = load_netbox_settings(with_token=True)
    if not config["enabled"]:
        flash("NetBox is not set up yet — enter URL and API token under Settings → NetBox", "warning")
        return redirect(url_for("hosts"))
    if not config.get("token"):
        flash("The NetBox API token can't be decrypted — enter it again under Settings → NetBox", "danger")
        return redirect(url_for("hosts"))

    lock_conn = get_db()
    lock_cur = lock_conn.cursor()
    try:
        lock_cur.execute("SELECT GET_LOCK(%s, 0)", (NETBOX_SYNC_LOCK,))
        if lock_cur.fetchone()[0] != 1:
            flash("A NetBox sync is already running — try again in a moment", "warning")
            return redirect(url_for("hosts"))
        try:
            return run_netbox_sync(config)
        finally:
            lock_cur.execute("SELECT RELEASE_LOCK(%s)", (NETBOX_SYNC_LOCK,))
    finally:
        lock_cur.close()
        lock_conn.close()


NETBOX_SYNC_LOCK = "netpac_netbox_sync"


def run_netbox_sync(config):
    """Reads NetBox, applies the changes and returns the redirect to the host page."""

    try:
        fetched, unnamed = fetch_netbox_hosts(config)
    except NetBoxError as e:
        record_netbox_sync(f"Failed: {e}")
        logger.warning(f"NetBox sync by {current_user.id} failed: {sanitize_log(e)}")
        audit("netbox.sync", config["url"], f"failed: {e}")
        flash(f"NetBox sync failed: {e}", "danger")
        return redirect(url_for("hosts"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT host_id, hostname, type, netbox_id, netbox_missing FROM hosts")
        existing = [dict(zip(("host_id", "hostname", "type", "netbox_id", "netbox_missing"), row)) for row in cur.fetchall()]
        plan = plan_sync(existing, fetched)
        conn.begin()
        apply_netbox_plan(cur, plan)
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"NetBox sync by {current_user.id} could not be saved: {sanitize_log(e)}")
        flash("NetBox sync failed: the hosts could not be saved", "danger")
        return redirect(url_for("hosts"))
    finally:
        cur.close()
        conn.close()

    conflicts = plan["conflicts"] + ([("…", f"{unnamed} object(s) without a name in NetBox")] if unnamed else [])
    summary = (f"{len(plan['create'])} new, {len(plan['update'])} updated, {len(plan['missing'])} no longer in NetBox, "
               f"{len(conflicts)} skipped")
    record_netbox_sync(summary)
    logger.info(f"NetBox sync by {current_user.id}: {summary}")
    audit("netbox.sync", config["url"], summary + ("; skipped: " + "; ".join(f"{n} ({r})" for n, r in conflicts[:20]) if conflicts else ""))
    flash(f"NetBox sync: {summary}", "success")
    if conflicts:
        shown = "; ".join(f"{name} ({reason})" for name, reason in conflicts[:10])
        flash(f"Skipped: {shown}" + (" …" if len(conflicts) > 10 else ""), "warning")
    return redirect(url_for("hosts"))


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
#   Git Config
# ---------------------
GIT_CONFIG_FILE = config_path("git_config.json", STATE_DIR)

def load_git_config():
    """Loads the Git repository settings from git_config.json."""

    if os.path.exists(GIT_CONFIG_FILE):
        try:
            with open(GIT_CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {"repo_url": "", "branch": "main", "token_encrypted": ""}


def build_git_env(token: str) -> dict:
    """Environment for git with the access token as auth header."""

    env = tool_env(GIT_TERMINAL_PROMPT='0')
    if token:
        basic = base64.b64encode(f"oauth2:{token}".encode()).decode()
        env['GIT_CONFIG_COUNT'] = '1'
        env['GIT_CONFIG_KEY_0'] = 'http.extraHeader'
        env['GIT_CONFIG_VALUE_0'] = f"Authorization: Basic {basic}"
    return env


# --------------------
#   Scripts
# --------------------
@app.route("/scripts")
@login_required
def scripts():
    """Script overview with folders and all Python scripts."""

    if not os.path.isdir(SCRIPTS_DIR):
        logger.error(f"Script directory {SCRIPTS_DIR} does not exist")
        flash(f"Script directory {SCRIPTS_DIR} does not exist — run maintenance/setup.sh again or create it", "warning")

    entries = list_dir_entries(SCRIPTS_DIR, "", SCRIPTS_DIR, ('.py',))
    if os.path.exists(GIT_DIR):
        entries = sort_entries(entries + [file_entry(GIT_DIR, "git", "git", ('.py',))])

    all_scripts = repo_file_entries(SCRIPTS_DIR, ('.py',))

    return render_template("scripts.html", entries=entries, git_config=load_git_config(), current_path="", all_scripts=all_scripts)


@app.route("/scripts/", defaults={"subpath": ""})
@app.route("/scripts/<path:subpath>")
@login_required
def view_script(subpath):
    """Shows a script folder or a script with the run form."""

    base_dir, target = resolve_repo_path(subpath, SCRIPTS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.exists(target):
        abort(404)

    if os.path.isdir(target):
        return render_template("scripts.html", entries=list_dir_entries(target, subpath, base_dir, ('.py',)), current_path=subpath, git_config=load_git_config())

    try:
        with open(target, "r", encoding="utf-8") as f:
            content = f.read()

        return render_template("view_script.html", filename=subpath, content=content, secrets=load_secret_choices())

    except Exception as e:
        logger.error(f"Error reading script {sanitize_log(subpath)}: {sanitize_log(e)}")
        return abort(500)


@app.route("/run_scripts/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def run_script(subpath):
    """Starts a Python script as a background job."""

    _, target_path = resolve_repo_path(subpath, SCRIPTS_DIR)

    if target_path is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)
    
    
    safe_filename = subpath
    
    target = request.form.get("target", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()
    var_count = parse_var_count(request.form.get("varCount"))
    vars_dict = {"varCount": var_count}
    for i in range(1, var_count + 1):
        vars_dict[f"variable{i}"] = request.form.get(f"variable{i}", "").strip()

    variables = json.dumps(vars_dict)

    secrets_json = {
        "secret_1": secret_1,
        "secret_2": secret_2,
        "secret_3": secret_3
    }
    
    use_venv = request.form.get("use_venv") == "on"

    try:
        job_id = enqueue_job(safe_filename, current_user.id, target, variables, json.dumps(secrets_json), 'python',
                             {"variables": variables, "use_venv": use_venv})
    except Exception as e:
        logger.error(f"Failed to queue job: {e}")
        flash("Failed to queue the script", "danger")
        return redirect(url_for("scripts"))

    exec_logger.info(f"Script '{sanitize_log(safe_filename)}' queued as job #{job_id} by {current_user.id}")
    audit("job.start", safe_filename, f"job #{job_id}")
    flash(f"Script '{safe_filename}' queued (Job #{job_id})", "success")
    return redirect(url_for("history", mode="python"))


# --------------------
#   Background Script execution
# --------------------
def execute_script_background(job_id, filename, target, variables, use_venv, secret_1, secret_2, secret_3, extra_env=None):
    """Runs a Python script and stores output and result in the job history."""

    exec_logger.info(f"Background executing: {filename}")

    venv_python = os.path.join(VENV_DIR, 'bin', 'python3')
    system_python = shutil.which("python3") or "/usr/bin/python3"
    python = venv_python if use_venv and os.path.exists(venv_python) else system_python
    
    vars_dict = json.loads(variables) if isinstance(variables, str) else variables
    var_count = int(vars_dict.get("varCount", 0))
    
    start_time = datetime.now()
    output_script = ""
    status = "completed"
    temp_hostfile = None
    temp_files = []
    env = job_env(PYTHONUNBUFFERED='1', **(extra_env or {}))

    process = None 

    conn = get_db()
    cur = conn.cursor()

    def append_live_output(text):
        """Appends new output to the job while it is running."""

        try:
            live_conn = get_db()
            live_cur = live_conn.cursor()
            live_cur.execute(
                "UPDATE history_jobs SET output = CONCAT(COALESCE(output, ''), %s) WHERE job_id = %s",
                (text, job_id)
            )
            live_conn.commit()
            live_cur.close()
            live_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to update live output for job {job_id}: {e}")

    try:
        if target:
            resolved = set()
            for item in target.split(","):
                item = item.strip()
                if not item:
                    continue

                cur.execute("""
                    SELECT DISTINCT h.hostname FROM hosts h
                    JOIN host_group_membership m ON h.host_id = m.host_id
                    JOIN host_groups g ON m.group_id = g.group_id
                    WHERE g.name = %s and h.is_active = True and h.netbox_missing = 0
                """, (item,))
                group_matches = cur.fetchall()

                if group_matches:
                    resolved.update(row[0] for row in group_matches)
                else:
                    cur.execute("SELECT DISTINCT hostname FROM hosts WHERE hostname = %s and is_active = True and netbox_missing = 0", (item,))
                    host_match = cur.fetchall()
                    if host_match:
                        resolved.update(row[0] for row in host_match)
                    else:
                        raise ValueError(f"Target '{item}' not found in database")

            targets = [(h,) for h in sorted(resolved)]
        else:
            targets = []

        prepare_job_secrets(cur, [secret_1, secret_2, secret_3], env, temp_files, job_id=job_id)

        fd, temp_hostfile = tempfile.mkstemp(prefix="netpac_hosts_", suffix=".txt")
        with os.fdopen(fd, "w") as f:
            for t in targets:
                f.write(t[0] + "\n")

        _, script_path = resolve_repo_path(filename, SCRIPTS_DIR)

        if script_path is None:
            raise ValueError("Invalid script path")

        if not os.path.isfile(script_path):
            raise FileNotFoundError(f"Script not found: {filename}")

        env['NETPAC_HOSTFILE'] = temp_hostfile
        script_dir = os.path.dirname(script_path)

        args = [python, '-u', script_path]
        for i in range(1, var_count + 1):
            args.append(vars_dict.get(f'variable{i}', ''))

        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=env, cwd=script_dir,
            start_new_session=True
        )

        try:
            pid_conn = get_db()
            pid_cur = pid_conn.cursor()
            pid_cur.execute("UPDATE history_jobs SET pid = %s WHERE job_id = %s", (process.pid, job_id))
            pid_conn.commit()
            pid_cur.close()
            pid_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to store PID for job {job_id}: {e}")

        output_script, timed_out = stream_job_output(process, job_id, append_live_output)

        if timed_out:
            status = "timeout"
        elif process.returncode != 0:
            status = "failed"

    except Exception as e:
        status = "failed"
        output_script = f"ERROR: {str(e)}"
        exec_logger.error(f"Unexpected error in background script: {e}")

    finally:
        if temp_hostfile and os.path.exists(temp_hostfile):
            os.remove(temp_hostfile)
        remove_temp_files(temp_files)

        end_time = datetime.now()
        duration = int((end_time - start_time).total_seconds())

        cur.close()
        conn.close()
        save_job_result(job_id, status, output_script, duration)

        notify_job_finished(job_id)


# --------------------
#   VENV
# --------------------
VENV_PIP = os.path.join(VENV_DIR, 'bin', 'pip')

@app.route("/venv")
@login_required
def venv_manager():
    """Lists the packages of the Python venv."""

    packages = []
    venv_exists = os.path.exists(VENV_PIP)
    
    if venv_exists:
        env = tool_env()

        result = subprocess.run(
            [VENV_PIP, 'list', '--format=json'],
            capture_output=True, text=True,
            env=env
        )
        if result.returncode == 0:
            packages = json.loads(result.stdout)

    return render_template("venv.html", packages=packages, venv_exists=venv_exists)


@app.route("/venv/install", methods=["POST"])
@login_required
@role_required("operator")
def venv_install():
    """Installs a package into the venv."""

    package = request.form.get("package", "").strip()
    
    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv_manager"))

    if not PIP_INSTALL_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv_manager"))

    env = tool_env()

    result = subprocess.run(
        [VENV_PIP, 'install', package],
        capture_output=True, text=True,
        env=env
    )

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' installed by {current_user.id}")
        audit("venv.install", package)
        flash(f"Package '{package}' installed successfully", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' install failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to install '{package}': {result.stderr}", "danger")

    return redirect(url_for("venv_manager"))


@app.route("/venv/uninstall", methods=["POST"])
@login_required
@role_required("operator")
def venv_uninstall():
    """Removes a package from the venv."""

    package = request.form.get("package", "").strip()

    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv_manager"))

    if not PIP_NAME_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv_manager"))

    env = tool_env()

    result = subprocess.run(
        [VENV_PIP, 'uninstall', '-y', package],
        capture_output=True, text=True,
        env=env
    )

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' removed by {current_user.id}")
        audit("venv.uninstall", package)
        flash(f"Package '{package}' removed", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' removal failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to remove '{package}': {result.stderr}", "danger")

    return redirect(url_for("venv_manager"))


@app.route("/venv/update", methods=["POST"])
@login_required
@role_required("operator")
def venv_update():
    """Updates a package in the venv."""

    package = request.form.get("package", "").strip()

    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv_manager"))

    if not PIP_NAME_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv_manager"))

    env = tool_env()

    result = subprocess.run(
        [VENV_PIP, 'install', '--upgrade', package],
        capture_output=True, text=True,
        env=env
    )

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' updated by {current_user.id}")
        audit("venv.update", package)
        flash(f"Package '{package}' updated", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' update failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to update '{package}': {result.stderr}", "danger")

    return redirect(url_for("venv_manager"))


@app.route("/venv/update_all", methods=["POST"])
@login_required
@role_required("operator")
def venv_update_all():
    """Updates all outdated packages in the venv."""

    env = tool_env()

    result = subprocess.run(
        [VENV_PIP, 'list', '--outdated', '--format=json'],
        capture_output=True, text=True,
        env=env
    )
    
    if result.returncode == 0:
        outdated = json.loads(result.stdout)
        for pkg in outdated:
            subprocess.run(
                [VENV_PIP, 'install', '--upgrade', pkg['name']],
                capture_output=True, text=True,
                env=env
            )
        logger.info(f"venv: {len(outdated)} packages updated by {current_user.id}")
        audit("venv.update_all", None, f"{len(outdated)} packages")
        flash(f"Updated {len(outdated)} packages", "success")
    else:
        logger.error(f"venv update check failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash("Failed to check for updates", "danger")

    return redirect(url_for("venv_manager"))


# ---------------------
#   Scripts Git Sync
# ---------------------
@app.route("/scripts/sync", methods=["POST"])
@login_required
@role_required("operator")
def sync_scripts():
    """Clones or pulls the configured Git repository."""

    git_config  = load_git_config()
    repo_url    = git_config.get("repo_url", "")
    branch      = git_config.get("branch", "main")
    token_enc   = git_config.get("token_encrypted", "")
    git_dir = GIT_DIR

    if not repo_url:
        flash("No Git repository has been configured. Please set it up in the settings first.", "warning")
        return redirect(url_for("scripts"))
    
    token = ""
    if token_enc and encryption.is_available():
        try:
            token = encryption.decrypt(token_enc)
        except Exception as e:
            logger.error(f"Error decrypting git token: {e}")
            flash("Error decrypting git token", "danger")
            return redirect(url_for("scripts"))

    git_env = build_git_env(token)

    try:
        is_git_repo = os.path.isdir(os.path.join(git_dir, ".git"))

        if is_git_repo:
            subprocess.run(
                ["/usr/bin/git", "remote", "set-url", "origin", repo_url],
                capture_output=True, text=True, timeout=10,
                cwd=git_dir, env=git_env
            )
            result = subprocess.run(
                ["/usr/bin/git", "pull", "origin", branch],
                capture_output=True, text=True, timeout=60,
                cwd=git_dir, env=git_env
            )
        else:
            result = subprocess.run(
                ["/usr/bin/git", "clone", "--branch", branch, repo_url, git_dir],
                capture_output=True, text=True, timeout=120, env=git_env
            )

        if result.returncode == 0:
            logger.info(f"Git sync successful by {current_user.id}: {repo_url} @ {branch}")
            audit("git.sync", repo_url, f"branch: {branch}")
            flash("Git sync successful", "success")
        else:
            safe_stderr = result.stderr.replace(token, "***") if token else result.stderr
            logger.error(f"Git sync failed for {current_user.id}: {safe_stderr}")
            flash(f"Sync failed: {safe_stderr.strip()}", "danger")

    except subprocess.TimeoutExpired:
        flash("Git sync timed out", "danger")
    except Exception as e:
        safe_err = str(e).replace(token, "***") if token else str(e)
        logger.error(f"Git sync error: {safe_err}")
        flash(f"Error sync: {safe_err}", "danger")

    return redirect(url_for("scripts"))


# ---------------------
#   Playbooks
# ---------------------
@app.route("/playbooks/", defaults={"subpath": ""})
@app.route("/playbooks/<path:subpath>")
@login_required
def browse_playbooks(subpath):
    """Shows a playbook folder or a playbook with the run form."""

    base_dir, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if subpath == "" and not os.path.isdir(target):
        logger.error(f"Playbook directory {sanitize_log(target)} does not exist")
        flash(f"Playbook directory {target} does not exist — run maintenance/setup.sh again or create it", "warning")
    elif not os.path.exists(target):
        abort(404)

    if subpath == "" or os.path.isdir(target):
        entries = list_dir_entries(target, subpath, base_dir, PLAYBOOK_EXTENSIONS)
        if subpath == "" and os.path.exists(GIT_DIR):
            entries = sort_entries(entries + [file_entry(GIT_DIR, "git", "git", PLAYBOOK_EXTENSIONS)])

        all_playbooks = repo_file_entries(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)

        return render_template("playbooks.html", entries=entries, all_playbooks=all_playbooks, secrets=load_secret_choices(), current_path=subpath, git_config=load_git_config())

    elif os.path.isfile(target) and target.endswith(PLAYBOOK_EXTENSIONS):
        try:
            with open(target, "r", encoding="utf-8") as f:
                content = f.read()

            return render_template("view_playbook.html", filename=subpath, content=content, secrets=load_secret_choices())

        except Exception as e:
            logger.error(f"Error reading playbook {sanitize_log(subpath)}: {sanitize_log(e)}")
            return abort(500)

    return abort(404)


@app.route("/playbook_graph/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def playbook_graph(subpath):
    """Draws a graph of a playbook from its YAML files with Graphviz; the playbook is not executed."""

    base_dir, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.isfile(target):
        abort(404)

    env = tool_env()
    dot = shutil.which("dot", path=env.get("PATH"))
    if not dot:
        flash("Graphviz is not installed — install it with: sudo apt install graphviz -y", "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    try:
        dot_source, unresolved = build_playbook_dot(target, base_dir)
    except GraphError as e:
        flash(f"Graph generation failed: {e}", "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    os.makedirs(GRAPH_DIR, exist_ok=True)
    graph_name = graph_file_name(subpath)
    output_path = os.path.join(GRAPH_DIR, f"{graph_name}.svg")

    try:
        result = subprocess.run(
            [dot, "-Tsvg", "-o", output_path],
            input=dot_source, capture_output=True, text=True,
            timeout=GRAPH_TIMEOUT_SECONDS, env=env
        )
    except subprocess.TimeoutExpired:
        flash("Graph generation failed: the playbook is too large to draw", "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    if result.returncode != 0:
        logger.error(f"Graphviz failed for '{sanitize_log(subpath)}': {sanitize_log(result.stderr)}")
        flash("Graph generation failed: Graphviz could not draw the playbook", "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    if unresolved:
        flash(f"{unresolved} element(s) could not be followed without running the playbook — they are marked in red", "warning")
    return redirect(url_for("view_playbook_graph", filename=graph_name))


GRAPH_DIR = "/var/lib/netpac/graphs"


def graph_file_name(subpath):
    """Returns the file name of a playbook's graph: readable, plus a short hash of the path so that
    playbooks like 'a/b.yml' and 'a_b.yml' get different files."""

    readable = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.splitext(subpath)[0].replace("/", "_"))[:80]
    return f"{readable}-{hashlib.sha256(subpath.encode()).hexdigest()[:10]}"
GRAPH_TIMEOUT_SECONDS = 30

def resolve_graph_path(filename):
    """Returns (graph_dir, svg_path) of a graph or aborts with 403/404."""

    graph_dir = os.path.realpath(GRAPH_DIR)
    graph_path = os.path.realpath(os.path.join(graph_dir, filename + ".svg"))

    if graph_path.startswith(graph_dir + os.sep):
        if os.path.isfile(graph_path):
            return graph_dir, graph_path
        return abort(404)

    logger.warning(f"Path traversal attempt detected: {sanitize_log(filename)}")
    return abort(403)


@app.route("/playbook_graph/view/<filename>")
@login_required
def view_playbook_graph(filename):
    """Page that shows a playbook graph."""

    resolve_graph_path(filename)
    return render_template("playbook_graph.html", filename=filename)


@app.route("/playbook_graph/raw/<filename>.svg")
@login_required
def raw_playbook_graph(filename):
    """Serves the graph SVG with a CSP that blocks scripts."""

    graph_dir, graph_path = resolve_graph_path(filename)

    response = make_response(send_from_directory(graph_dir, os.path.basename(graph_path), mimetype="image/svg+xml"))
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/playbook_syntax_check/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def playbook_syntax_check(subpath):
    """Runs ansible-playbook --syntax-check on a playbook."""

    _, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.exists(target):
        abort(404)

    ansible = shutil.which("ansible-playbook") or "/usr/bin/ansible-playbook"

    env = tool_env()

    result = subprocess.run(
        [ansible, '--syntax-check', target],
        capture_output=True, text=True,
        env=env
    )

    if result.returncode == 0:
        flash(f"Syntax check passed — {subpath} is valid", "success")
    else:
        flash(f"Syntax check failed: {result.stderr}", "danger")

    return redirect(url_for("browse_playbooks", subpath=subpath))


@app.route("/run_playbook/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def run_playbook(subpath):
    """Starts a playbook as a background job."""

    _, target_path = resolve_repo_path(subpath, PLAYBOOKS_DIR)
    dry_run = request.form.get("dry_run") == "on"

    if target_path is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    target_required = request.form.get("targetRequired", "yes")
    target = request.form.get("target", "").strip()

    if target_required == "no":
        target = "localhost"
    elif not target:
        flash("Please provide a target host or group.", "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    forks, error = parse_forks(request.form.get("forks"))
    if error:
        flash(error, "danger")
        return redirect(url_for("browse_playbooks", subpath=subpath))

    extra_vars = parse_extra_vars(request.form.get("extra_vars_raw", ""))
    extra_vars_str = json.dumps(extra_vars) if extra_vars else ""

    variables = history_variables(extra_vars, **forks_info(forks))
    secrets_json = json.dumps({"secret_1": secret_1, "secret_2": secret_2, "secret_3": secret_3})

    try:
        job_id = enqueue_job(subpath, current_user.id, target, variables, secrets_json, 'ansible',
                             {"extra_vars": extra_vars_str, **forks_info(forks)}, dry_run)
    except Exception as e:
        logger.error(f"Failed to queue playbook job: {e}")
        flash("Failed to queue the playbook", "danger")
        return redirect(url_for("browse_playbooks", subpath=""))

    exec_logger.info(f"Playbook '{sanitize_log(subpath)}' queued as job #{job_id} by {current_user.id}" + (" (dry run)" if dry_run else ""))
    audit("job.start", subpath, f"job #{job_id}" + (" (dry run)" if dry_run else ""))
    flash(f"Playbook '{subpath}' queued {'(Dry Run) ' if dry_run else ''}(Job #{job_id})", "success")
    return redirect(url_for("history", mode="ansible"))


# --------------------
#   Playbook Templates
# --------------------
@app.route("/playbook_templates")
@login_required
def playbook_templates():
    """Lists the templates of the current mode (Python scripts or Ansible playbooks)."""

    mode = request.args.get("mode", "python")
    if mode not in ("python", "ansible"):
        mode = "python"

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT template_id, name, description, playbook_path, target, extra_vars, secret_1, secret_2, secret_3,
                   created_at, created_by, script_args, use_venv, forks
            FROM playbook_templates WHERE COALESCE(job_type, 'ansible') = %s ORDER BY name
        """, (mode,))
        rows = cur.fetchall()
        templates = [dict(zip(['template_id', 'name', 'description', 'playbook_path', 'target', 'extra_vars', 'secret_1',
                               'secret_2', 'secret_3', 'created_at', 'created_by', 'script_args', 'use_venv', 'forks'], row)) for row in rows]
        cur.execute("SELECT template_id, job_id, schedule_expression FROM schedule_jobs WHERE template_id IS NOT NULL")
        schedules_by_template = {}
        for template_id, job_id, expression in cur.fetchall():
            schedules_by_template.setdefault(template_id, []).append(f"#{job_id} ({expression})")
        for template in templates:
            template['fields'] = load_template_fields(cur, template['template_id'])
            template['schedules'] = schedules_by_template.get(template['template_id'], [])
    finally:
        cur.close()
        conn.close()

    files = list_repo_files(SCRIPTS_DIR, ('.py',)) if mode == "python" else list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)
    return render_template("playbook_templates.html", templates=templates, mode=mode,
                           playbooks=files, secrets=load_secret_choices())


def build_template_job(cur, template_id, form=None):
    """Builds a job from a template with the given survey form (default values if None); returns (job, error)."""

    cur.execute("""
        SELECT name, playbook_path, job_type, target, extra_vars, script_args, use_venv, secret_1, secret_2, secret_3, forks
        FROM playbook_templates WHERE template_id = %s
    """, (template_id,))
    row = cur.fetchone()
    if not row:
        return None, "Template not found"
    name, path, job_type, target, extra_vars_raw, script_args, use_venv, secret_1, secret_2, secret_3, forks = row
    job_type = job_type or "ansible"
    if job_type == "ansible" and not target:
        return None, f"Template '{name}' has no target"

    fields = load_template_fields(cur, template_id)
    survey, error = collect_survey_values(fields, form if form is not None else survey_defaults_form(fields))
    if error:
        if form is not None:
            return None, error
        return None, (f"Template '{name}' can't run unattended: {error}. Scheduled runs use the default values "
                      "of the survey fields; password fields are never stored.")
    hidden = [f["var_name"] for f in fields if f["field_type"] == "password" and f["var_name"] in survey]

    job = {"name": name, "job_type": job_type, "script_name": path, "target": target or "", "use_venv": bool(use_venv),
           "secrets_json": json.dumps({"secret_1": secret_1 or "", "secret_2": secret_2 or "", "secret_3": secret_3 or ""})}
    if job_type == "ansible":
        extra_vars = {**parse_extra_vars(extra_vars_raw), **survey}
        job["payload"] = {"extra_vars": json.dumps(extra_vars) if extra_vars else "", **forks_info(forks)}
        job["variables"] = history_variables(extra_vars, hidden, template=name, **forks_info(forks))
    else:
        args = [line.strip() for line in (script_args or "").splitlines() if line.strip()]
        script_vars = {"varCount": len(args), **{f"variable{i}": arg for i, arg in enumerate(args, 1)}}
        env = {f"NETPAC_VAR_{key.upper()}": survey_env_value(value) for key, value in survey.items()}
        shown = {k: (REDACTED_VALUE if k in hidden or SENSITIVE_VAR_RE.search(k) else v) for k, v in survey.items()}
        job["payload"] = {"variables": json.dumps(script_vars), "use_venv": bool(use_venv), "env": env}
        job["variables"] = json.dumps({**script_vars, "template": name, **({"survey": shown} if shown else {})})
    return job, None


def parse_template_form(form):
    """Reads type, target, fixed values and venv of the template form; returns (data, error)."""

    job_type = form.get("job_type", "ansible")
    if job_type not in ("python", "ansible"):
        return None, "Invalid template type"
    if job_type == "ansible":
        target, error = parse_playbook_target(form)
        if error:
            return None, error
        forks, error = parse_forks(form.get("forks"))
        if error:
            return None, error
        return {"job_type": job_type, "target": target, "extra_vars": form.get("extra_vars", "").strip(),
                "script_args": None, "use_venv": 0, "forks": forks}, None
    script_args = "\n".join(line.strip() for line in form.get("script_args", "").splitlines() if line.strip())
    if len(script_args.splitlines()) > MAX_SCRIPT_VARS:
        return None, f"At most {MAX_SCRIPT_VARS} arguments are allowed"
    return {"job_type": job_type, "target": form.get("target", "").strip(), "extra_vars": "",
            "script_args": script_args, "use_venv": 1 if form.get("use_venv") == "on" else 0, "forks": None}, None


def parse_playbook_target(form):
    """Returns (target, error); localhost must be chosen explicitly."""

    if form.get("run_local") == "on":
        return "localhost", None
    target = form.get("target", "").strip()
    if not target:
        return None, "Please enter a target or choose 'Run on the NetPAC server (localhost)'"
    return target, None


def load_template_fields(cur, template_id):
    """Returns the survey fields of a template in display order."""

    cur.execute("""
        SELECT var_name, label, field_type, required, default_value, options
        FROM template_fields WHERE template_id = %s ORDER BY sort_order, field_id
    """, (template_id,))
    return [{"var_name": r[0], "label": r[1], "field_type": r[2], "required": bool(r[3]),
             "default_value": r[4] or "", "options": [o for o in (r[5] or "").splitlines() if o]}
            for r in cur.fetchall()]


def save_template_fields(cur, template_id, fields):
    """Replaces the survey fields of a template."""

    cur.execute("DELETE FROM template_fields WHERE template_id = %s", (template_id,))
    for order, field in enumerate(fields):
        cur.execute("""
            INSERT INTO template_fields
            (template_id, var_name, label, field_type, required, default_value, options, sort_order)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (template_id, field["var_name"], field["label"], field["field_type"], field["required"],
              field["default_value"] or None, "\n".join(field["options"]) or None, order))


@app.route("/playbook_templates/create", methods=["POST"])
@login_required
@role_required("operator")
def create_playbook_template():
    """Creates a script or playbook template."""

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    playbook_path = request.form.get("playbook_path", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    data, error = parse_template_form(request.form)
    mode = data["job_type"] if data else "ansible"
    if not error and (not name or not playbook_path):
        error = "Name and " + ("script" if mode == "python" else "playbook") + " are required"
    if error:
        flash(error, "danger")
        return redirect(url_for("playbook_templates", mode=mode))
    target, extra_vars = data["target"], data["extra_vars"]

    fields, error = parse_template_fields(request.form.get("fields_json"))
    if error:
        flash(error, "danger")
        return redirect(url_for("playbook_templates", mode=mode))

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            INSERT INTO playbook_templates
            (name, description, playbook_path, job_type, target, extra_vars, script_args, use_venv, forks,
             secret_1, secret_2, secret_3, created_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (name, description, playbook_path, mode, target, extra_vars, data["script_args"], data["use_venv"], data["forks"],
              secret_1, secret_2, secret_3, current_user.id))
        save_template_fields(cur, cur.lastrowid, fields)
        conn.commit()
        logger.info(f"Template '{sanitize_log(name)}' ({sanitize_log(playbook_path)}) created by {current_user.id}")
        audit("template.create", name, f"playbook: {playbook_path}")
        flash(f"Template '{name}' created", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to create template: {e}")
        flash("Failed to create template", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("playbook_templates", mode=mode))


@app.route("/playbook_templates/edit/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit_playbook_template(template_id):
    """Updates a script or playbook template."""

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    playbook_path = request.form.get("playbook_path", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    data, error = parse_template_form(request.form)
    mode = data["job_type"] if data else "ansible"
    if not error and (not name or not playbook_path):
        error = "Name and " + ("script" if mode == "python" else "playbook") + " are required"
    if error:
        flash(error, "danger")
        return redirect(url_for("playbook_templates", mode=mode))
    target, extra_vars = data["target"], data["extra_vars"]

    fields, error = parse_template_fields(request.form.get("fields_json"))
    if error:
        flash(error, "danger")
        return redirect(url_for("playbook_templates", mode=mode))

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            UPDATE playbook_templates
            SET name=%s, description=%s, playbook_path=%s, job_type=%s, target=%s,
                extra_vars=%s, script_args=%s, use_venv=%s, forks=%s, secret_1=%s, secret_2=%s, secret_3=%s
            WHERE template_id=%s
        """, (name, description, playbook_path, mode, target, extra_vars, data["script_args"], data["use_venv"], data["forks"],
              secret_1, secret_2, secret_3, template_id))
        save_template_fields(cur, template_id, fields)
        conn.commit()
        logger.info(f"Template {sanitize_log(template_id)} ('{sanitize_log(name)}') updated by {current_user.id}")
        audit("template.update", name, f"playbook: {playbook_path}")
        flash(f"Template '{name}' updated", "success")
        cur.execute("SELECT COUNT(*) FROM schedule_jobs WHERE template_id = %s", (template_id,))
        linked = cur.fetchone()[0]
        if linked:
            _, problem = build_template_job(cur, template_id)
            if problem:
                flash(f"{linked} schedule(s) use this template and will be skipped: {problem}", "warning")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to update template {sanitize_log(template_id)}: {sanitize_log(e)}")
        flash("Failed to update template", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("playbook_templates", mode=mode))


@app.route("/playbook_templates/delete/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete_playbook_template(template_id):
    """Deletes a playbook template and the schedules that run it."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT job_id FROM schedule_jobs WHERE template_id = %s", (template_id,))
        schedule_ids = [row[0] for row in cur.fetchall()]
        cur.execute("DELETE FROM schedule_jobs WHERE template_id = %s", (template_id,))
        cur.execute("DELETE FROM playbook_templates WHERE template_id = %s", (template_id,))
        conn.commit()
        for schedule_id in schedule_ids:
            try:
                scheduler.remove_job(str(schedule_id))
            except Exception:
                # the schedule is not registered (any more), nothing to remove
                pass
        logger.info(f"Template {sanitize_log(template_id)} deleted by {current_user.id}" + (f" with schedules {sanitize_log(schedule_ids)}" if schedule_ids else ""))
        audit("template.delete", f"#{template_id}", f"{len(schedule_ids)} schedule(s) deleted" if schedule_ids else None)
        flash("Template deleted" + (f" together with {len(schedule_ids)} schedule(s)" if schedule_ids else ""), "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to delete template: {e}")
        flash("Failed to delete template", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("playbook_templates"))


@app.route("/playbook_templates/launch/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def launch_playbook_template(template_id):
    """Starts a script or playbook from a template as a background job."""

    dry_run = request.form.get("dry_run") == "on"

    conn = get_db()
    cur = conn.cursor()
    try:
        job, error = build_template_job(cur, template_id, request.form)
        cur.execute("SELECT job_type FROM playbook_templates WHERE template_id = %s", (template_id,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    mode = row[0] if row and row[0] else "ansible"
    if error:
        flash(error, "danger")
        return redirect(url_for("playbook_templates", mode=mode))
    dry_run = dry_run and job["job_type"] == "ansible"

    try:
        job_id = enqueue_job(job["script_name"], current_user.id, job["target"], job["variables"], job["secrets_json"],
                             job["job_type"], job["payload"], dry_run)
    except Exception as e:
        logger.error(f"Failed to queue template job: {e}")
        flash("Failed to launch template", "danger")
        return redirect(url_for("playbook_templates", mode=mode))

    name = job["name"]
    exec_logger.info(f"Template '{sanitize_log(name)}' queued as job #{job_id} by {current_user.id}" + (" (dry run)" if dry_run else ""))
    audit("template.launch", name, f"job #{job_id}" + (" (dry run)" if dry_run else ""))
    flash(f"Template '{name}' queued {'(Dry Run) ' if dry_run else ''}(Job #{job_id})", "success")
    return redirect(url_for("history", mode=job["job_type"]))


# --------------------
#   Background Playbook execution
# --------------------
def execute_playbook_background(job_id, filename, target, extra_vars_str, secret_1, secret_2, secret_3, dry_run=False, forks=None):
    """Runs a playbook and stores output and result in the job history."""

    exec_logger.info(f"Background executing playbook: {filename}" + (" (DRY RUN)" if dry_run else ""))


    start_time = datetime.now()
    output_script = ""
    status = "completed"
    temp_inventory = None
    temp_extra_vars = None
    temp_files = []
    env = job_env(PYTHONUNBUFFERED='1', ANSIBLE_FORCE_COLOR='1', ANSIBLE_STDOUT_CALLBACK='default')

    ansible = shutil.which("ansible-playbook") or "/usr/bin/ansible-playbook"

    conn = get_db()
    cur = conn.cursor()

    def append_live_output(text):
        """Appends new output to the job while it is running."""

        try:
            live_conn = get_db()
            live_cur = live_conn.cursor()
            live_cur.execute(
                "UPDATE history_jobs SET output = CONCAT(COALESCE(output, ''), %s) WHERE job_id = %s",
                (text, job_id)
            )
            live_conn.commit()
            live_cur.close()
            live_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to update live output for job {job_id}: {e}")

    process = None

    try:
        if target == "localhost":
            targets = [("localhost",)]
            group_host_map = {}
        elif target:
            resolved = set()
            group_host_map = {}

            for item in target.split(","):
                item = item.strip()
                if not item:
                    continue

                cur.execute("""
                    SELECT DISTINCT h.hostname FROM hosts h
                    JOIN host_group_membership m ON h.host_id = m.host_id
                    JOIN host_groups g ON m.group_id = g.group_id
                    WHERE g.name = %s and h.is_active = True and h.netbox_missing = 0;
                """, (item,))
                group_matches = cur.fetchall()

                if group_matches:
                    hostnames = {row[0] for row in group_matches}
                    resolved.update(hostnames)
                    group_host_map.setdefault(item, set()).update(hostnames)
                else:
                    cur.execute("SELECT DISTINCT hostname FROM hosts WHERE hostname = %s and is_active = True and netbox_missing = 0", (item,))
                    host_match = cur.fetchall()
                    if host_match:
                        resolved.update(row[0] for row in host_match)
                    else:
                        raise ValueError(f"Target '{item}' not found in database")

            targets = [(h,) for h in sorted(resolved)]

            if resolved:
                placeholders = ", ".join(["%s"] * len(resolved))
                cur.execute(f"""
                    SELECT g.name, h.hostname FROM host_groups g
                    JOIN host_group_membership m ON g.group_id = m.group_id
                    JOIN hosts h ON h.host_id = m.host_id
                    WHERE h.hostname IN ({placeholders})
                """, sorted(resolved))
                for group_name, hostname in cur.fetchall():
                    group_host_map.setdefault(group_name, set()).add(hostname)
        else:
            targets = []
            group_host_map = {}

        secret_args = prepare_job_secrets(cur, [secret_1, secret_2, secret_3], env, temp_files, job_id=job_id)

        inventory_vars = load_inventory_vars(cur, [t[0] for t in targets])
        inventory_group_vars = {}
        for group_name in group_host_map:
            cur.execute("SELECT ansible_vars FROM host_groups WHERE name = %s", (group_name,))
            row = cur.fetchone()
            inventory_group_vars[group_name] = group_vars(row[0] if row else "")
        inventory = build_inventory([t[0] for t in targets], group_host_map, inventory_vars, inventory_group_vars)
        fd, temp_inventory = tempfile.mkstemp(prefix="netpac_inventory_", suffix=".yml")
        with os.fdopen(fd, "w") as f:
            dump_inventory(inventory, f)

        _, playbook_path = resolve_repo_path(filename, PLAYBOOKS_DIR)

        if playbook_path is None:
            raise ValueError("Invalid playbook path")

        if not os.path.isfile(playbook_path):
            raise FileNotFoundError(f"Playbook not found: {filename}")

        args = [ansible, playbook_path, '-i', temp_inventory] + secret_args + forks_args(forks)

        if extra_vars_str:
            fd, temp_extra_vars = tempfile.mkstemp(prefix="netpac_extra_vars_", suffix=".json")
            with os.fdopen(fd, "w") as f:
                f.write(extra_vars_str)
            args += ['-e', f"@{temp_extra_vars}"]

        if dry_run:
            args += ['--check', '--diff']

        playbook_dir = os.path.dirname(playbook_path)

        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=env, cwd=playbook_dir,
            start_new_session=True
        )

        try:
            pid_conn = get_db()
            pid_cur = pid_conn.cursor()
            pid_cur.execute("UPDATE history_jobs SET pid = %s WHERE job_id = %s", (process.pid, job_id))
            pid_conn.commit()
            pid_cur.close()
            pid_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to store PID for job {job_id}: {e}")

        output_script, timed_out = stream_job_output(process, job_id, append_live_output)

        if timed_out:
            status = "timeout"
        elif process.returncode != 0:
            status = "failed"

    except Exception as e:
        status = "failed"
        output_script = f"ERROR: {str(e)}"
        exec_logger.error(f"Unexpected error in playbook execution: {e}")

    finally:
        if temp_inventory and os.path.exists(temp_inventory):
            os.remove(temp_inventory)
        if temp_extra_vars and os.path.exists(temp_extra_vars):
            os.remove(temp_extra_vars)
        remove_temp_files(temp_files)

        end_time = datetime.now()
        duration = int((end_time - start_time).total_seconds())

        cur.close()
        conn.close()
        save_job_result(job_id, status, output_script, duration)

        notify_job_finished(job_id)


# --------------------
#   Ansible Collections
# --------------------
ANSIBLE_GALAXY = shutil.which("ansible-galaxy") or "/usr/bin/ansible-galaxy"

@app.route("/ansible_collections")
@login_required
def ansible_collections():
    """Lists installed Ansible collections."""

    collections = []
    system_collections = []

    try:
        result = subprocess.run(
            [ANSIBLE_GALAXY, 'collection', 'list', '--format', 'json'],
            capture_output=True, text=True,
            env=tool_env()
        )
    except FileNotFoundError:
        logger.error(f"ansible-galaxy not found ({ANSIBLE_GALAXY})")
        flash("ansible-galaxy was not found — is Ansible installed?", "danger")
        result = None

    if result and result.returncode == 0:
        try:
            raw = json.loads(result.stdout)
            for path, cols in raw.items():
                target_list = collections if '.ansible/collections' in path else system_collections
                for name, info in cols.items():
                    target_list.append({
                        'name': name,
                        'version': info.get('version', 'unknown'),
                        'path': path
                    })
            collections = sorted(collections, key=lambda x: x['name'])
            system_collections = sorted(system_collections, key=lambda x: x['name'])
        except Exception as e:
            logger.error(f"Failed to parse collection list: {e}")

    return render_template(
        "ansible_collections.html",
        collections=collections,
        system_collections=system_collections
    )


@app.route("/ansible_collections/install", methods=["POST"])
@login_required
@role_required("operator")
def ansible_collections_install():
    """Installs an Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not collection:
        flash("Collection name required", "danger")
        return redirect(url_for("ansible_collections"))

    if not COLLECTION_INSTALL_RE.match(collection):
        flash("Invalid collection name (expected namespace.name, optionally namespace.name:version)", "danger")
        return redirect(url_for("ansible_collections"))

    result = subprocess.run(
        [ANSIBLE_GALAXY, 'collection', 'install', collection],
        capture_output=True, text=True,
        env=tool_env()
    )

    if result.returncode == 0:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' installed by {current_user.id}")
        audit("collection.install", collection)
        flash(f"Collection '{collection}' installed", "success")
    else:
        logger.error(f"Ansible collection '{sanitize_log(collection)}' install failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to install '{collection}': {result.stderr}", "danger")

    return redirect(url_for("ansible_collections"))


@app.route("/ansible_collections/uninstall", methods=["POST"])
@login_required
@role_required("operator")
def ansible_collections_uninstall():
    """Removes a user-installed Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not collection:
        flash("Collection name required", "danger")
        return redirect(url_for("ansible_collections"))
    
    if not COLLECTION_NAME_RE.match(collection):
        flash("Invalid collection name (expected namespace.name)", "danger")
        return redirect(url_for("ansible_collections"))

    namespace, _, name = collection.partition('.')
    removed = False

    collection_roots = (glob.glob('/root/.ansible/collections/ansible_collections')
                        + glob.glob('/home/*/.ansible/collections/ansible_collections'))
    for root in collection_roots:
        root = os.path.realpath(root)
        path = os.path.realpath(os.path.join(root, namespace, name))
        # Stay inside the collection folder; a symlink would resolve to another path and is skipped
        if path.startswith(root + os.sep):
            if path == os.path.join(root, namespace, name) and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
                removed = True

    if removed:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' removed by {current_user.id}")
        audit("collection.uninstall", collection)
        flash(f"Collection '{collection}' removed", "success")
    else:
        flash(f"Collection '{collection}' not found in user-installed collections (may be a system package)", "danger")

    return redirect(url_for("ansible_collections"))


@app.route("/ansible_collections/update", methods=["POST"])
@login_required
@role_required("operator")
def ansible_collections_update():
    """Updates an Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not COLLECTION_NAME_RE.match(collection):
        flash("Invalid collection name (expected namespace.name)", "danger")
        return redirect(url_for("ansible_collections"))

    netpac_home = pwd.getpwuid(os.getuid()).pw_dir
    env = tool_env(ANSIBLE_COLLECTIONS_PATH=f'{netpac_home}/.ansible/collections:/usr/lib/python3/dist-packages/ansible_collections')

    result = subprocess.run(
        [ANSIBLE_GALAXY, 'collection', 'install', collection, '--upgrade'],
        capture_output=True, text=True,
        env=env
    )

    if result.returncode == 0:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' updated by {current_user.id}")
        audit("collection.update", collection)
        flash(f"Collection '{collection}' updated", "success")
    else:
        logger.error(f"Ansible collection '{sanitize_log(collection)}' update failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to update '{collection}': {result.stderr}", "danger")

    return redirect(url_for("ansible_collections"))


@app.route("/ansible_collections/update_all", methods=["POST"])
@login_required
@role_required("operator")
def ansible_collections_update_all():
    """Updates all user-installed Ansible collections."""

    result = subprocess.run(
        [ANSIBLE_GALAXY, 'collection', 'list', '--format', 'json'],
        capture_output=True, text=True,
        env=tool_env()
    )

    if result.returncode == 0:
        try:
            raw = json.loads(result.stdout)
            count = 0
            for path, cols in raw.items():
                if '.ansible/collections' not in path:
                    continue
                for name in cols:
                    subprocess.run(
                        [ANSIBLE_GALAXY, 'collection', 'install', name, '--upgrade'],
                        capture_output=True, text=True,
                        env=tool_env()
                    )
                    count += 1
            logger.info(f"Ansible: {count} collections updated by {current_user.id}")
            audit("collection.update_all", None, f"{count} collections")
            flash(f"Updated {count} collections", "success")
        except Exception as e:
            logger.error(f"Ansible collection update failed (by {current_user.id}): {e}")
            flash(f"Failed to update collections: {e}", "danger")
    else:
        flash("Failed to list collections", "danger")

    return redirect(url_for("ansible_collections"))


# --------------------
#   History
# --------------------
@app.route("/history")
@login_required
def history():
    """Job history with search and pagination."""

    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("search", "").strip()
    mode = request.args.get("mode", "python").strip()
    per_page = 100
    offset = (page - 1) * per_page

    conn = get_db()
    cur = conn.cursor()

    where_parts = []
    params = []

    if mode in ("python", "ansible"):
        if mode == "python":
            where_parts.append("(job_type IS NULL OR job_type = 'python')")
        else:
            where_parts.append("job_type = %s")
            params.append(mode)

    if search:
        where_parts.append("""(
            CAST(job_id AS CHAR) LIKE %s
            OR script_name LIKE %s
            OR target LIKE %s
            OR status LIKE %s
            OR CAST(started_at AS CHAR) LIKE %s
            OR CAST(duration AS CHAR) LIKE %s
        )""")
        like = f"%{search}%"
        params += [like, like, like, like, like, like]

    where_clause = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""

    cur.execute(f"SELECT COUNT(*) FROM history_jobs {where_clause}", params)
    total_jobs = cur.fetchone()[0]

    cur.execute(f"""
        SELECT job_id, script_name, target, status, started_at, finished_at, duration, job_type, ansible_dry_run
        FROM history_jobs 
        {where_clause}
        ORDER BY job_id DESC
        LIMIT %s OFFSET %s
    """, params + [per_page, offset])

    rows = cur.fetchall()

    all_jobs = []
    for row in rows:
        all_jobs.append({
            'job_id': row[0],
            'script_name': row[1],
            'target': row[2],
            'status': row[3],
            'started_at': row[4],
            'finished_at': row[5],
            'duration': row[6],
            'job_type': row[7] if row[7] else 'python',
            'dry_run': bool(row[8])
        })

    cur.close()
    conn.close()

    total_pages = max(1, (total_jobs + per_page - 1) // per_page)

    return render_template(
        "history.html",
        jobs=all_jobs,
        page=page,
        total_pages=total_pages,
        total_jobs=total_jobs,
        search=search,
        mode=mode
    )


@app.route("/history/<int:job_id>")
@login_required
def history_detail(job_id):
    """Details and output of one job."""

    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("""
        SELECT job_id, script_name, user_id, target, variables, status, 
            output, started_at, finished_at, duration, credential, job_type, ansible_dry_run
        FROM history_jobs 
        WHERE job_id = %s
    """, (job_id,))
    
    row = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if not row:
        abort(404)
    
    if row[10]:
        secrets_json = json.loads(row[10])
    else:
        secrets_json = None

    job = {
        'job_id': row[0],
        'script_name': row[1],
        'user_id': row[2],
        'target': row[3],
        'variables': json.loads(row[4]) if row[4] else None,
        'status': row[5],
        'output': row[6],
        'started_at': row[7],
        'finished_at': row[8],
        'duration': row[9],
        'secrets': secrets_json,
        'job_type': row[11] if len(row) > 11 and row[11] else 'python',
        'dry_run': bool(row[12]) if len(row) > 12 else False
    }
    
    hosts = parse_play_recap(job['output']) if job['job_type'] == 'ansible' and job['status'] != 'running' else []
    hosts.sort(key=lambda h: (-(h['failed'] + h['unreachable']), -h['changed'], h['host']))
    failed_hosts = [h['host'] for h in hosts if h['failed'] or h['unreachable']]

    return render_template("history_detail.html", job=job, hosts=hosts, failed_hosts=failed_hosts)


RECAP_LINE_RE = re.compile(
    r"^(?P<host>\S+)\s*:\s*ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)\s+unreachable=(?P<unreachable>\d+)"
    r"\s+failed=(?P<failed>\d+)(?:\s+skipped=(?P<skipped>\d+))?(?:\s+rescued=(?P<rescued>\d+))?(?:\s+ignored=(?P<ignored>\d+))?"
)


def parse_play_recap(output):
    """Returns the per-host results from the PLAY RECAP of an Ansible output."""

    text = ANSI_ESCAPE_RE.sub("", output or "")
    start = text.rfind("PLAY RECAP")
    if start == -1:
        return []
    results = []
    for line in text[start:].splitlines()[1:]:
        match = RECAP_LINE_RE.match(line.strip())
        if match:
            values = match.groupdict()
            results.append({"host": values.pop("host"), **{k: int(v or 0) for k, v in values.items()}})
    return results


@app.route("/history/<int:job_id>/rerun_failed", methods=["POST"])
@login_required
@role_required("operator")
def rerun_failed_hosts(job_id):
    """Starts the playbook of a job again, limited to the hosts that failed or were unreachable."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT script_name, variables, credential, job_type, ansible_dry_run, status, output, run_payload
            FROM history_jobs WHERE job_id = %s
        """, (job_id,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if not row:
        abort(404)

    script_name, variables_raw, credential, job_type, dry_run, status, output, payload_raw = row
    if job_type != 'ansible' or status in ('running', 'planned'):
        flash("Only finished playbook jobs can be re-run for failed hosts", "warning")
        return redirect(url_for("history_detail", job_id=job_id))

    variables = json.loads(variables_raw) if variables_raw else {}
    if variables.get("redacted_fields"):
        try:
            extra_vars_str = decode_payload(payload_raw).get("extra_vars", "") if payload_raw else None
        except Exception:
            extra_vars_str = None
        if extra_vars_str is None:
            flash("The hidden password values of this job are no longer available — start it again instead", "warning")
            return redirect(url_for("history_detail", job_id=job_id))
    else:
        extra_vars = variables.get("extra_vars") or {}
        extra_vars_str = json.dumps(extra_vars) if extra_vars else ""

    failed_hosts = [h['host'] for h in parse_play_recap(output) if h['failed'] or h['unreachable']]
    if not failed_hosts:
        flash("This job has no failed or unreachable hosts", "warning")
        return redirect(url_for("history_detail", job_id=job_id))

    target = ",".join(failed_hosts)
    new_job_id = enqueue_job(script_name, current_user.id, target, json.dumps({**variables, "rerun_of": job_id}),
                             credential, 'ansible', {"extra_vars": extra_vars_str, **forks_info(variables.get("forks"))}, dry_run)

    exec_logger.info(f"Playbook '{sanitize_log(script_name)}' re-run for failed hosts of job #{sanitize_log(job_id)} queued as job #{sanitize_log(new_job_id)} by {current_user.id}")
    audit("job.rerun_failed", script_name, f"job #{new_job_id} from #{job_id}: {target}")
    flash(f"Re-run of {len(failed_hosts)} failed host(s) queued as job #{new_job_id}", "success")
    return redirect(url_for("history_detail", job_id=new_job_id))


@app.route("/history/<int:job_id>/status")
@login_required
def history_job_status(job_id):
    """Returns status and output of a job as JSON (live view)."""

    offset = max(0, request.args.get("offset", 0, type=int))

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT status, CHAR_LENGTH(COALESCE(output, '')), finished_at, duration
        FROM history_jobs WHERE job_id = %s
    """, (job_id,))
    row = cur.fetchone()
    new_output = ""
    if row and offset > row[1]:
        offset = 0
    if row:
        cur.execute("SELECT SUBSTRING(COALESCE(output, ''), %s) FROM history_jobs WHERE job_id = %s", (offset + 1, job_id))
        new_output = cur.fetchone()[0]
    cur.close()
    conn.close()

    if not row:
        return {"error": "not found"}, 404

    return {
        "status": row[0],
        "output": new_output,
        "offset": offset,
        "length": offset + len(new_output),
        "finished": row[2] is not None,
        "duration": row[3]
    }


@app.route("/history/<int:job_id>/cancel", methods=["POST"])
@login_required
@role_required("operator")
def cancel_job(job_id):
    """Stops a running job or removes a queued one from the queue."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT status FROM history_jobs WHERE job_id = %s", (job_id,))
        row = cur.fetchone()
        if not row:
            abort(404)

        status = row[0]
        if status == 'planned':
            cur.execute("""
                UPDATE history_jobs SET status = 'cancelled', finished_at = NOW(), duration = 0, run_payload = NULL,
                    output = CONCAT(COALESCE(output, ''), %s)
                WHERE job_id = %s AND status = 'planned'
            """, (JOB_CANCELLED_NOTE, job_id))
            conn.commit()
            if cur.rowcount == 1:
                notify_job_finished(job_id)
                exec_logger.info(f"Queued job {sanitize_log(job_id)} cancelled by {current_user.id}")
                audit("job.cancel", f"job #{job_id}", "while queued")
                flash(f"Job #{job_id} removed from the queue", "success")
            else:
                flash(f"Job #{job_id} has just been started — cancel it again to stop it", "warning")
            return redirect(url_for("history_detail", job_id=job_id))

        if status != 'running':
            flash(f"Job #{job_id} is not running anymore", "warning")
            return redirect(url_for("history_detail", job_id=job_id))

        cur.execute("""
            UPDATE history_jobs
            SET status = 'cancelled',
                finished_at = NOW(),
                duration = TIMESTAMPDIFF(SECOND, started_at, NOW()),
                output = CONCAT(COALESCE(output, ''), %s)
            WHERE job_id = %s AND status = 'running'
        """, (JOB_CANCELLED_NOTE, job_id))
        conn.commit()
        notify_job_finished(job_id)

        exec_logger.info(f"Job {sanitize_log(job_id)} cancelled by {current_user.id}")
        audit("job.cancel", f"job #{job_id}")
        flash(f"Job #{job_id} cancelled — the executor stops its process within a few seconds", "success")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("history_detail", job_id=job_id))


# --------------------
#   Export history output as txt  
# --------------------
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@app.route('/export_history_txt/<int:job_id>')
@login_required
def export_history_txt(job_id):
    """Downloads the output of a job as a text file."""

    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("SELECT script_name, output FROM history_jobs WHERE job_id = %s", (job_id,))
    row = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if not row:
        abort(404)
    
    script_name, output = row
    
    output = ANSI_ESCAPE_RE.sub("", output or "") or "No output available."
    
    name = secure_filename(script_name)
    safe_name = name.replace(".py", "")
    filename = f"{safe_name}_{job_id}.txt"

    response = make_response(output)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    return response


# ---------------------
#   Audit log
# ---------------------
AUDIT_PAGE_SIZE = 100
AUDIT_EXPORT_LIMIT = 50000


def audit_filters(args):
    """Returns (where clause, params, filter values) for the audit log filters."""

    values = {key: args.get(key, "").strip() for key in ("user", "action", "search", "date_from", "date_to")}
    where, params = [], []
    if values["user"]:
        where.append("username = %s")
        params.append(values["user"])
    if values["action"]:
        where.append("action LIKE %s")
        params.append(values["action"] + "%")
    if values["search"]:
        where.append("(target LIKE %s OR details LIKE %s OR ip LIKE %s)")
        params += [f"%{values['search']}%"] * 3
    for key, op in (("date_from", ">="), ("date_to", "<")):
        if values[key]:
            try:
                day = datetime.strptime(values[key], "%Y-%m-%d")
            except ValueError:
                values[key] = ""
                continue
            where.append(f"created_at {op} %s")
            params.append(day + timedelta(days=1) if key == "date_to" else day)
    return ("WHERE " + " AND ".join(where)) if where else "", params, values


@app.route("/audit")
@login_required
@role_required("admin")
def audit_log_page():
    """Audit log with filters and pagination."""

    page = max(1, request.args.get("page", 1, type=int))
    where, params, filters = audit_filters(request.args)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT COUNT(*) FROM audit_log {where}", params)
        total = cur.fetchone()[0]
        cur.execute(f"""
            SELECT created_at, username, ip, action, target, details FROM audit_log {where}
            ORDER BY id DESC LIMIT %s OFFSET %s
        """, params + [AUDIT_PAGE_SIZE, (page - 1) * AUDIT_PAGE_SIZE])
        entries = [dict(zip(["created_at", "username", "ip", "action", "target", "details"], row)) for row in cur.fetchall()]
        cur.execute("SELECT DISTINCT username FROM audit_log ORDER BY username")
        users = [row[0] for row in cur.fetchall()]
        cur.execute("SELECT DISTINCT SUBSTRING_INDEX(action, '.', 1) FROM audit_log ORDER BY 1")
        action_groups = [row[0] for row in cur.fetchall()]
    finally:
        cur.close()
        conn.close()

    return render_template("audit.html", entries=entries, total=total, page=page,
                           total_pages=max(1, (total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE),
                           filters=filters, users=users, action_groups=action_groups,
                           retention_days=AUDIT_RETENTION_DAYS)


@app.route("/audit/export")
@login_required
@role_required("admin")
def export_audit_csv():
    """Downloads the filtered audit log as CSV."""

    where, params, _ = audit_filters(request.args)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"""
            SELECT created_at, username, ip, action, target, details FROM audit_log {where}
            ORDER BY id DESC LIMIT %s
        """, params + [AUDIT_EXPORT_LIMIT])
        rows = cur.fetchall()
    finally:
        cur.close()
        conn.close()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["time", "user", "ip", "action", "target", "details"])
    for row in rows:
        writer.writerow([row[0].strftime("%Y-%m-%d %H:%M:%S")] + [csv_safe(value) for value in row[1:]])

    audit("audit.export", None, f"{len(rows)} entries")
    response = make_response(buffer.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=netpac_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return response


# ---------------------
#   Schedule
# ---------------------
@app.route("/schedule")
@login_required
def schedule():
    """Lists all schedules with the form for new ones."""

    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("SELECT * FROM schedule_jobs ORDER BY created_at DESC")
    jobs = cur.fetchall()

    cur.execute("SELECT template_id, name, job_type FROM playbook_templates ORDER BY name")
    templates = []
    for template_id, name, template_type in cur.fetchall():
        job, error = build_template_job(cur, template_id)
        templates.append({"id": template_id, "name": name, "job_type": template_type or "ansible", "problem": error,
                          "playbook": job["script_name"] if job else "", "target": job["target"] if job else ""})

    cur.close()
    conn.close()

    return render_template("schedule.html", jobs=jobs, secrets=load_secret_choices(), templates=templates,
                           template_names={t["id"]: t for t in templates},
                           scripts=list_repo_files(SCRIPTS_DIR, ('.py',)),
                           playbooks=list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS))


def parse_schedule_form(form):
    """Reads and validates the schedule form; returns (data, error)."""

    job_type = form.get("job_type", "python").strip()
    script_name = form.get("script_name", "").strip()
    target = form.get("target", "").strip()
    schedule_type = form.get("schedule_type", "").strip()
    secret_1 = form.get("secret_1", "").strip()
    secret_2 = form.get("secret_2", "").strip()
    secret_3 = form.get("secret_3", "").strip()

    if job_type not in ("python", "ansible"):
        return None, "Invalid job type"

    template_id = None
    if form.get("source") == "template":
        try:
            template_id = int(form.get("template_id", ""))
        except ValueError:
            return None, "Please select a template"
        script_name, target, variables, use_venv = "template", "", "{}", 0
    elif job_type == "ansible":
        target, error = parse_playbook_target(form)
        if error:
            return None, error
        forks, error = parse_forks(form.get("forks"))
        if error:
            return None, error
        extra_vars = parse_extra_vars(form.get("extra_vars_raw", ""))
        variables = json.dumps({"extra_vars": extra_vars, **forks_info(forks)})
        use_venv = 0
    else:
        var_count = parse_var_count(form.get("varCount"))
        vars_dict = {"varCount": var_count}
        for i in range(1, var_count + 1):
            vars_dict[f"variable{i}"] = form.get(f"variable{i}", "").strip()
        variables = json.dumps(vars_dict)
        use_venv = 1 if form.get("use_venv") == "on" else 0

    secrets_json = json.dumps({
        "secret_1": secret_1,
        "secret_2": secret_2,
        "secret_3": secret_3
    })

    if schedule_type == "hourly":
        schedule = "0 * * * *"
    elif schedule_type == "daily":
        hour = form.get("hour", "0")
        minute = form.get("minute", "0")
        schedule = f"{minute} {hour} * * *"
    elif schedule_type == "weekly":
        hour = form.get("hour", "0")
        minute = form.get("minute", "0")
        weekday = form.get("weekday", "0")
        schedule = f"{minute} {hour} * * {weekday}"
    elif schedule_type == "custom":
        schedule = form.get("schedule", "").strip()
    else:
        return None, "Invalid schedule type"

    if not script_name or not schedule:
        return None, "Script/Playbook and schedule are required"

    try:
        if len(schedule.split()) != 5:
            raise ValueError("expected 5 fields")
        CronTrigger(**parse_schedule(schedule))
    except Exception as e:
        return None, f"Invalid schedule '{schedule}': {e}"

    return {"job_type": job_type, "script_name": script_name, "target": target, "schedule": schedule,
            "variables": variables, "secrets_json": secrets_json, "use_venv": use_venv, "template_id": template_id}, None


def apply_schedule_template(data):
    """Fills a schedule that runs a template with the template's playbook, target and secrets; returns an error or None."""

    if not data["template_id"]:
        return None
    conn = get_db()
    cur = conn.cursor()
    try:
        job, error = build_template_job(cur, data["template_id"])
    finally:
        cur.close()
        conn.close()
    if error:
        return error
    if job["job_type"] != data["job_type"]:
        return f"Template '{job['name']}' is for {'Ansible playbooks' if job['job_type'] == 'ansible' else 'Python scripts'}"
    data.update(script_name=job["script_name"], target=job["target"], secrets_json=job["secrets_json"],
                use_venv=int(job["use_venv"]), variables=json.dumps({"template": job["name"]}))
    return None


@app.route("/schedule/add", methods=["POST"])
@login_required
@role_required("operator")
def add_schedule():
    """Creates a schedule and registers it in the scheduler."""

    data, error = parse_schedule_form(request.form)
    error = error or apply_schedule_template(data)
    if error:
        flash(error, "danger")
        return redirect(url_for("schedule"))
    job_type, script_name, target, schedule = data["job_type"], data["script_name"], data["target"], data["schedule"]
    variables, secrets_json, use_venv = data["variables"], data["secrets_json"], data["use_venv"]

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            INSERT INTO schedule_jobs 
            (script_name, user_id, target, schedule_expression, variables, credential, is_active, created_at, use_venv, job_type, template_id)
            VALUES (%s, %s, %s, %s, %s, %s, TRUE, NOW(), %s, %s, %s)
        """, (script_name, current_user.id, target, schedule, variables, secrets_json, use_venv, job_type, data["template_id"]))
        cron_id = cur.lastrowid

        register_schedule_job(cron_id, script_name, current_user.id, target, variables,
                              secrets_json, use_venv, job_type, schedule)
        conn.commit()
        logger.info(f"Schedule #{sanitize_log(cron_id)} ({sanitize_log(script_name)}, '{sanitize_log(schedule)}') added by {current_user.id}")
        audit("schedule.create", script_name, f"#{cron_id}, {schedule}")
        flash("Schedule added", "success")

    except Exception as e:
        logger.error(f"Error adding schedule: {e}")
        conn.rollback()
        flash("Error adding schedule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule"))


@app.route("/schedule/edit/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit_schedule(cron_id):
    """Changes a schedule; an active schedule is re-registered with the new settings."""

    data, error = parse_schedule_form(request.form)
    error = error or apply_schedule_template(data)
    if error:
        flash(error, "danger")
        return redirect(url_for("schedule"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT user_id, is_active FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        row = cur.fetchone()
        if not row:
            abort(404)
        owner, is_active = row

        conn.begin()
        cur.execute("""
            UPDATE schedule_jobs
            SET script_name = %s, target = %s, schedule_expression = %s, variables = %s,
                credential = %s, use_venv = %s, job_type = %s, template_id = %s
            WHERE job_id = %s
        """, (data["script_name"], data["target"], data["schedule"], data["variables"],
              data["secrets_json"], data["use_venv"], data["job_type"], data["template_id"], cron_id))
        if is_active:
            register_schedule_job(cron_id, data["script_name"], owner, data["target"], data["variables"],
                                  data["secrets_json"], data["use_venv"], data["job_type"], data["schedule"])
        conn.commit()
        logger.info(f"Schedule #{sanitize_log(cron_id)} ({sanitize_log(data['script_name'])}, '{sanitize_log(data['schedule'])}') changed by {current_user.id}")
        audit("schedule.edit", data["script_name"], f"#{cron_id}, {data['schedule']}")
        flash("Schedule saved", "success")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error changing schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
        flash("Error saving schedule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule"))


@app.route("/schedule/toggle/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def toggle_schedule(cron_id):
    """Activates or deactivates a schedule."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT is_active, user_id FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        row = cur.fetchone()

        if not row:
            abort(404)

        new_status = not row[0]
        cur.execute("UPDATE schedule_jobs SET is_active = %s WHERE job_id = %s", (new_status, cron_id))
        if new_status and not schedule_owner_allowed(cur, row[1]):
            cur.execute("UPDATE schedule_jobs SET user_id = %s WHERE job_id = %s", (current_user.id, cron_id))
            audit("schedule.owner", f"#{cron_id}", f"{row[1]} -> {current_user.id}")
            flash(f"The previous owner ({row[1]}) is no longer an operator — the schedule now runs as {current_user.id}", "warning")
        conn.commit()

        if new_status:
            cur.execute(f"SELECT {SCHEDULE_JOB_COLUMNS} FROM schedule_jobs WHERE job_id = %s", (cron_id,))
            register_schedule_job(*cur.fetchone())
        else:
            try:
                scheduler.remove_job(str(cron_id))
                scheduler_logger.info(f"Job {sanitize_log(cron_id)} removed from scheduler")
            except Exception as e:
                scheduler_logger.error(f"Could not remove job {sanitize_log(cron_id)}: {sanitize_log(e)}")

        logger.info(f"Schedule #{sanitize_log(cron_id)} {'activated' if new_status else 'deactivated'} by {current_user.id}")
        audit("schedule.toggle", f"#{cron_id}", "activated" if new_status else "deactivated")
        flash("Schedule updated", "success")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error toggling schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule"))


@app.route("/schedule/delete/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete_schedule(cron_id):
    """Deletes a schedule."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("DELETE FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        conn.commit()

        try:
            scheduler.remove_job(str(cron_id))
        except Exception:
            # the schedule is not registered (any more), nothing to remove
            pass

        logger.info(f"Schedule #{sanitize_log(cron_id)} deleted by {current_user.id}")
        audit("schedule.delete", f"#{cron_id}")
        flash("Schedule deleted", "success")

    except Exception as e:
        logger.error(f"Error deleting schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule"))


# ---------------------
#   Settings route
# ---------------------
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    """Settings page with all tabs."""

    active_tab = request.args.get("tab", "user")
    is_admin = current_user.has_role("admin")
    if not is_admin and not (active_tab == "netbox" and current_user.has_role("operator")):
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
        cur.execute("SELECT name, method, role FROM user ORDER BY name = %s DESC, name", (PROTECTED_ADMIN,))
        users = [{"name": r[0], "method": r[1] or "local", "role": "admin" if r[0] == PROTECTED_ADMIN else r[2]}
                 for r in cur.fetchall()]

    # API tokens: admins see all and create them for everyone allowed, operators manage their own
    can_use_api = may_use_api(current_user.id, current_user.role)
    api_tokens = []
    if is_admin or can_use_api:
        sql = """SELECT token_id, username, name, prefix, created_by, created_at, expires_at, last_used_at,
                        expires_at <= NOW() FROM api_tokens"""
        if is_admin:
            cur.execute(sql + " ORDER BY username, created_at DESC")
        else:
            cur.execute(sql + " WHERE username = %s ORDER BY created_at DESC", (current_user.id,))
        api_tokens = [{"id": r[0], "username": r[1], "name": r[2], "prefix": r[3], "created_by": r[4],
                       "created_at": r[5], "expires_at": r[6], "last_used_at": r[7], "expired": bool(r[8])}
                      for r in cur.fetchall()]
    api_token_users = [u["name"] for u in users if may_use_api(u["name"], u["role"])]

    cur.close()
    conn.close()

    git_config = load_git_config() if is_admin else {}
    radius_config = load_radius_config() if is_admin else {}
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
                        vault_auth_methods=VAULT_AUTH_METHODS, logs=log_files, git_config=git_config,
                        user_method=user_method, users=users, backups=backup_files,
                        active_tab=active_tab, radius_config=radius_config, ssl_info=ssl_info_data,
                        notification_config=notification_config, notification_rules=notification_rules,
                        notify_statuses=NOTIFY_STATUSES, is_admin=is_admin, roles=list(ROLE_LEVELS),
                        protected_admin=PROTECTED_ADMIN, can_use_api=can_use_api, api_tokens=api_tokens,
                        api_token_users=api_token_users, api_token_days=TOKEN_DAYS,
                        new_api_token=session.pop("new_api_token", None),
                        api_base_url=request.url_root.rstrip("/") + "/api/v1",
                        netbox_config=load_netbox_settings() if current_user.has_role("operator") else {})


@app.route("/settings/git", methods=["POST"])
@login_required
@role_required("admin", tab="git")
def save_git_config():
    """Saves the Git repository settings."""

    repo_url     = request.form.get("repo_url", "").strip()
    branch       = request.form.get("branch", "main").strip()
    token_input  = request.form.get("access_token", "").strip()

    if not repo_url:
        flash("The repo URL cannot be empty", "danger")
        return redirect(url_for("settings", tab="git"))

    if not repo_url.startswith("https://"):
        flash("The URL must begin with https://", "danger")
        return redirect(url_for("settings", tab="git"))

    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9_\-/.]*\Z', branch):
        flash("Invalid branch name", "danger")
        return redirect(url_for("settings", tab="git"))

    existing = load_git_config()

    if token_input:

        if not encryption.is_available():
            flash("Encryption is not available – The token cannot be saved", "danger")
            return redirect(url_for("settings", tab="git"))
        try:
            token_encrypted = encryption.encrypt(token_input)
        except Exception as e:
            logger.error(f"Error encrypting git token: {e}")
            flash("Error encrypting git token", "danger")
            return redirect(url_for("settings", tab="git"))
    else:

        token_encrypted = existing.get("token_encrypted", "")

    try:
        with open(GIT_CONFIG_FILE, "w") as f:
            json.dump({
                "repo_url":        repo_url,
                "branch":          branch,
                "token_encrypted": token_encrypted
            }, f)
        logger.info(f"Git config saved by {current_user.id}: {sanitize_log(repo_url)} @ {sanitize_log(branch)}")
        audit("git.config_save", repo_url, f"branch: {branch}")
        flash("Git config saved!", "success")
    except Exception as e:
        logger.error(f"Error saving git config: {e}")
        flash("Error saving git config", "danger")

    return redirect(url_for("settings", tab="git"))


@app.route("/settings/logs/<filename>")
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


@app.route("/settings/change_password", methods=["POST"])
@limiter.limit("5 per minute", methods=["POST"])
@login_required
def change_password():
    """Changes the password of the logged-in local user."""

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not current_password or not new_password or not confirm_password:
        flash("All fields are required", "danger")
        return redirect(url_for("settings", tab="user"))

    if new_password != confirm_password:
        flash("New passwords do not match", "danger")
        return redirect(url_for("settings", tab="user"))

    error = validate_password(new_password)
    if error:
        flash(error, "danger")
        return redirect(url_for("settings", tab="user"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT password, method FROM user WHERE name = %s", (current_user.id,))
        row = cur.fetchone()

        if not row:
            flash("User not found", "danger")
            return redirect(url_for("settings", tab="user"))

        user_password, method = row

        if method != 'local':
            flash("Password change is only available for local users", "danger")
            return redirect(url_for("settings", tab="user"))

        if not bcrypt.check_password_hash(user_password, current_password):
            flash("Current password is incorrect", "danger")
            return redirect(url_for("settings", tab="user"))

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

    return redirect(url_for("settings", tab="user"))


@app.route("/settings/add_user", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def add_user():
    """Creates a local user with a role (admin only)."""

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    method = "local"
    role = request.form.get("role", "viewer")
    if role not in ROLE_LEVELS:
        flash("Invalid role", "danger")
        return redirect(url_for("settings", tab="user"))

    if not username or not password:
        flash("Username and password are required", "danger")
        return redirect(url_for("settings", tab="user"))

    if len(username) > MAX_USERNAME_LENGTH:
        flash(f"Username is too long (max. {MAX_USERNAME_LENGTH} characters)", "danger")
        return redirect(url_for("settings", tab="user"))

    error = validate_password(password)
    if error:
        flash(error, "danger")
        return redirect(url_for("settings", tab="user"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT COUNT(*) FROM user WHERE name = %s", (username,))
        if cur.fetchone()[0] > 0:
            flash(f"User '{sanitize_log(username)}' already exists can't be added", "danger")
            return redirect(url_for("settings", tab="user"))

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

    return redirect(url_for("settings", tab="user"))


@app.route("/settings/delete_user", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def delete_user():
    """Deletes a user (admin only)."""

    username = request.form.get("username", "").strip()

    if not username or username == PROTECTED_ADMIN:
        flash("Cannot delete this user", "danger")
        return redirect(url_for("settings", tab="user"))

    if username == current_user.id:
        flash("You can't delete your own user", "danger")
        return redirect(url_for("settings", tab="user"))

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

    return redirect(url_for("settings", tab="user"))


@app.route("/settings/user_role", methods=["POST"])
@login_required
@role_required("admin", tab="user")
def set_user_role():
    """Changes the role of a user (admin only; 'admin' and your own role can't be changed)."""

    username = request.form.get("username", "").strip()
    role = request.form.get("role", "")

    if role not in ROLE_LEVELS:
        flash("Invalid role", "danger")
        return redirect(url_for("settings", tab="user"))
    if username == PROTECTED_ADMIN:
        flash(f"The user {PROTECTED_ADMIN} always keeps the Admin role", "warning")
        return redirect(url_for("settings", tab="user"))
    if username == current_user.id:
        flash("You can't change your own role — ask another admin", "warning")
        return redirect(url_for("settings", tab="user"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT role FROM user WHERE name = %s", (username,))
        row = cur.fetchone()
        if not row:
            flash("User not found", "danger")
            return redirect(url_for("settings", tab="user"))
        if row[0] == role:
            return redirect(url_for("settings", tab="user"))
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
    return redirect(url_for("settings", tab="user"))


# ---------------------
#   API tokens
# ---------------------
@app.route("/settings/api_tokens/create", methods=["POST"])
@login_required
@role_required("operator", tab="user")
def create_api_token():
    """Creates an API token: admins for every operator, operators for themselves. The token is shown once."""

    owner = request.form.get("username", "").strip() or current_user.id
    name = request.form.get("name", "").strip()
    expires_at = token_expiry(request.form.get("days"))

    error = validate_token_name(name)
    if error or expires_at is None:
        flash(error or "Invalid validity", "danger")
        return redirect(url_for("settings", tab="user"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT role FROM user WHERE name = %s", (owner,))
        row = cur.fetchone()
        if not row or not may_create_token(current_user.id, current_user.role, owner, row[0]):
            flash("API tokens are for operators and admins, not for the local user admin — admins create them for everyone, operators for themselves", "danger")
            return redirect(url_for("settings", tab="user"))

        token, token_hash, prefix = new_token()
        cur.execute("""
            INSERT INTO api_tokens (username, name, token_hash, prefix, created_by, expires_at)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (owner, name, token_hash, prefix, current_user.id, expires_at))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"API token '{sanitize_log(name)}' for {sanitize_log(owner)} created by {current_user.id}")
    audit("api_token.create", owner, f"'{name}', valid until {expires_at:%Y-%m-%d}")
    session["new_api_token"] = {"token": token, "username": owner, "name": name}
    return redirect(url_for("settings", tab="user"))


@app.route("/settings/api_tokens/delete", methods=["POST"])
@login_required
@role_required("operator", tab="user")
def delete_api_token():
    """Deletes an API token: admins every token, operators their own."""

    token_id = request.form.get("token_id", type=int)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT username, name FROM api_tokens WHERE token_id = %s", (token_id,))
        row = cur.fetchone()
        if not row or (not current_user.has_role("admin") and row[0] != current_user.id):
            flash("API token not found", "warning")
            return redirect(url_for("settings", tab="user"))
        cur.execute("DELETE FROM api_tokens WHERE token_id = %s", (token_id,))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"API token '{sanitize_log(row[1])}' of {sanitize_log(row[0])} deleted by {current_user.id}")
    audit("api_token.delete", row[0], f"'{row[1]}'")
    flash(f"API token '{row[1]}' deleted", "success")
    return redirect(url_for("settings", tab="user"))


def delete_user_api_tokens(cur, username):
    """Deletes all API tokens of a user and returns how many there were."""

    cur.execute("DELETE FROM api_tokens WHERE username = %s", (username,))
    return cur.rowcount


# ---------------------
#   NetBox settings
# ---------------------
NETBOX_DEFAULTS = (None, None, 1, 1, 0, "active", None, None, None, None, None, None)


def load_netbox_settings(with_token=False):
    """Loads the NetBox settings, optionally with the decrypted API token."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT url, encrypted_token, verify_tls, include_devices, include_vms, filter_status, filter_site,
                   filter_role, filter_tag, platform_map, last_sync_at, last_sync_result
            FROM netbox_settings WHERE id = 1
        """)
        row = cur.fetchone() or NETBOX_DEFAULTS
    except Exception as e:
        logger.error(f"Could not load NetBox settings: {sanitize_log(e)}")
        row = NETBOX_DEFAULTS
    finally:
        cur.close()
        conn.close()

    config = {"url": row[0] or "", "token_set": bool(row[1]), "verify_tls": bool(row[2]),
              "include_devices": bool(row[3]), "include_vms": bool(row[4]), "filter_status": row[5] or "",
              "filter_site": row[6] or "", "filter_role": row[7] or "", "filter_tag": row[8] or "",
              "platform_map": row[9] or "", "last_sync_at": row[10], "last_sync_result": row[11] or ""}
    config["enabled"] = bool(config["url"] and config["token_set"])
    if with_token and row[1]:
        try:
            config["token"] = encryption.decrypt(row[1])
        except Exception:
            config["token"] = None
    return config


@app.route("/settings/netbox", methods=["POST"])
@login_required
@role_required("operator", tab="netbox")
def save_netbox_settings():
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
        return redirect(url_for("settings", tab="netbox"))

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
    return redirect(url_for("settings", tab="netbox"))


@app.route("/settings/retention", methods=["POST"])
@login_required
@role_required("admin", tab="logs")
def save_retention():
    """Saves how long finished jobs are kept in the job history (admin only)."""

    try:
        days = parse_retention_days(request.form.get("history_retention_days", ""))
    except ValueError as e:
        flash(str(e), "danger")
        return redirect(url_for("settings", tab="logs"))

    try:
        set_app_setting(HISTORY_RETENTION_SETTING, days)
        logger.info(f"Job history retention set to {days} days by {current_user.id}")
        audit("settings.history_retention", details=f"{days} days" if days else "keep forever")
        flash("Job history retention saved" + ("" if days else " — jobs are kept forever"), "success")
    except Exception as e:
        logger.error(f"Error saving job history retention: {e}")
        flash("Error saving job history retention", "danger")

    return redirect(url_for("settings", tab="logs"))


@app.route("/settings/secret_backends", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
def save_secret_backend():
    """Creates or updates an external secret backend (admin only)."""

    if not encryption.is_available():
        flash("Secret backends need a valid ENCRYPTION_KEY to store their credential", "danger")
        return redirect(url_for("settings", tab="backends"))

    try:
        backend_id = int(request.form.get("backend_id") or 0)
    except ValueError:
        backend_id = 0

    conn = get_db()
    cur = conn.cursor()
    try:
        existing = None
        if backend_id:
            found = load_secret_backends(cur, backend_id)
            if not found:
                flash("Secret backend not found", "danger")
                return redirect(url_for("settings", tab="backends"))
            existing = found[0]

        data, error = parse_backend_form(request.form, existing)
        back = url_for("settings", tab="backends", edit_backend=backend_id) if backend_id else url_for("settings", tab="backends")
        if error:
            flash(error, "danger")
            return redirect(back)

        credential = encryption.encrypt(data["credential"]) if data["credential"] else existing["encrypted_credential"]
        values = (data["name"], data["url"] or None, int(data["verify_tls"]), data["ca_cert"], data["vault_mount"],
                  data["vault_namespace"], data["auth_method"], data["role_id"], credential)
        try:
            if existing:
                cur.execute("""
                    UPDATE secret_backends SET name = %s, url = %s, verify_tls = %s, ca_cert = %s, vault_mount = %s,
                           vault_namespace = %s, auth_method = %s, role_id = %s, encrypted_credential = %s,
                           last_test_at = NULL, last_test_result = NULL
                    WHERE backend_id = %s
                """, values + (backend_id,))
                action = "secret_backend.update"
            else:
                cur.execute("""
                    INSERT INTO secret_backends (name, url, verify_tls, ca_cert, vault_mount, vault_namespace,
                                                 auth_method, role_id, encrypted_credential, backend_type)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, values + (data["backend_type"],))
                action = "secret_backend.create"
            conn.commit()
        except pymysql.IntegrityError:
            conn.rollback()
            flash(f"A secret backend named '{data['name']}' already exists", "danger")
            return redirect(back)

        logger.info(f"Secret backend '{sanitize_log(data['name'])}' saved by {current_user.id}")
        audit(action, data["name"], f"{BACKEND_TYPES[data['backend_type']]}, {data['url'] or 'Bitwarden cloud'}"
              + (", credential changed" if data["credential"] else ""))
        flash(f"Secret backend '{data['name']}' saved — use Test to check the connection", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving secret backend: {sanitize_log(e)}")
        flash("Error saving the secret backend", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings", tab="backends"))


@app.route("/settings/secret_backends/test/<int:backend_id>", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
@limiter.limit("20 per minute")
def test_secret_backend(backend_id):
    """Logs in to an external secret backend and stores the result (admin only)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        found = load_secret_backends(cur, backend_id)
        if not found:
            flash("Secret backend not found", "danger")
            return redirect(url_for("settings", tab="backends"))
        backend = found[0]

        client = None
        try:
            client = backend_client(backend)
            result, ok = client.test(), True
        except SecretBackendError as e:
            result, ok = str(e), False
        finally:
            if client:
                client.close()

        cur.execute("UPDATE secret_backends SET last_test_at = NOW(), last_test_result = %s WHERE backend_id = %s",
                    (("OK: " if ok else "Failed: ") + result[:240], backend_id))
        conn.commit()
        audit("secret_backend.test", backend["name"], result if ok else f"failed: {result}")
        flash(f"{backend['name']}: {result}", "success" if ok else "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings", tab="backends"))


@app.route("/settings/secret_backends/delete/<int:backend_id>", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
def delete_secret_backend(backend_id):
    """Deletes an external secret backend that no secret uses any more (admin only)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        found = load_secret_backends(cur, backend_id)
        if not found:
            flash("Secret backend not found", "warning")
            return redirect(url_for("settings", tab="backends"))
        cur.execute("SELECT name FROM secrets WHERE backend_id = %s ORDER BY name", (backend_id,))
        used_by = [row[0] for row in cur.fetchall()]
        if used_by:
            flash(f"Secret backend '{found[0]['name']}' is still used by the secrets: {', '.join(used_by)}", "danger")
            return redirect(url_for("settings", tab="backends"))
        cur.execute("DELETE FROM secret_backends WHERE backend_id = %s", (backend_id,))
        conn.commit()
        audit("secret_backend.delete", found[0]["name"])
        flash(f"Secret backend '{found[0]['name']}' deleted", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error deleting secret backend: {sanitize_log(e)}")
        flash("Error deleting the secret backend", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings", tab="backends"))


@app.route("/settings/radius", methods=["POST"])
@login_required
@role_required("admin", tab="radius")
def save_radius_config():
    """Saves the RADIUS settings (admin only)."""

    server_host = request.form.get("server_host", "").strip()
    server_port = request.form.get("server_port", "1812").strip()
    secret = request.form.get("secret", "").strip()
    timeout = request.form.get("timeout", "5").strip()

    if not server_host:
        flash("RADIUS server host is required", "danger")
        return redirect(url_for("settings", tab="radius"))

    try:
        server_port = int(server_port)
        timeout = int(timeout)
    except ValueError:
        flash("Port and timeout must be numbers", "danger")
        return redirect(url_for("settings", tab="radius"))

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

    return redirect(url_for("settings", tab="radius"))


@app.route("/settings/radius/test", methods=["POST"])
@login_required
@role_required("admin", json=True)
def test_radius_config():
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


# --------------------
#   Notification settings & rules
# --------------------
def load_notification_rules():
    """Loads all notification rules."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT rule_id, name, channel, target, on_completed, on_failed, on_timeout, on_cancelled,
                   job_type, is_active, created_by
            FROM notification_rules ORDER BY name
        """)
        keys = ['rule_id', 'name', 'channel', 'target', 'on_completed', 'on_failed', 'on_timeout',
                'on_cancelled', 'job_type', 'is_active', 'created_by']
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
    job_type = "all" if type_python and type_ansible else "python" if type_python else "ansible" if type_ansible else None
    statuses = {s: 1 if request.form.get(f"on_{s}") else 0 for s in NOTIFY_STATUSES}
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
    if job_type not in NOTIFY_JOB_TYPES:
        return None, "Select Python scripts, Ansible playbooks or both"
    if not any(statuses.values()):
        return None, "Select at least one status to notify on"

    return {
        'name': name, 'channel': channel, 'target': target, 'job_type': job_type,
        'is_active': is_active, **{f"on_{s}": v for s, v in statuses.items()}
    }, None


@app.route("/settings/notifications", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def save_notification_settings():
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
        return redirect(url_for("settings", tab="notifications"))

    if smtp_security not in NOTIFY_SMTP_SECURITY:
        flash("Invalid SMTP security option", "danger")
        return redirect(url_for("settings", tab="notifications"))
    if smtp_from and (len(smtp_from) > 255 or not NOTIFY_EMAIL_RE.match(smtp_from)):
        flash("Sender address is not a valid e-mail address", "danger")
        return redirect(url_for("settings", tab="notifications"))
    for label, url in (("Matrix homeserver", matrix_homeserver), ("Base URL", base_url)):
        if url and not url.startswith(("https://", "http://")):
            flash(f"{label} must start with https:// or http://", "danger")
            return redirect(url_for("settings", tab="notifications"))
    if (smtp_password or matrix_token) and not encryption.is_available():
        flash("ENCRYPTION_KEY is missing — passwords and tokens cannot be stored", "danger")
        return redirect(url_for("settings", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT smtp_encrypted_password, matrix_encrypted_token FROM notification_settings WHERE id = 1")
        existing = cur.fetchone() or (None, None)

        smtp_pw_enc = encryption.encrypt(smtp_password) if smtp_password else existing[0]
        matrix_token_enc = encryption.encrypt(matrix_token) if matrix_token else existing[1]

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
    except Exception as e:
        logger.error(f"Error saving notification settings: {e}")
        conn.rollback()
        flash("Error saving notification settings", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings", tab="notifications"))


@app.route("/settings/notifications/rules", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def create_notification_rule():
    """Creates a notification rule."""

    data, error = parse_notification_rule_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("settings", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO notification_rules
                (name, channel, target, on_completed, on_failed, on_timeout, on_cancelled, job_type, is_active, created_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (data['name'], data['channel'], data['target'], data['on_completed'], data['on_failed'],
              data['on_timeout'], data['on_cancelled'], data['job_type'], data['is_active'], current_user.id))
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

    return redirect(url_for("settings", tab="notifications"))


@app.route("/settings/notifications/rules/edit/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def edit_notification_rule(rule_id):
    """Updates a notification rule."""

    data, error = parse_notification_rule_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("settings", tab="notifications"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM notification_rules WHERE rule_id = %s", (rule_id,))
        if not cur.fetchone():
            flash("Notification rule not found", "danger")
            return redirect(url_for("settings", tab="notifications"))

        cur.execute("""
            UPDATE notification_rules
            SET name = %s, channel = %s, target = %s, on_completed = %s, on_failed = %s,
                on_timeout = %s, on_cancelled = %s, job_type = %s, is_active = %s
            WHERE rule_id = %s
        """, (data['name'], data['channel'], data['target'], data['on_completed'], data['on_failed'],
              data['on_timeout'], data['on_cancelled'], data['job_type'], data['is_active'], rule_id))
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

    return redirect(url_for("settings", tab="notifications"))


@app.route("/settings/notifications/rules/toggle/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def toggle_notification_rule(rule_id):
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

    return redirect(url_for("settings", tab="notifications"))


@app.route("/settings/notifications/rules/delete/<int:rule_id>", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def delete_notification_rule(rule_id):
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

    return redirect(url_for("settings", tab="notifications"))


@app.route("/settings/notifications/rules/test/<int:rule_id>", methods=["POST"])
@limiter.limit("5 per minute", methods=["POST"])
@login_required
@role_required("admin", tab="notifications")
def test_notification_rule(rule_id):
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

    return redirect(url_for("settings", tab="notifications"))

# ---------------------
#   SSL Certs
# ---------------------
def get_ssl_info():
    """Returns subject, issuer and expiry of the installed certificate."""

    cert_path = os.path.join(SSL_CERT_DIR, "netpac.crt")
    info = {"exists": False}

    if os.path.exists(cert_path):
        try:
            from cryptography.x509 import load_pem_x509_certificate
            with open(cert_path, "rb") as f:
                cert = load_pem_x509_certificate(f.read())

            info = {
                "exists": True,
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial_number": format(cert.serial_number, 'X'),
                "not_valid_after": getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after,
                "is_self_signed": cert.subject == cert.issuer
            }
        except Exception as e:
            logger.error(f"Failed to read SSL cert info: {e}")

    return info


@app.route("/settings/ssl/upload", methods=["POST"])
@login_required
@role_required("admin", tab="ssl")
def upload_ssl_cert():
    """Replaces the TLS certificate and key (admin only)."""

    cert_file = request.files.get('cert_file')
    key_file = request.files.get('key_file')

    if not cert_file or not key_file or cert_file.filename == '' or key_file.filename == '':
        flash("Both certificate and key file are required", "danger")
        return redirect(url_for("settings", tab="ssl"))

    cert_data = cert_file.read()
    key_data = key_file.read()

    try:
        from cryptography.x509 import load_pem_x509_certificate
        from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat
        cert = load_pem_x509_certificate(cert_data)
        key = load_pem_private_key(key_data, password=None)
    except Exception as e:
        flash(f"Invalid certificate or key file: {e}", "danger")
        return redirect(url_for("settings", tab="ssl"))

    cert_pub = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    key_pub = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if cert_pub != key_pub:
        flash("The private key does not belong to this certificate — nothing was changed", "danger")
        return redirect(url_for("settings", tab="ssl"))

    os.makedirs(SSL_CERT_DIR, exist_ok=True)

    cert_path = os.path.join(SSL_CERT_DIR, "netpac.crt")
    key_path = os.path.join(SSL_CERT_DIR, "netpac.key")

    if os.path.exists(cert_path):
        shutil.copy2(cert_path, cert_path + ".bak")
    if os.path.exists(key_path):
        shutil.copy2(key_path, key_path + ".bak")

    try:
        with open(cert_path, "wb") as f:
            f.write(cert_data)
        # 0640 on purpose: nginx reads the key through the group, nobody else can
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "wb") as f:
            f.write(key_data)
        os.chmod(key_path, 0o640)

        logger.info(f"SSL certificate updated by {current_user.id}")
        audit("ssl.upload")
        flash("Certificate uploaded successfully. Reload nginx to apply: "
              + ("docker compose restart nginx" if IN_DOCKER else "sudo systemctl reload nginx"), "success")

    except Exception as e:
        logger.error(f"SSL upload error: {e}")
        flash(f"Error saving certificate: {str(e)}", "danger")

    return redirect(url_for("settings", tab="ssl"))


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
#   Secrets
# ---------------------
def find_secret_usages(cur, secret_name):
    """Lists schedules and templates that use a secret."""

    usages = []

    cur.execute("SELECT job_id, script_name, credential FROM schedule_jobs")
    for job_id, script_name, credential in cur.fetchall():
        try:
            names = json.loads(credential).values() if credential else []
        except (ValueError, AttributeError):
            continue
        if secret_name in names:
            usages.append(f"Schedule #{job_id} ({script_name})")

    cur.execute("""
        SELECT name FROM playbook_templates
        WHERE secret_1 = %s OR secret_2 = %s OR secret_3 = %s
        ORDER BY name
    """, (secret_name, secret_name, secret_name))
    usages += [f"Template '{row[0]}'" for row in cur.fetchall()]

    return usages

SECRET_TYPES = {"password": "Password", "ssh_key": "SSH key", "vault_password": "Vault password"}


def normalize_private_key(text):
    """Normalizes line endings of a pasted private key; ssh needs a trailing newline."""

    return text.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def load_private_key(text, passphrase=None):
    """Loads an OpenSSH or PEM private key; raises ValueError if it is invalid or the passphrase is wrong."""

    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    data = text.encode()
    password = passphrase.encode() if passphrase else None
    for loader in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        try:
            return loader(data, password=password)
        except (ValueError, TypeError):
            continue
        except UnsupportedAlgorithm as e:
            raise ValueError(f"This key type can't be read on the server ({e}) — for passphrase-protected OpenSSH keys "
                             "the Python package bcrypt is required")
    raise ValueError("Invalid private key or wrong passphrase")


def unencrypted_private_key(text, passphrase=None):
    """Returns the key in OpenSSH format without passphrase, as ssh can't ask for it in a background job."""

    from cryptography.hazmat.primitives import serialization

    if not passphrase:
        return normalize_private_key(text)
    key = load_private_key(text, passphrase)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption()).decode()


def write_private_file(content, prefix, temp_files):
    """Writes content to a temporary file only the NetPAC user can read and remembers it for cleanup."""

    fd, file_path = tempfile.mkstemp(prefix=prefix)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    temp_files.append(file_path)
    return file_path


def remove_temp_files(temp_files):
    """Deletes the temporary key and vault files of a job."""

    for file_path in temp_files:
        try:
            os.remove(file_path)
        except OSError:
            # the temporary file is already gone
            pass


BACKEND_KEYS = ("backend_id", "name", "backend_type", "url", "verify_tls", "ca_cert", "vault_mount", "vault_namespace",
                "auth_method", "role_id", "encrypted_credential", "last_test_at", "last_test_result")


def load_secret_backends(cur, backend_id=None):
    """Returns the external secret backends (all, or the one with this ID) as dicts."""

    sql = f"SELECT {', '.join(BACKEND_KEYS)} FROM secret_backends"
    if backend_id is None:
        cur.execute(sql + " ORDER BY name")
    else:
        cur.execute(sql + " WHERE backend_id = %s", (backend_id,))
    backends = []
    for row in cur.fetchall():
        backend = dict(zip(BACKEND_KEYS, row))
        backend["credential_set"] = bool(backend["encrypted_credential"])
        backends.append(backend)
    return backends


def secret_backend_map():
    """Returns {backend_id: backend} for the secret forms."""

    conn = get_db()
    cur = conn.cursor()
    try:
        return {b["backend_id"]: b for b in load_secret_backends(cur)}
    finally:
        cur.close()
        conn.close()


def backend_client(backend):
    """Returns a client for a stored backend; raises SecretBackendError if it can't be used."""

    if not backend["encrypted_credential"]:
        raise SecretBackendError(f"Secret backend '{backend['name']}' has no credential")
    try:
        credential = encryption.decrypt(backend["encrypted_credential"])
    except Exception as e:
        raise SecretBackendError(f"The credential of secret backend '{backend['name']}' can't be decrypted") from e
    return make_client(backend, credential)


def fetch_external_secret(cur, clients, name, backend_id, reference):
    """Reads one value from an external backend, reusing the client (and its login) within a job."""

    if backend_id not in clients:
        backends = load_secret_backends(cur, backend_id) if backend_id else []
        if not backends:
            raise ValueError(f"Secret '{name}' uses a secret backend that no longer exists")
        try:
            clients[backend_id] = (backends[0], backend_client(backends[0]))
        except SecretBackendError as e:
            raise ValueError(f"Secret '{name}' could not be loaded: {e}") from e
    backend, client = clients[backend_id]
    try:
        return backend, client.fetch(reference)
    except SecretBackendError as e:
        raise ValueError(f"Secret '{name}' could not be loaded from {backend['name']}: {e}") from e


def job_user(cur, job_id):
    """Returns the user who started a job, for the audit log."""

    if job_id is None:
        return "executor"
    cur.execute("SELECT user_id FROM history_jobs WHERE job_id = %s", (job_id,))
    row = cur.fetchone()
    return row[0] if row else "executor"


def prepare_job_secrets(cur, secret_names, env, temp_files, job_id=None):
    """Loads the selected secrets into the job environment and returns the matching Ansible arguments.

    Local secrets are decrypted; external ones are read from Vault / OpenBao or Bitwarden right now,
    so a rotated password is used by the next job without changes in NetPAC.
    """

    ansible_args = []
    key_passed = False
    clients = {}
    try:
        for num, name in enumerate(secret_names, 1):
            if not name:
                continue
            cur.execute("""SELECT secret_type, username, encrypted_password, encrypted_passphrase, source, backend_id,
                                  reference, passphrase_reference
                           FROM secrets WHERE name = %s""", (name,))
            row = cur.fetchone()
            if not row:
                raise ValueError(f"Secret '{name}' not found (deleted or renamed?)")

            secret_type, username, value_enc, passphrase_enc, source, backend_id, reference, passphrase_ref = row
            if (source or "local") == "local":
                if not value_enc:
                    raise ValueError(f"Secret '{name}' has no stored value — edit it and enter the value again")
                value = encryption.decrypt(value_enc)
                passphrase = encryption.decrypt(passphrase_enc) if passphrase_enc else None
            else:
                backend, value = fetch_external_secret(cur, clients, name, backend_id, reference)
                passphrase = None
                if secret_type == "ssh_key" and passphrase_ref:
                    passphrase = fetch_external_secret(cur, clients, name, backend_id, passphrase_ref)[1]
                if secret_type == "ssh_key":
                    value = normalize_private_key(value)
                audit("secret.fetch", name, f"job #{job_id}, from {backend['name']}", user=job_user(cur, job_id))

            env[f"SECRET_{num}_TYPE"] = secret_type
            env[f"SECRET_{num}_USERNAME"] = username or ""

            if secret_type == "ssh_key":
                try:
                    key_text = unencrypted_private_key(value, passphrase)
                except ValueError as e:
                    raise ValueError(f"Secret '{name}': {e}") from e
                key_file = write_private_file(key_text, "netpac_key_", temp_files)
                env[f"SECRET_{num}_KEYFILE"] = key_file
                if not key_passed:
                    ansible_args += ["--private-key", key_file] + (["--user", username] if username else [])
                    key_passed = True
            elif secret_type == "vault_password":
                vault_file = write_private_file(value, "netpac_vault_", temp_files)
                env[f"SECRET_{num}_VAULTFILE"] = vault_file
                ansible_args += ["--vault-id", f"{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}@{vault_file}"]
            else:
                env[f"SECRET_{num}_PASSWORD"] = value
    finally:
        for _, client in clients.values():
            client.close()
    return ansible_args


def parse_secret_form(form, existing=None, backends=None):
    """Returns (data, error) for the secret form; existing holds the stored secret when editing,
    backends the external secret backends ({backend_id: backend})."""

    secret_type = form.get("secret_type", "password")
    source = form.get("source") or "local"
    name = form.get("name", "").strip()
    username = form.get("username", "").strip()
    description = form.get("description", "").strip()
    value = normalize_private_key(form.get("private_key", "")) if secret_type == "ssh_key" and form.get("private_key", "").strip() \
        else (form.get("password", "") if secret_type != "ssh_key" else "")
    passphrase = form.get("passphrase", "") if secret_type == "ssh_key" else ""

    if secret_type not in SECRET_TYPES:
        return None, "Invalid secret type"
    if not name or len(name) > 100:
        return None, "Name is required (max. 100 characters)"
    if secret_type == "vault_password":
        username = ""
    elif not username:
        return None, "Username is required"
    if len(username) > 100:
        return None, "Username is too long (max. 100 characters)"
    if source not in SECRET_SOURCES:
        return None, "Invalid source"

    if source != "local":
        try:
            backend_id = int(form.get("backend_id") or 0)
        except ValueError:
            backend_id = 0
        backend = (backends or {}).get(backend_id)
        if not backend or backend["backend_type"] != source:
            return None, f"Please select a {SECRET_SOURCES[source]} backend"
        try:
            reference = clean_reference(source, form.get("reference"))
            passphrase_ref = (form.get("passphrase_reference") or "").strip() if secret_type == "ssh_key" else ""
            passphrase_ref = clean_reference(source, passphrase_ref) if passphrase_ref else None
        except SecretBackendError as e:
            return None, str(e)
        return {"name": name, "secret_type": secret_type, "username": username, "description": description,
                "source": source, "backend_id": backend_id, "reference": reference,
                "passphrase_reference": passphrase_ref, "value": None, "passphrase": None,
                "passphrase_changed": True}, None

    type_changed = existing is not None and existing["secret_type"] != secret_type
    was_external = existing is not None and (existing.get("source") or "local") != "local"
    if not value and (existing is None or type_changed or was_external):
        return None, "Please enter the private key" if secret_type == "ssh_key" else "Please enter the password"

    data = {"name": name, "secret_type": secret_type, "username": username, "description": description,
            "source": "local", "backend_id": None, "reference": None, "passphrase_reference": None,
            "value": value or None, "passphrase": None, "passphrase_changed": was_external}

    if secret_type == "ssh_key":
        if value:
            key_text, key_passphrase = value, passphrase or None
            data["passphrase"], data["passphrase_changed"] = key_passphrase, True
        else:
            key_text = encryption.decrypt(existing["encrypted_password"])
            if passphrase:
                key_passphrase = passphrase
                data["passphrase"], data["passphrase_changed"] = passphrase, True
            else:
                key_passphrase = encryption.decrypt(existing["encrypted_passphrase"]) if existing["encrypted_passphrase"] else None
        try:
            load_private_key(key_text, key_passphrase)
        except ValueError as e:
            return None, str(e)
    elif existing is not None and existing["secret_type"] == "ssh_key":
        data["passphrase_changed"] = True
    return data, None


@app.route("/secrets")
@login_required
def secrets():
    """Lists all secrets (without passwords)."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("dashboard"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:
        sql_query = """SELECT s.id, s.name, s.username, s.description, s.created_at, s.secret_type, s.source, b.name
                       FROM secrets s LEFT JOIN secret_backends b ON b.backend_id = s.backend_id
                       ORDER BY s.created_at DESC"""
        cur.execute(sql_query)
        all_secrets = cur.fetchall()
        
        secrets_list = []
        for row in all_secrets:
            secrets_list.append({
                'id': row[0],
                'name': row[1],
                'username': row[2],
                'description': row[3],
                'created_at': row[4],
                'secret_type': row[5],
                'source': row[6] or 'local',
                'backend_name': row[7]
            })
        
        return render_template("secrets.html", secrets=secrets_list)
        
    except Exception as e:
        logger.error(f"Error loading secrets: {e}")
        flash("Error loading secrets", "danger")
        return redirect(url_for("dashboard"))
    finally:
        cur.close()
        conn.close()


def secret_source_note(data, backends):
    """Returns ', from <backend>' for the audit log of an external secret."""

    if data["source"] == "local":
        return ""
    backend = backends.get(data["backend_id"])
    return f", from {backend['name'] if backend else data['source']} ({data['reference']})"


@app.route("/secrets/test_reference", methods=["POST"])
@login_required
@role_required("operator", json=True)
@limiter.limit("20 per minute")
def test_secret_reference():
    """Reads a reference from an external backend and tells only whether it worked and how long the value is."""

    try:
        backend_id = int(request.form.get("backend_id") or 0)
    except ValueError:
        backend_id = 0
    conn = get_db()
    cur = conn.cursor()
    try:
        backends = load_secret_backends(cur, backend_id) if backend_id else []
    finally:
        cur.close()
        conn.close()
    if not backends:
        return jsonify({"success": False, "message": "Please select a secret backend"})
    backend = backends[0]

    client = None
    try:
        reference = clean_reference(backend["backend_type"], request.form.get("reference"))
        client = backend_client(backend)
        value = client.fetch(reference)
    except SecretBackendError as e:
        audit("secret.test_reference", backend["name"], f"failed: {request.form.get('reference', '')[:200]}")
        return jsonify({"success": False, "message": str(e)})
    finally:
        if client:
            client.close()
    audit("secret.test_reference", backend["name"], reference)
    return jsonify({"success": True, "message": f"Read OK — the value has {len(value)} characters"})


@app.route("/secrets/create", methods=["GET", "POST"])
@login_required
@role_required("operator")
def create_secret():
    """Creates a secret."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets"))
    
    backends = secret_backend_map()
    if request.method == "POST":
        data, error = parse_secret_form(request.form, backends=backends)
        if error:
            flash(error, "danger")
            return render_template("create_secret.html", backends=list(backends.values()), form=request.form)
        name = data["name"]

        conn = get_db()
        cur = conn.cursor()

        try:
            cur.execute("""
                INSERT INTO secrets (name, secret_type, source, backend_id, reference, passphrase_reference, username,
                                     encrypted_password, encrypted_passphrase, description)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (name, data["secret_type"], data["source"], data["backend_id"], data["reference"],
                  data["passphrase_reference"], data["username"],
                  encryption.encrypt(data["value"]) if data["value"] else None,
                  encryption.encrypt(data["passphrase"]) if data["passphrase"] else None, data["description"]))
            conn.commit()

            logger.info(f"Secret '{sanitize_log(name)}' ({sanitize_log(data['secret_type'])}) created by {current_user.id}")
            audit("secret.create", name, SECRET_TYPES[data["secret_type"]] + secret_source_note(data, backends))
            flash(f"Secret '{name}' successfully created!", "success")
            return redirect(url_for("secrets"))

        except pymysql.IntegrityError:
            flash(f"A secret named '{name}' already exists", "danger")
            return redirect(url_for("create_secret"))
        except Exception as e:
            conn.rollback()
            logger.error(f"Error creating secret: {e}")
            flash("Error creating secret", "danger")
            return redirect(url_for("create_secret"))
        finally:
            cur.close()
            conn.close()

    return render_template("create_secret.html", backends=list(backends.values()), form={})


@app.route("/secrets/edit/<int:secret_id>", methods=["GET", "POST"])
@login_required
@role_required("operator")
def edit_secret(secret_id):
    """Updates a secret (password only if a new one is entered)."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:

        cur.execute("""
            SELECT id, name, username, description, secret_type, encrypted_password, encrypted_passphrase,
                   source, backend_id, reference, passphrase_reference
            FROM secrets WHERE id = %s
        """, (secret_id,))
        row = cur.fetchone()
        
        if not row:
            flash("Secret not found", "danger")
            return redirect(url_for("secrets"))
        
        secret = {
            'id': row[0],
            'name': row[1],
            'username': row[2],
            'description': row[3],
            'secret_type': row[4],
            'has_passphrase': bool(row[6]),
            'source': row[7] or 'local',
            'backend_id': row[8],
            'reference': row[9] or '',
            'passphrase_reference': row[10] or ''
        }
        stored = {"secret_type": row[4], "encrypted_password": row[5], "encrypted_passphrase": row[6],
                  "source": secret["source"]}
        backends = {b["backend_id"]: b for b in load_secret_backends(cur)}

        if request.method == "POST":
            data, error = parse_secret_form(request.form, stored, backends)
            if error:
                flash(error, "danger")
                return render_template("edit_secret.html", secret=secret, backends=list(backends.values()))
            name, new_password = data["name"], data["value"]

            try:
                fields = ["name = %s", "secret_type = %s", "username = %s", "description = %s", "source = %s",
                          "backend_id = %s", "reference = %s", "passphrase_reference = %s"]
                values = [name, data["secret_type"], data["username"], data["description"], data["source"],
                          data["backend_id"], data["reference"], data["passphrase_reference"]]
                if data["source"] != "local":
                    fields.append("encrypted_password = NULL")
                elif new_password:
                    fields.append("encrypted_password = %s")
                    values.append(encryption.encrypt(new_password))
                if data["passphrase_changed"]:
                    fields.append("encrypted_passphrase = %s")
                    values.append(encryption.encrypt(data["passphrase"]) if data["passphrase"] else None)
                cur.execute(f"UPDATE secrets SET {', '.join(fields)} WHERE id = %s", values + [secret_id])

                conn.commit()
                logger.info(f"Secret '{sanitize_log(name)}' (ID: {sanitize_log(secret_id)}) updated by {current_user.id}")
                audit("secret.update", name, f"{SECRET_TYPES[data['secret_type']]}" + secret_source_note(data, backends)
                      + (", value changed" if new_password else ""))
                flash(f"Secret '{name}' has been updated", "success")

                if name != secret['name']:
                    usages = find_secret_usages(cur, secret['name'])
                    if usages:
                        flash(f"The old name '{secret['name']}' is still used by: {', '.join(usages)}. "
                              f"These jobs will fail until they are updated to '{name}'.", "warning")

                return redirect(url_for("secrets"))
                
            except pymysql.IntegrityError:
                flash(f"A secret named '{name}' already exists", "danger")
            except Exception as e:
                conn.rollback()
                logger.error(f"Error updating secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
                flash("Error updating secret", "danger")
        
        return render_template("edit_secret.html", secret=secret, backends=list(backends.values()))
        
    except Exception as e:
        logger.error(f"Error loading secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
        flash("Error loading secret", "danger")
        return redirect(url_for("secrets"))
    finally:
        cur.close()
        conn.close()


@app.route("/secrets/delete/<int:secret_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete_secret(secret_id):
    """Deletes a secret."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:

        sql_select = "SELECT name FROM secrets WHERE id = %s"
        cur.execute(sql_select, (secret_id,))
        row = cur.fetchone()
        
        if not row:
            flash("Secret not found", "warning")
            return redirect(url_for("secrets"))
        
        secret_name = row[0]

        sql_delete = "DELETE FROM secrets WHERE id = %s"
        cur.execute(sql_delete, (secret_id,))
        conn.commit()
        
        logger.info(f"Secret '{sanitize_log(secret_name)}' (ID: {sanitize_log(secret_id)}) deleted by {current_user.id}")
        audit("secret.delete", secret_name)
        flash(f"Secret '{secret_name}' was deleted", "success")

        usages = find_secret_usages(cur, secret_name)
        if usages:
            flash(f"The deleted secret '{secret_name}' is still used by: {', '.join(usages)}. "
                  f"These jobs will fail until another secret is selected.", "warning")
        
    except Exception as e:
        conn.rollback()
        logger.error(f"Error deleting secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
        flash("Error deleting the secret", "danger")
    finally:
        cur.close()
        conn.close()
    
    return redirect(url_for("secrets"))


# --------------------
#   Backup
# --------------------


def ensure_backup_dir():
    """Creates the backup folder and restricts it to the NetPAC user."""

    try:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
        for path in glob.glob(os.path.join(BACKUP_DIR, "*.sql")):
            os.chmod(path, 0o600)
    except OSError as e:
        logger.error(f"Could not restrict permissions of {BACKUP_DIR}: {e}")


def open_private(path):
    """Opens a file for writing that only the owner can read (0600)."""

    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w")


ensure_backup_dir()


def run_backup_background(backup_type, filename, output_path, tables):
    """Creates a database backup with mysqldump."""

    mysqldump = shutil.which("mysqldump") or "/usr/bin/mysqldump"

    env = tool_env()

    try:
        with open_private(output_path) as f:
            result = subprocess.run(
                [mysqldump, f"--defaults-extra-file={DB_CNF_FILE}", "--single-transaction", "--routines", db_database] + tables,
                stdout=f,
                stderr=subprocess.PIPE,
                text=True,
                timeout=300,
                env=env
            )

        if result.returncode == 0:
            logger.info(f"Backup completed: {filename} ({backup_type})")
        else:
            if os.path.exists(output_path):
                os.remove(output_path)
            logger.error(f"Backup failed: {result.stderr}")

    except subprocess.TimeoutExpired:
        if os.path.exists(output_path):
            os.remove(output_path)
        logger.error(f"Backup timed out: {filename}")
    except Exception as e:
        if os.path.exists(output_path):
            os.remove(output_path)
        logger.error(f"Backup error: {e}")


@app.route("/settings/backup", methods=["POST"])
@login_required
@role_required("admin", tab="backup")
def create_backup():
    """Starts a hosts or full backup (admin only)."""

    backup_type = request.form.get("backup_type", "").strip()

    if backup_type not in ("hosts", "full"):
        flash("Invalid backup type", "danger")
        return redirect(url_for("settings", tab="backup"))

    ensure_backup_dir()

    if not os.path.exists(DB_CNF_FILE):
        flash("Database credentials file not found. Backup cannot be created.", "danger")
        logger.error(f"Backup failed: {DB_CNF_FILE} does not exist")
        return redirect(url_for("settings", tab="backup"))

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

    return redirect(url_for("settings", tab="backup"))


@app.route("/settings/backup/download/<filename>")
@login_required
@role_required("admin", tab="backup")
def download_backup(filename):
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


@app.route("/settings/backup/delete", methods=["POST"])
@login_required
@role_required("admin", tab="backup")
def delete_backup():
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

    return redirect(url_for("settings", tab="backup"))


@app.route("/settings/backup/restore", methods=["POST"])
@login_required
@role_required("admin", tab="backup")
def restore_backup():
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
        return redirect(url_for("settings", tab="backup"))

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT password, totp_secret, totp_confirmed, method FROM user WHERE name = %s", (current_user.id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        flash("User not found", "danger")
        return redirect(url_for("settings", tab="backup"))

    stored_hash, totp_secret, totp_confirmed, method = row

    if method != 'local':
        flash("Restore requires local admin authentication with password + TOTP", "danger")
        return redirect(url_for("settings", tab="backup"))

    if not bcrypt.check_password_hash(stored_hash, password):
        logger.warning(f"Failed restore attempt by {current_user.id}: wrong password")
        audit("backup.restore_failed", safe_filename, "wrong password")
        flash("Incorrect password", "danger")
        return redirect(url_for("settings", tab="backup"))

    totp_secret, _ = decrypt_totp_secret(totp_secret)
    if not totp_secret or not totp_confirmed:
        flash("TOTP is not set up or not confirmed for this account — cannot verify restore", "danger")
        return redirect(url_for("settings", tab="backup"))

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
        return redirect(url_for("settings", tab="backup"))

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
            return redirect(url_for("settings", tab="backup"))

        logger.info(f"Safety backup created before restore: {safety_filename}")

    except Exception as e:
        logger.error(f"Safety backup error: {e}")
        flash(f"Safety backup error: {str(e)} — restore aborted", "danger")
        return redirect(url_for("settings", tab="backup"))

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
        return redirect(url_for("settings", tab="backup"))

    logger.error(f"Restore from {safe_filename} failed: {error} — rolling back to {safety_filename}")

    rollback_ok, rollback_error = import_sql(safety_path)

    if rollback_ok:
        logger.info(f"Rollback to safety backup {safety_filename} completed")
        flash(f"Restore failed: {error}. The previous state was restored automatically from '{safety_filename}'.", "danger")
    else:
        logger.critical(f"Rollback to safety backup {safety_filename} FAILED: {rollback_error}")
        flash(f"Restore failed: {error}. Automatic rollback also failed: {rollback_error}. "
              f"Restore '{safety_filename}' manually via SSH.", "danger")

    return redirect(url_for("settings", tab="backup"))


# --------------------
#   Metrics (Prometheus)
# --------------------
_metrics_cache = {"at": 0.0, "text": None}

MONITORING_DIR = os.path.join(os.path.dirname(BASE_DIR), "monitoring")
MONITORING_FILES = {"dashboard": ("grafana", "netpac-dashboard.json"),
                    "alerts": ("prometheus", "netpac-alerts.yml")}


def newest_backup_time():
    """Returns the modification time of the newest backup file, or None."""

    try:
        times = [entry.stat().st_mtime for entry in os.scandir(BACKUP_DIR) if entry.name.endswith(".sql")]
    except OSError:
        return None
    return max(times) if times else None


def collect_metrics():
    """Returns [(name, labels, value)] for /metrics, read from the database and a few files."""

    samples = [("netpac_build_info", {"version": APP_VERSION}, 1)]
    try:
        conn = get_db()
    except Exception as e:
        logger.error(f"Metrics: database not reachable: {e}")
        return samples + [("netpac_database_up", {}, 0)]
    samples.append(("netpac_database_up", {}, 1))

    cur = conn.cursor()
    try:
        cur.execute("SELECT metric, labels, value FROM metric_counters")
        archived = {(metric, labels): value for metric, labels, value in cur.fetchall()}

        cur.execute(f"""SELECT job_type, status, COUNT(*), COALESCE(SUM(duration), 0) FROM history_jobs
                        WHERE status IN ({', '.join(['%s'] * len(FINAL_STATUSES))}) GROUP BY job_type, status""",
                    FINAL_STATUSES)
        live = {}
        for job_type, status, count, duration in cur.fetchall():
            key = (job_type or "python", status)
            old_count, old_duration = live.get(key, (0, 0))
            live[key] = (old_count + count, old_duration + float(duration))
        for job_type in JOB_TYPES:
            total_duration = archived.get(("job_duration_seconds", labels_key({"type": job_type})), 0)
            for status in FINAL_STATUSES:
                count, duration = live.get((job_type, status), (0, 0))
                total_duration += duration
                samples.append(("netpac_jobs_total", {"type": job_type, "status": status},
                                count + archived.get(("jobs", labels_key({"status": status, "type": job_type})), 0)))
            samples.append(("netpac_job_duration_seconds_total", {"type": job_type}, total_duration))

        cur.execute("SELECT status, COUNT(*) FROM history_jobs WHERE status IN ('planned', 'running') GROUP BY status")
        active = dict(cur.fetchall())
        samples.append(("netpac_jobs", {"state": "queued"}, active.get("planned", 0)))
        samples.append(("netpac_jobs", {"state": "running"}, active.get("running", 0)))
        cur.execute("SELECT TIMESTAMPDIFF(SECOND, MIN(started_at), NOW()) FROM history_jobs WHERE status = 'planned'")
        samples.append(("netpac_queue_oldest_job_age_seconds", {}, max(cur.fetchone()[0] or 0, 0)))

        for service in ("scheduler", "executor"):
            age = heartbeat_age(cur, service)
            samples.append(("netpac_service_up", {"service": service},
                            int(age is not None and age <= HEARTBEAT_MAX_AGE)))
            if age is not None:
                samples.append(("netpac_service_heartbeat_age_seconds", {"service": service}, max(age, 0)))

        cur.execute("SELECT is_active, COUNT(*) FROM schedule_jobs GROUP BY is_active")
        schedules = dict(cur.fetchall())
        samples.append(("netpac_schedules", {"state": "active"}, schedules.get(1, 0)))
        samples.append(("netpac_schedules", {"state": "inactive"}, schedules.get(0, 0)))

        cur.execute("""SELECT SUM(is_active = 1 AND netbox_missing = 0), SUM(is_active = 0 AND netbox_missing = 0),
                              SUM(netbox_missing = 1) FROM hosts""")
        active_hosts, inactive_hosts, missing_hosts = cur.fetchone()
        samples.append(("netpac_hosts", {"state": "active"}, active_hosts or 0))
        samples.append(("netpac_hosts", {"state": "inactive"}, inactive_hosts or 0))
        samples.append(("netpac_hosts", {"state": "missing_in_netbox"}, missing_hosts or 0))
        cur.execute("SELECT COUNT(*) FROM host_groups")
        samples.append(("netpac_groups", {}, cur.fetchone()[0]))

        cur.execute("SELECT source, COUNT(*) FROM secrets GROUP BY source")
        by_source = dict(cur.fetchall())
        for source in SECRET_SOURCES:
            samples.append(("netpac_secrets", {"source": source}, by_source.get(source, 0)))

        cur.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'login.failed'")
        samples.append(("netpac_login_failures_total", {},
                        cur.fetchone()[0] + archived.get(("login_failures", labels_key({})), 0)))

        cur.execute("SELECT url, UNIX_TIMESTAMP(last_sync_at), last_sync_result FROM netbox_settings WHERE id = 1")
        row = cur.fetchone()
        if row and row[0] and row[1]:
            samples.append(("netpac_netbox_last_sync_timestamp_seconds", {}, row[1]))
            samples.append(("netpac_netbox_last_sync_success", {}, int(not (row[2] or "").startswith("Failed"))))

        cur.execute("SELECT username, name, UNIX_TIMESTAMP(expires_at) FROM api_tokens")
        for username, name, expires in cur.fetchall():
            samples.append(("netpac_api_token_expiry_timestamp_seconds", {"user": username, "name": name}, expires))
    except Exception as e:
        logger.error(f"Metrics collection failed: {e}")
    finally:
        cur.close()
        conn.close()

    expiry = get_ssl_info().get("not_valid_after")
    if expiry:
        samples.append(("netpac_tls_certificate_expiry_timestamp_seconds", {},
                        (expiry if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)).timestamp()))
    backup_time = newest_backup_time()
    if backup_time:
        samples.append(("netpac_last_backup_timestamp_seconds", {}, backup_time))
    return samples


@app.route("/metrics")
@limiter.limit("60 per minute")
def metrics():
    """Prometheus metrics; needs the metrics token as Bearer token and is off until an admin turns it on."""

    try:
        enabled = get_app_setting(METRICS_ENABLED_SETTING) == "1"
        token_hash = get_app_setting(METRICS_TOKEN_SETTING)
    except Exception as e:
        logger.error(f"Metrics settings can't be read: {e}")
        return make_response("NetPAC database not reachable\n", 503, {"Content-Type": "text/plain; charset=utf-8"})
    if not enabled:
        abort(404)
    if not metrics_token_valid(request.headers.get("Authorization"), token_hash):
        logger.warning(f"Metrics request with missing or wrong token from {get_real_ip()}")
        return make_response("Unauthorized\n", 401, {"WWW-Authenticate": 'Bearer realm="netpac-metrics"',
                                                     "Content-Type": "text/plain; charset=utf-8"})

    now = time.time()
    if _metrics_cache["text"] is None or now - _metrics_cache["at"] >= METRICS_CACHE_SECONDS:
        _metrics_cache["text"] = render_metrics(collect_metrics())
        _metrics_cache["at"] = now
    return make_response(_metrics_cache["text"], 200, {"Content-Type": "text/plain; version=0.0.4; charset=utf-8",
                                                       "Cache-Control": "no-store"})


@app.route("/settings/metrics", methods=["POST"])
@login_required
@role_required("admin", tab="metrics")
def save_metrics_settings():
    """Turns the metrics endpoint on or off (admin only)."""

    enabled = bool(request.form.get("metrics_enabled"))
    try:
        set_app_setting(METRICS_ENABLED_SETTING, "1" if enabled else "0")
        audit("settings.metrics", details="enabled" if enabled else "disabled")
        flash("Metrics endpoint " + ("enabled" if enabled else "disabled"), "success")
    except Exception as e:
        logger.error(f"Error saving metrics settings: {e}")
        flash("Error saving the metrics settings", "danger")
    return redirect(url_for("settings", tab="metrics"))


@app.route("/settings/metrics/token", methods=["POST"])
@login_required
@role_required("admin", tab="metrics")
def create_metrics_token():
    """Creates a new metrics token; the old one stops working (admin only)."""

    token, token_hash = new_metrics_token()
    try:
        set_app_setting(METRICS_TOKEN_SETTING, token_hash)
        session["new_metrics_token"] = token
        audit("settings.metrics_token", details="new token created")
        flash("New metrics token created — copy it now, it is shown only once", "success")
    except Exception as e:
        logger.error(f"Error creating metrics token: {e}")
        flash("Error creating the metrics token", "danger")
    return redirect(url_for("settings", tab="metrics"))


@app.route("/settings/metrics/download/<kind>")
@login_required
@role_required("admin", tab="metrics")
def download_monitoring_file(kind):
    """Downloads the Grafana dashboard or the Prometheus alert rules (admin only)."""

    if kind not in MONITORING_FILES:
        abort(404)
    folder, filename = MONITORING_FILES[kind]
    return send_from_directory(os.path.join(MONITORING_DIR, folder), filename, as_attachment=True)


# ---------------------
#   Health
# ---------------------
@app.route("/health")
@login_required
@role_required("admin")
def health():
    """System health page (database, scheduler, venv, collections)."""

    checks = {}
    
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT 1")
        number = cur.fetchone()[0]
        if number == 1:
            status = 'ok'
        else:
            status = 'not ok'

        cur.execute("SELECT VERSION()")
        mysql_version = cur.fetchone()[0]

        cur.close()
        conn.close()

        checks['mariadb'] = {
            'status': status,
            'version': mysql_version
        }

    except Exception as e:
        checks['mariadb'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT ROUND(SUM(data_length + index_length) / 1024 / 1024, 2) FROM information_schema.tables WHERE table_schema = %s", (db_database,))
        row = cur.fetchone()
        cur.close()
        conn.close()
        checks['sql-size'] = {'status': 'ok', 'message': f"{row[0]} MB"}
    except Exception as e:
        checks['sql-size'] = {'status': 'error', 'message': str(e)}

    try:
        python_path = shutil.which("python3")

        if python_path:
            result = subprocess.run(
                [python_path, '--version'],
                capture_output=True, text=True
            )
            version = (result.stdout or result.stderr).strip()
            checks['python'] = {
                'status': 'ok',
                'version': version
            }
        else:
            checks['python'] = {
                'status': 'error',
                'message': 'python3 not found in PATH'
            }

    except Exception as e:
        checks['python'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()

        scheduler_age = heartbeat_age(cur, "scheduler")
        scheduler_running = scheduler_age is not None and scheduler_age <= HEARTBEAT_MAX_AGE

        cur.execute("SELECT COUNT(*) FROM schedule_jobs WHERE is_active = 1")
        schedule_jobs = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM apscheduler_jobs")
        apscheduler_jobs = cur.fetchone()[0]

        active_jobs = f"Active jobs in 'schedule_jobs' table: {schedule_jobs} | Active jobs in 'apscheduler_jobs' table: {apscheduler_jobs}"

        cur.close()
        conn.close()

        checks['scheduler'] = {
            'status': 'ok' if scheduler_running else 'error',
            'jobs': active_jobs,
            'message': f"{service_down_message('scheduler', scheduler_age)} | {active_jobs}"
        }
    except Exception as e:
        checks['scheduler'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()
        executor_age = heartbeat_age(cur, "executor")
        executor_running = executor_age is not None and executor_age <= HEARTBEAT_MAX_AGE
        cur.execute("SELECT status, COUNT(*) FROM history_jobs WHERE status IN ('running', 'planned') GROUP BY status")
        counts = dict(cur.fetchall())
        cur.close()
        conn.close()

        queue_info = f"Running: {counts.get('running', 0)} of max. {MAX_PARALLEL_JOBS} | Queued: {counts.get('planned', 0)}"
        checks['executor'] = {
            'status': 'ok' if executor_running else 'error',
            'message': queue_info if executor_running else f"{service_down_message('executor', executor_age)}, no jobs are started | {queue_info}"
        }
    except Exception as e:
        checks['executor'] = {'status': 'error', 'message': str(e)}

    for key, folder, extensions in (('scripts_dir', SCRIPTS_DIR, ('.py',)), ('playbooks_dir', PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)):
        if not os.path.isdir(folder):
            checks[key] = {'status': 'error', 'message': f"{folder} does not exist — run maintenance/setup.sh again"}
        elif not os.access(folder, os.W_OK | os.X_OK):
            checks[key] = {'status': 'error', 'message': f"{folder} is not writable for the NetPAC user"}
        else:
            count = len([f for f in list_repo_files(folder, extensions) if not f.startswith("git/")])
            checks[key] = {'status': 'ok', 'message': f"{folder} · {count} {'file' if count == 1 else 'files'}"}

    if not os.path.isdir(DATA_DIR):
        checks['data_dir'] = {'status': 'error', 'message': f"{DATA_DIR} does not exist — run netpac update or maintenance/setup.sh again"}
    elif not os.access(DATA_DIR, os.W_OK | os.X_OK):
        checks['data_dir'] = {'status': 'error', 'message': f"{DATA_DIR} is not writable for the NetPAC user"}
    else:
        checks['data_dir'] = {'status': 'ok', 'message': f"{DATA_DIR} · data that scripts keep between runs (NETPAC_DATA_DIR)"}

    git_config = load_git_config()
    if not git_config.get("repo_url"):
        checks['git'] = {'status': 'ok', 'message': "No repository configured"}
    elif not os.path.isdir(os.path.join(GIT_DIR, ".git")):
        checks['git'] = {'status': 'error', 'message': f"{git_config['repo_url']} is configured but not synced yet"}
    else:
        marker = os.path.join(GIT_DIR, ".git", "FETCH_HEAD")
        if not os.path.exists(marker):
            marker = os.path.join(GIT_DIR, ".git", "HEAD")
        synced = datetime.fromtimestamp(os.path.getmtime(marker)).strftime('%Y-%m-%d %H:%M')
        checks['git'] = {'status': 'ok', 'message': f"{git_config['repo_url']} @ {git_config.get('branch', 'main')} · last sync {synced}"}

    try:
        ansible = shutil.which("ansible-playbook")
        if not ansible:
            checks['ansible'] = {'status': 'error', 'message': 'ansible-playbook not found in PATH'}
        else:
            result = subprocess.run([ansible, '--version'], capture_output=True, text=True, timeout=15, env=tool_env())
            first_line = (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ""
            checks['ansible'] = {
                'status': 'ok' if result.returncode == 0 else 'error',
                'version': first_line.replace("ansible-playbook", "ansible-core").replace("[core ", "").rstrip("]") or "unknown version"
            }
    except Exception as e:
        checks['ansible'] = {'status': 'error', 'message': str(e)}

    try:
        checks['encryption'] = {
            'status': 'ok' if encryption.is_available() else 'error'
        }
    except Exception as e:
        checks['encryption'] = {'status': 'error', 'message': str(e)}

    try:
        venv_python = os.path.join(VENV_DIR, 'bin', 'python3')
        venv_pip = os.path.join(VENV_DIR, 'bin', 'pip')
        
        if os.path.exists(venv_python) and os.path.exists(venv_pip):
            result = subprocess.run(
                [venv_pip, 'list', '--format=json'],
                capture_output=True, text=True
            )
            pkg_count = len(json.loads(result.stdout)) if result.returncode == 0 else 0
            checks['venv'] = {
                'status': 'ok',
                'packages': pkg_count
            }
        else:
            checks['venv'] = {
                'status': 'error',
                'message': 'Virtual environment not found'
            }
    except Exception as e:
        checks['venv'] = {'status': 'error', 'message': str(e)}

    try:
        env = tool_env()
        result = subprocess.run(
            [ANSIBLE_GALAXY, 'collection', 'list', '--format', 'json'],
            capture_output=True, text=True, env=env
        )
        if result.returncode == 0:
            raw = json.loads(result.stdout)
            count = sum(len(cols) for cols in raw.values())
            checks['ansible_galaxy'] = {
                'status': 'ok',
                'collections': count
            }
        else:
            checks['ansible_galaxy'] = {
                'status': 'error',
                'message': result.stderr.strip()
            }
    except Exception as e:
        checks['ansible_galaxy'] = {'status': 'error', 'message': str(e)}

    order = ['mariadb', 'sql-size', 'encryption', 'scheduler', 'executor', 'python', 'venv', 'ansible', 'ansible_galaxy',
             'scripts_dir', 'playbooks_dir', 'data_dir', 'git']
    checks = {key: checks[key] for key in order if key in checks}

    overall = 'ok' if all(c['status'] == 'ok' for c in checks.values()) else 'error'
    
    return render_template("health.html", checks=checks, overall=overall)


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

    if request.endpoint in (None, 'static', 'favicon', 'apple_touch_icon', 'history_job_status', 'raw_playbook_graph'):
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
            ).format(job_id, script_name, JOB_TIMEOUT_SECONDS // 3600, url_for("history_detail", job_id=job_id)),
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
