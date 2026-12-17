"""Helpers for forms used by several areas: secret choices and the playbook target."""

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.services.job_secrets import SECRET_TYPES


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


def parse_playbook_target(form):
    """Returns (target, error); localhost must be chosen explicitly."""

    if form.get("run_local") == "on":
        return "localhost", None
    target = form.get("target", "").strip()
    if not target:
        return None, "Please enter a target or choose 'Run on the NetPAC server (localhost)'"
    return target, None
