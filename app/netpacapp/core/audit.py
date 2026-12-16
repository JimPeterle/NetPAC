"""Audit log: who changed or started what. Writing never raises, so it can't break the action itself."""

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger

AUDIT_RETENTION_DAYS = 365


def write_audit(action, target=None, details=None, user=None, ip=None):
    """Writes an entry to the audit log; the web interface adds user and IP of the request (netpac.audit)."""

    try:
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


def audit(action, target=None, details=None, user=None):
    """Writes an audit entry outside a web request (executor, scheduler)."""

    write_audit(action, target, details, user)
