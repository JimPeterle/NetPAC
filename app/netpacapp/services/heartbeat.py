"""Heartbeats of the background services (health page, metrics)."""

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger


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


def heartbeat_age(cur, service):
    """Returns the seconds since the last heartbeat of a service, or None if it never reported."""

    cur.execute("SELECT TIMESTAMPDIFF(SECOND, last_seen, NOW()) FROM service_heartbeat WHERE service = %s", (service,))
    row = cur.fetchone()
    return row[0] if row else None
