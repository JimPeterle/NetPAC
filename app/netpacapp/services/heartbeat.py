"""Heartbeats of the background services (health page, metrics)."""

from netpacapp.core.config import IN_DOCKER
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


def service_hint(service):
    """Returns the command to restart a NetPAC service, matching the deployment (systemd or Docker)."""

    if IN_DOCKER:
        return f"docker compose restart {service}"
    return f"sudo systemctl restart netpac-{service}"

def service_down_message(service, age):
    """Describes a missing heartbeat for the health page."""

    state = "has never reported" if age is None else f"last reported {age} s ago"
    return f"The {service} {state} — check it: {service_hint(service)}"
