"""Daily cleanup of job history and audit log (retention), keeping metric counters."""

from netpacapp.services.metrics import labels_key
from netpacapp.services.retention import HISTORY_RETENTION_SETTING, stored_retention_days

from netpacapp.core.audit import AUDIT_RETENTION_DAYS
from netpacapp.core.db import get_app_setting, get_db
from netpacapp.core.logs import scheduler_logger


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


HISTORY_CLEANUP_BATCH = 1000


def get_history_retention_days():
    """Returns how many days finished jobs are kept; 0 means forever."""

    return stored_retention_days(get_app_setting(HISTORY_RETENTION_SETTING))


def cleanup_workflow_runs(retention_days):
    """Deletes finished workflow runs older than the retention of the job history."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM workflow_runs WHERE status <> 'running' "
                    "AND COALESCE(finished_at, started_at) < DATE_SUB(NOW(), INTERVAL %s DAY)", (retention_days,))
        conn.commit()
        if cur.rowcount:
            scheduler_logger.info(f"Workflow cleanup: {cur.rowcount} runs older than {retention_days} days deleted")
    except Exception as e:
        conn.rollback()
        scheduler_logger.error(f"Workflow cleanup failed: {e}")
    finally:
        cur.close()
        conn.close()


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

    cleanup_workflow_runs(retention_days)
    if deleted:
        scheduler_logger.info(f"Job history cleanup: {deleted} jobs older than {retention_days} days deleted")
    return deleted
