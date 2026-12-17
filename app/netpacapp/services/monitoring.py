"""Values for the Prometheus metrics endpoint and the TLS certificate info."""

import os
from datetime import timezone

from netpacapp.services.metrics import FINAL_STATUSES, JOB_TYPES, labels_key
from netpacapp.services.secret_backends import SECRET_SOURCES

from netpacapp.core.config import APP_VERSION, BACKUP_DIR, SSL_CERT_DIR
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger
from netpacapp.services.heartbeat import HEARTBEAT_MAX_AGE, heartbeat_age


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
