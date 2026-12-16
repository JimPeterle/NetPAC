"""Prometheus metrics: definitions and the text format. The values are collected from the database in netpac.py.

Counters never go down: jobs and audit entries deleted by the retention cleanup are added to
archived counts first (table metric_counters), so rate() and increase() stay correct.
"""

import hashlib
import hmac
import json
import math
import secrets


METRICS_TOKEN_PREFIX = "npmet-"
METRICS_ENABLED_SETTING = "metrics_enabled"
METRICS_TOKEN_SETTING = "metrics_token_hash"
METRICS_CACHE_SECONDS = 10

JOB_TYPES = ("python", "ansible")
FINAL_STATUSES = ("completed", "failed", "timeout", "cancelled")

# name: (type, help)
METRICS = {
    "netpac_build_info": ("gauge", "NetPAC version (always 1)"),
    "netpac_database_up": ("gauge", "1 if NetPAC can reach its database"),
    "netpac_jobs_total": ("counter", "Finished jobs by type and status"),
    "netpac_job_duration_seconds_total": ("counter", "Summed run time of finished jobs by type"),
    "netpac_jobs": ("gauge", "Jobs waiting in the queue (queued) or running now"),
    "netpac_queue_oldest_job_age_seconds": ("gauge", "Age of the oldest queued job; 0 if the queue is empty"),
    "netpac_service_up": ("gauge", "1 if the service reported within the last 90 seconds"),
    "netpac_service_heartbeat_age_seconds": ("gauge", "Seconds since the service last reported"),
    "netpac_schedules": ("gauge", "Schedules by state"),
    "netpac_hosts": ("gauge", "Hosts by state"),
    "netpac_groups": ("gauge", "Host groups"),
    "netpac_secrets": ("gauge", "Secrets by source"),
    "netpac_login_failures_total": ("counter", "Failed logins"),
    "netpac_netbox_last_sync_timestamp_seconds": ("gauge", "Time of the last NetBox sync"),
    "netpac_netbox_last_sync_success": ("gauge", "1 if the last NetBox sync worked"),
    "netpac_tls_certificate_expiry_timestamp_seconds": ("gauge", "Expiry of the TLS certificate of the web interface"),
    "netpac_api_token_expiry_timestamp_seconds": ("gauge", "Expiry of each API token"),
    "netpac_last_backup_timestamp_seconds": ("gauge", "Time of the newest database backup file"),
}


def new_metrics_token():
    """Returns (token, hash); only the hash is stored."""

    token = METRICS_TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_metrics_token(token)


def hash_metrics_token(token):
    """Returns the SHA-256 hash of a metrics token."""

    return hashlib.sha256(token.encode()).hexdigest()


def metrics_token_valid(header, stored_hash):
    """Checks an 'Authorization: Bearer …' header against the stored hash."""

    if not stored_hash or not header:
        return False
    scheme, _, token = header.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token.startswith(METRICS_TOKEN_PREFIX):
        return False
    return hmac.compare_digest(hash_metrics_token(token), stored_hash)


def labels_key(labels):
    """Returns the key under which archived counts are stored for these labels."""

    return json.dumps(labels or {}, sort_keys=True)


def escape_label(value):
    """Escapes a label value for the Prometheus text format."""

    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def format_value(value):
    """Formats a number like Prometheus expects it."""

    value = float(value)
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    return str(int(value)) if value.is_integer() and abs(value) < 2 ** 53 else repr(value)


def render(samples):
    """Returns the Prometheus text format for [(name, labels, value)], grouped by metric in definition order."""

    by_name = {}
    for name, labels, value in samples:
        if name not in METRICS:
            raise ValueError(f"Unknown metric {name}")
        by_name.setdefault(name, []).append((labels or {}, value))

    lines = []
    for name, (metric_type, help_text) in METRICS.items():
        if name not in by_name:
            continue
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {metric_type}")
        for labels, value in by_name[name]:
            label_text = ",".join(f'{key}="{escape_label(val)}"' for key, val in sorted(labels.items()))
            lines.append(f"{name}{{{label_text}}} {format_value(value)}" if label_text else f"{name} {format_value(value)}")
    return "\n".join(lines) + "\n"
