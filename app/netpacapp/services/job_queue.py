"""The job queue: queued jobs, their run parameters and their target hosts."""

import json

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db


def encode_payload(data):
    """Serializes the run parameters of a queued job (encrypted when a key is configured)."""

    text = json.dumps(data)
    return encryption.encrypt(text) if encryption.is_available() else text


def decode_payload(raw):
    """Reads the run parameters stored by encode_payload()."""

    if not raw:
        return {}
    return json.loads(raw if raw.startswith("{") else encryption.decrypt(raw))


def insert_job(cur, script_name, user_id, target, variables, credential, job_type, payload, dry_run=False):
    """Inserts a queued job with the given cursor (for callers with their own transaction); returns the job id."""

    cur.execute("""
        INSERT INTO history_jobs
        (script_name, user_id, target, variables, status, started_at, credential, job_type, ansible_dry_run, run_payload)
        VALUES (%s, %s, %s, %s, 'planned', NOW(), %s, %s, %s, %s)
    """, (script_name, user_id, target, variables, credential, job_type, bool(dry_run), encode_payload(payload)))
    return cur.lastrowid


def enqueue_job(script_name, user_id, target, variables, credential, job_type, payload, dry_run=False):
    """Adds a job to the queue (status 'planned'); the executor service starts it. Returns the job id."""

    conn = get_db()
    cur = conn.cursor()
    try:
        job_id = insert_job(cur, script_name, user_id, target, variables, credential, job_type, payload, dry_run)
        conn.commit()
        return job_id
    finally:
        cur.close()
        conn.close()


def read_job_output(cur, job_id, offset=0):
    """Returns status and output of a job from a character offset on, or None if the job doesn't exist."""

    cur.execute("""
        SELECT status, CHAR_LENGTH(COALESCE(output, '')), finished_at, duration
        FROM history_jobs WHERE job_id = %s
    """, (job_id,))
    row = cur.fetchone()
    if not row:
        return None
    if offset > row[1]:
        offset = 0
    cur.execute("SELECT SUBSTRING(COALESCE(output, ''), %s) FROM history_jobs WHERE job_id = %s", (offset + 1, job_id))
    output_row = cur.fetchone()
    output = output_row[0] if output_row else ""
    return {"status": row[0], "output": output, "offset": offset, "length": offset + len(output),
            "finished": row[2] is not None, "duration": row[3]}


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
