"""The netpac-executor service: starts queued jobs, stops cancelled ones, cleans up stale ones."""

import json
import threading
import time

from netpacapp.services.queue_rules import jobs_conflict
from netpacapp.services.update_jobs import run_update_job

from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, sanitize_log
from netpacapp.services.git_jobs import run_git_sync_job
from netpacapp.services.heartbeat import HEARTBEAT_SECONDS, record_heartbeat
from netpacapp.services.job_queue import decode_payload, fail_queued_job, resolve_job_hosts
from netpacapp.services.job_runner import (EXECUTOR_JOBS, EXECUTOR_JOBS_LOCK, EXECUTOR_STOPPING, JOB_INTERRUPTED_NOTE,
                                           execute_playbook_background, execute_script_background, stop_process_group)
from netpacapp.services.notifications import notify_job_finished
from netpacapp.services.workflows import advance_workflows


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


MAX_PARALLEL_JOBS = 5

EXECUTOR_POLL_SECONDS = 1

EXECUTOR_LOCK = "netpac_executor_claim"


def claim_next_jobs():
    """Starts queued jobs in order, up to MAX_PARALLEL_JOBS; a job waits while one of its hosts is busy or reserved."""

    started, failed = [], []
    try:
        claim_waiting_jobs(started, failed)
    finally:
        # Also after an error: jobs claimed before it are already marked as running
        for job_id in started:
            try:
                start_claimed_job(job_id)
            except Exception as e:
                # no longer owned, so reap_stale_jobs() marks it as failed
                exec_logger.error(f"Job {job_id} could not be started: {e}")
                with EXECUTOR_JOBS_LOCK:
                    EXECUTOR_JOBS.pop(job_id, None)
        for job_id in failed:
            notify_job_finished(job_id)


def claim_waiting_jobs(started, failed):
    """Marks the jobs that can run now as running; adds their ids to 'started' and those without a valid target to 'failed'."""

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
    if job_type == "git":
        target_fn = run_git_sync_job
        args = (job_id, payload.get("repo"))
    elif job_type == "system":
        target_fn = run_update_job
        args = (job_id, payload.get("task"))
    elif job_type == "ansible":
        target_fn = execute_playbook_background
        args = (job_id, script_name, target, payload.get("extra_vars", ""), *secret_args, bool(dry_run), payload.get("forks"),
                payload.get("workflow_vars"), payload.get("untrusted_vars"))
    else:
        target_fn = execute_script_background
        args = (job_id, script_name, target, payload.get("variables", "{}"), payload.get("use_venv", False), *secret_args,
                payload.get("env"), payload.get("workflow_vars"))

    threading.Thread(target=run_owned_job, args=(job_id, target_fn, args), daemon=True).start()
    exec_logger.info(f"Job #{job_id} ({sanitize_log(script_name)}) started by the executor")


EXECUTOR_REAP_SECONDS = 10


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
            advance_workflows()
            claim_next_jobs()
        except Exception as e:
            exec_logger.error(f"Executor loop error: {e}")
        time.sleep(EXECUTOR_POLL_SECONDS)
