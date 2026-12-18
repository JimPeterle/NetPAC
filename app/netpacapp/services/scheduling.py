"""Schedules: APScheduler with its job store in the database, used by the web interface (paused)
and run by the netpac-scheduler service."""

import json
import urllib.parse

from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.background import BackgroundScheduler
from netpacapp.core.redaction import history_variables
from netpacapp.core.roles import PROTECTED_ADMIN, role_at_least
from netpacapp.core.validation import forks_info

from netpacapp.core.audit import audit
from netpacapp.core.config import db_database, db_ip, db_port, db_pw, db_user
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, sanitize_log, scheduler_logger
from netpacapp.services.job_queue import enqueue_job
from netpacapp.services.templates import build_template_job
from netpacapp.services.workflows import start_workflow, workflow_is_running


jobstore_url = (f"mysql+pymysql://{urllib.parse.quote_plus(db_user or '')}:{urllib.parse.quote_plus(db_pw or '')}"
                f"@{db_ip}:{db_port}/{db_database}")

jobstores = {'default': SQLAlchemyJobStore(url=jobstore_url)}

scheduler = BackgroundScheduler(jobstores=jobstores)


def start_scheduler_paused():
    """Starts APScheduler paused: the web interface only adds and removes schedules, netpac-scheduler runs them.

    Called after the database migrations, so the job store table exists in NetPAC's own format.
    """

    scheduler.start(paused=True)
    scheduler_logger.info("Scheduler initialized in paused mode — job execution handled by netpac-scheduler")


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
    """Queues a scheduled script or playbook or starts a workflow (called by the scheduler); the executor runs it."""

    conn = get_db()
    cur = conn.cursor()
    vars_dict = json.loads(variables) if variables else {}
    
    try:
        cur.execute("SELECT GET_LOCK(%s, 0)", (f"job_{script_name}",))
        lock = cur.fetchone()[0]
        
        if lock != 1:
            return

        cur.execute("SELECT is_active, user_id, template_id, workflow_id FROM schedule_jobs WHERE job_id = %s", (job_id,))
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

        if active_row[3]:
            trigger_scheduled_workflow(cur, job_id, active_row[3], user_id)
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


def trigger_scheduled_workflow(cur, job_id, workflow_id, user_id):
    """Starts the workflow of a schedule, unless its previous run has not ended yet."""

    if workflow_is_running(cur, workflow_id):
        scheduler_logger.info(f"Schedule #{job_id} skipped: workflow #{workflow_id} is still running")
        audit("schedule.skipped", f"#{job_id}", f"workflow #{workflow_id} is still running", user="scheduler")
        return
    run_id, error = start_workflow(workflow_id, user_id)
    if error:
        scheduler_logger.warning(f"Schedule #{job_id} skipped: {error}")
        audit("schedule.skipped", f"#{job_id}", error, user="scheduler")
        return
    exec_logger.info(f"Schedule #{job_id} started workflow #{workflow_id} as run #{run_id}")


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
        # Stored schedules that are no longer active; read only their ids, as older versions stored them
        # with a reference to netpac.py that this process doesn't load
        cur.execute("SELECT id FROM apscheduler_jobs")
        active_ids = {str(job[0]) for job in jobs}
        stale_ids = [row[0] for row in cur.fetchall() if row[0] not in active_ids]
        cur.close()
        conn.close()

        for job in jobs:
            try:
                register_schedule_job(*job)
                scheduler_logger.info(f"Job-ID {job[0]} loaded: {job[1]} with schedule plan {job[8]}")
            except Exception as e:
                scheduler_logger.error(f"Error loading job {job[0]}: {e}")
        for job_id in stale_ids:
            try:
                scheduler.remove_job(job_id)
                scheduler_logger.info(f"Job-ID {job_id} removed from the scheduler: the schedule is not active")
            except Exception as e:
                scheduler_logger.error(f"Error removing inactive job {job_id}: {e}")

    except Exception as e:
        scheduler_logger.error(f"Error in load_jobs_from_db: {e}")
