"""Git syncs as jobs: queued by the Sync button and the automatic sync, run by the executor, shown in the history."""

import json
import os
import time

from netpacapp.core.config import GIT_DIR
from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, scheduler_logger
from netpacapp.core.process import run_tool
from netpacapp.core.redaction import hide_url_login
from netpacapp.services.git_sync import build_git_env, load_git_config, run_git, sync_repository
from netpacapp.services.job_queue import insert_job
from netpacapp.services.job_runner import save_job_result
from netpacapp.services.notifications import notify_job_finished

GIT_JOB_NAME = "Git sync"

# Minutes between automatic syncs; 0 is off
AUTO_SYNC_CHOICES = (0, 15, 30, 60, 360, 1440)

AUTO_SYNC_USER = "scheduler"

MAX_LOG_LINES = 50


def auto_sync_minutes(config=None):
    """The interval of the automatic sync in minutes (0: off)."""

    config = load_git_config() if config is None else config
    try:
        minutes = int(config.get("auto_sync_minutes") or 0)
    except (TypeError, ValueError):
        return 0
    return minutes if minutes in AUTO_SYNC_CHOICES else 0


def queue_git_sync(cur, user_id, trigger):
    """Queues a Git sync unless one is already waiting or running; returns (job id, True if it is new)."""

    cur.execute("""
        SELECT job_id FROM history_jobs
        WHERE job_type = 'git' AND status IN ('planned', 'running') ORDER BY job_id LIMIT 1
    """)
    row = cur.fetchone()
    if row:
        return row[0], False
    job_id = insert_job(cur, GIT_JOB_NAME, user_id, "", json.dumps({"trigger": trigger}), None, "git", {})
    return job_id, True


def last_git_sync():
    """The newest Git sync job as a dict (job_id, status, started_at, user_id), or None."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT job_id, status, started_at, user_id FROM history_jobs
            WHERE job_type = 'git' ORDER BY job_id DESC LIMIT 1
        """)
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()
    return dict(zip(("job_id", "status", "started_at", "user_id"), row)) if row else None


def queue_auto_sync():
    """Called by the scheduler every few seconds: queues a sync when the last one started longer ago than the interval."""

    try:
        config = load_git_config()
        minutes = auto_sync_minutes(config)
        if not minutes or not config.get("repo_url"):
            return None
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("""
                SELECT MAX(started_at) > NOW() - INTERVAL %s MINUTE FROM history_jobs WHERE job_type = 'git'
            """, (minutes,))
            recent = cur.fetchone()[0]
            if recent:
                return None
            job_id, new = queue_git_sync(cur, AUTO_SYNC_USER, "automatic")
            conn.commit()
        finally:
            cur.close()
            conn.close()
        if new:
            scheduler_logger.info(f"Automatic Git sync queued as job #{job_id}")
        return job_id
    except Exception as e:
        scheduler_logger.error(f"Automatic Git sync could not be queued: {e}")
        return None


def current_commit(env):
    """The commit of the checkout, or '' (no checkout yet)."""

    if not os.path.isdir(os.path.join(GIT_DIR, ".git")):
        return ""
    result = run_tool("/usr/bin/git", ["rev-parse", "--short", "HEAD"], env=env, timeout=10, cwd=GIT_DIR)
    return result.stdout.strip() if result.returncode == 0 else ""


def commit_log(before, after, env):
    """The commits between two states, newest first, at most MAX_LOG_LINES."""

    ok, _ = run_git(["cat-file", "-e", f"{before}^{{commit}}"], GIT_DIR, env, 10)
    if not ok:
        return []
    result = run_tool("/usr/bin/git", ["log", "--oneline", "--no-decorate", f"-{MAX_LOG_LINES}", f"{before}..{after}"],
                      env=env, timeout=10, cwd=GIT_DIR)
    return result.stdout.splitlines() if result.returncode == 0 else []


def git_sync_output(repo_url, branch, token, env):
    """Runs the sync; returns (ok, output text for the history). The token never appears in the text."""

    def clean(text):
        return hide_url_login(text.replace(token, "***") if token else text)

    lines = [f"Repository: {clean(repo_url)}", f"Branch: {branch}", ""]
    before = current_commit(env)
    ok, error = sync_repository(repo_url, branch, GIT_DIR, env)
    if not ok:
        lines.append(f"ERROR: Git sync failed\n{clean(error).strip()}")
        return False, "\n".join(lines) + "\n"

    after = current_commit(env)
    if not before:
        lines.append(f"Repository cloned, now at {after}")
    elif before == after:
        lines.append(f"Already up to date at {after}")
    else:
        log = commit_log(before, after, env)
        lines.append(f"Updated from {before} to {after}" + (f", {len(log)} new commit(s):" if log else ""))
        lines.extend(f"  {line}" for line in log)
    return True, "\n".join(lines) + "\n"


def run_git_sync_job(job_id):
    """Runs a queued Git sync in the executor and stores the result like the result of a script."""

    started = time.time()
    config = load_git_config()
    repo_url = config.get("repo_url", "")
    branch = config.get("branch", "main") or "main"
    token = ""
    try:
        if not repo_url:
            ok, output = False, "ERROR: No Git repository is configured (Settings → Git)\n"
        else:
            token_enc = config.get("token_encrypted", "")
            if token_enc and encryption.is_available():
                token = encryption.decrypt(token_enc)
            ok, output = git_sync_output(repo_url, branch, token, build_git_env(token))
    except Exception as e:
        text = str(e).replace(token, "***") if token else str(e)
        ok, output = False, f"ERROR: Git sync failed ({type(e).__name__}: {hide_url_login(text)})\n"

    status = "completed" if ok else "failed"
    save_job_result(job_id, status, output, int(time.time() - started))
    exec_logger.info(f"Git sync job #{job_id} {status}")
    if not ok:
        # a successful sync every 15 minutes would flood rules for all jobs; failures are worth a message
        notify_job_finished(job_id)
