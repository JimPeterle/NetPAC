"""Git syncs as jobs: queued by the Sync buttons and the automatic sync, run by the executor, shown in the history.

Every repository has its own job name ('Git sync: roles'), so two repositories can sync at the same time but one
repository never twice.
"""

import json
import os
import time

from netpacapp.core.crypto import encryption
from netpacapp.core.environment import ANSIBLE_GALAXY
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, scheduler_logger
from netpacapp.core.paths import REPO_PREFIX, repo_dir, requirements_dir
from netpacapp.core.process import run_tool
from netpacapp.core.redaction import hide_url_login
from netpacapp.core.requirements_rules import pending_requirements, save_marker
from netpacapp.services.git_repos import get_git_repo, load_git_repos
from netpacapp.services.git_sync import build_galaxy_env, build_git_env, run_git, sync_repository
from netpacapp.services.job_queue import insert_job
from netpacapp.services.job_runner import save_job_result
from netpacapp.services.notifications import notify_job_finished

GIT_JOB_PREFIX = "Git sync: "

# Minutes between automatic syncs; 0 is off
AUTO_SYNC_CHOICES = (0, 15, 30, 60, 360, 1440)

AUTO_SYNC_USER = "scheduler"

MAX_LOG_LINES = 50

# ansible-galaxy may download many collections
REQUIREMENTS_SECONDS = 900

MAX_GALAXY_LINES = 40


def git_job_name(name):
    """The job name of a repository's sync, also used in the history."""

    return GIT_JOB_PREFIX + name


def auto_sync_minutes(repo):
    """The interval of a repository's automatic sync in minutes (0: off)."""

    try:
        minutes = int(repo.get("auto_sync_minutes") or 0)
    except (TypeError, ValueError):
        return 0
    return minutes if minutes in AUTO_SYNC_CHOICES else 0


def queue_git_sync(cur, user_id, trigger, name):
    """Queues the sync of one repository unless it is already waiting or running; returns (job id, True if new)."""

    cur.execute("""
        SELECT job_id FROM history_jobs
        WHERE job_type = 'git' AND script_name = %s AND status IN ('planned', 'running') ORDER BY job_id LIMIT 1
    """, (git_job_name(name),))
    row = cur.fetchone()
    if row:
        return row[0], False
    job_id = insert_job(cur, git_job_name(name), user_id, "", json.dumps({"trigger": trigger}), None, "git",
                        {"repo": name})
    return job_id, True


def queue_all_syncs(cur, user_id, trigger):
    """Queues a sync for every repository; returns [(name, job id, new)]."""

    return [(repo["name"], *queue_git_sync(cur, user_id, trigger, repo["name"])) for repo in load_git_repos(cur)]


def last_git_syncs():
    """The newest sync job of each repository: {name: {job_id, status, started_at, user_id}}."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT h.script_name, h.job_id, h.status, h.started_at, h.user_id FROM history_jobs h
            JOIN (SELECT MAX(job_id) AS job_id FROM history_jobs WHERE job_type = 'git' GROUP BY script_name) n
              ON n.job_id = h.job_id
        """)
        rows = cur.fetchall()
    finally:
        cur.close()
        conn.close()
    return {row[0][len(GIT_JOB_PREFIX):]: dict(zip(("job_id", "status", "started_at", "user_id"), row[1:]))
            for row in rows if row[0].startswith(GIT_JOB_PREFIX)}


def queue_auto_sync():
    """Called by the scheduler every few seconds: queues the syncs whose last start is longer ago than their interval."""

    queued = []
    try:
        repos = [repo for repo in load_git_repos() if auto_sync_minutes(repo)]
        if not repos:
            return queued
        conn = get_db()
        cur = conn.cursor()
        try:
            for repo in repos:
                cur.execute("""
                    SELECT MAX(started_at) > NOW() - INTERVAL %s MINUTE FROM history_jobs
                    WHERE job_type = 'git' AND script_name = %s
                """, (auto_sync_minutes(repo), git_job_name(repo["name"])))
                if cur.fetchone()[0]:
                    continue
                job_id, new = queue_git_sync(cur, AUTO_SYNC_USER, "automatic", repo["name"])
                if new:
                    queued.append(job_id)
                    scheduler_logger.info(f"Automatic Git sync of '{repo['name']}' queued as job #{job_id}")
            conn.commit()
        finally:
            cur.close()
            conn.close()
    except Exception as e:
        scheduler_logger.error(f"Automatic Git sync could not be queued: {e}")
    return queued


def current_commit(git_dir, env):
    """The commit of the checkout, or '' (no checkout yet)."""

    if not os.path.isdir(os.path.join(git_dir, ".git")):
        return ""
    result = run_tool("/usr/bin/git", ["rev-parse", "--short", "HEAD"], env=env, timeout=10, cwd=git_dir)
    return result.stdout.strip() if result.returncode == 0 else ""


def commit_log(git_dir, before, after, env):
    """The commits between two states, newest first, at most MAX_LOG_LINES."""

    ok, _ = run_git(["cat-file", "-e", f"{before}^{{commit}}"], git_dir, env, 10)
    if not ok:
        return []
    result = run_tool("/usr/bin/git", ["log", "--oneline", "--no-decorate", f"-{MAX_LOG_LINES}", f"{before}..{after}"],
                      env=env, timeout=10, cwd=git_dir)
    return result.stdout.splitlines() if result.returncode == 0 else []


def git_sync_output(repo_url, branch, token, env, git_dir):
    """Runs the sync; returns (ok, output text for the history). The token never appears in the text."""

    def clean(text):
        return hide_url_login(text.replace(token, "***") if token else text)

    lines = [f"Repository: {clean(repo_url)}", f"Branch: {branch}", ""]
    before = current_commit(git_dir, env)
    ok, error = sync_repository(repo_url, branch, git_dir, env)
    if not ok:
        lines.append(f"ERROR: Git sync failed\n{clean(error).strip()}")
        return False, "\n".join(lines) + "\n"

    after = current_commit(git_dir, env)
    if not before:
        lines.append(f"Repository cloned, now at {after}")
    elif before == after:
        lines.append(f"Already up to date at {after}")
    else:
        log = commit_log(git_dir, before, after, env)
        lines.append(f"Updated from {before} to {after}" + (f", {len(log)} new commit(s):" if log else ""))
        lines.extend(f"  {line}" for line in log)
    return True, "\n".join(lines) + "\n"


def install_requirements(name, repo_url, token):
    """Installs the requirement files of a repository into its own folders; returns (ok, output lines).

    Unchanged files are skipped. The hashes are only saved after a good install, so a failed one is tried again.
    """

    git_dir, state_dir = repo_dir(name), requirements_dir(REPO_PREFIX + name)
    found = pending_requirements(git_dir, state_dir)
    if not found:
        return True, []
    os.makedirs(state_dir, mode=0o770, exist_ok=True)
    env = build_galaxy_env(token, repo_url)
    lines, ok = ["", f"Requirements (installed for this repository only, in {state_dir}):"], True
    done = {rel: digest for rel, _, digest, changed in found if not changed}
    for rel, calls, digest, changed in found:
        if not changed:
            lines.append(f"  {rel}: unchanged, not installed again")
            continue
        if not calls:
            done[rel] = digest
            lines.append(f"  {rel}: lists no roles or collections")
            continue
        failed = False
        for args in calls:
            result = run_tool(ANSIBLE_GALAXY, args, env=env, timeout=REQUIREMENTS_SECONDS, cwd=git_dir)
            output = (result.stdout + result.stderr).strip()
            output = output.replace(token, "***") if token else output
            if result.returncode != 0:
                failed = True
                lines.append(f"  ERROR: {rel} ({args[0]}s) could not be installed (ansible-galaxy exit code {result.returncode})")
            lines.extend(f"    {line}" for line in hide_url_login(output).splitlines()[-MAX_GALAXY_LINES:])
        if failed:
            ok = False
        else:
            done[rel] = digest
            lines.append(f"  {rel}: installed")
    save_marker(state_dir, done)
    return ok, lines


def run_git_sync_job(job_id, name):
    """Runs a queued sync of one repository in the executor and stores the result like the result of a script."""

    started = time.time()
    token = ""
    try:
        repo = get_git_repo(name) if name else None
        if not repo:
            ok, output = False, f"ERROR: The Git repository '{name or ''}' no longer exists (Settings → Git)\n"
        else:
            token_enc = repo.get("token_encrypted") or ""
            if token_enc and encryption.is_available():
                token = encryption.decrypt(token_enc)
            lines = f"Name: {name}\nFolder: {repo['folder']}\n"
            ok, output = git_sync_output(repo["repo_url"], repo["branch"] or "main", token, build_git_env(token),
                                         repo_dir(name))
            if ok and repo.get("install_requirements"):
                ok, extra = install_requirements(name, repo["repo_url"], token)
                output += "\n".join(extra) + ("\n" if extra else "")
            output = lines + output
    except Exception as e:
        text = str(e).replace(token, "***") if token else str(e)
        ok, output = False, f"ERROR: Git sync failed ({type(e).__name__}: {hide_url_login(text)})\n"

    status = "completed" if ok else "failed"
    save_job_result(job_id, status, output, int(time.time() - started))
    exec_logger.info(f"Git sync job #{job_id} ({name}) {status}")
    if not ok:
        # a successful sync every 15 minutes would flood rules for all jobs; failures are worth a message
        notify_job_finished(job_id)
