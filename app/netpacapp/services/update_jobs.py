"""'Update all' for the Python packages and the Ansible collections as jobs, with live output and progress in the history."""

import json
import os
import time

from netpacapp.core.config import VENV_DIR
from netpacapp.core.db import get_db
from netpacapp.core.environment import ANSIBLE_GALAXY, tool_env
from netpacapp.core.logs import exec_logger, sanitize_log
from netpacapp.core.process import LIST_SECONDS, run_tool
from netpacapp.services.job_queue import insert_job
from netpacapp.services.job_runner import save_job_result
from netpacapp.services.notifications import notify_job_finished

VENV_PIP = os.path.join(VENV_DIR, "bin", "pip")

UPDATE_TASKS = {
    "pip": "Update Python packages",
    "galaxy": "Update Ansible collections",
}

# One package or collection; a whole update has no limit, it can be cancelled in the history
ITEM_SECONDS = 600

ERROR_LINES = 5


def queue_update_job(cur, user_id, task):
    """Queues an update unless the same one is already waiting or running; returns (job id, True if it is new)."""

    name = UPDATE_TASKS[task]
    cur.execute("""
        SELECT job_id FROM history_jobs
        WHERE job_type = 'system' AND script_name = %s AND status IN ('planned', 'running') ORDER BY job_id LIMIT 1
    """, (name,))
    row = cur.fetchone()
    if row:
        return row[0], False
    job_id = insert_job(cur, name, user_id, "", json.dumps({"task": task}), None, "system", {"task": task})
    return job_id, True


def outdated_packages():
    """The outdated pip packages as [(name, 'old → new')]; raises RuntimeError if pip can't tell."""

    if not os.path.exists(VENV_PIP):
        raise RuntimeError(f"There is no Python venv yet ({VENV_DIR})")
    result = run_tool(VENV_PIP, ["list", "--outdated", "--format=json"], env=tool_env(), timeout=LIST_SECONDS * 2)
    if result.returncode != 0:
        raise RuntimeError(f"pip can't list the outdated packages: {result.stderr.strip()[-500:]}")
    return [(p["name"], f"{p.get('version', '?')} → {p.get('latest_version', '?')}") for p in json.loads(result.stdout)]


def user_collections():
    """The collections installed by NetPAC (not the ones of the system) as [(name, 'version')]."""

    result = run_tool(ANSIBLE_GALAXY, ["collection", "list", "--format", "json"], env=tool_env(), timeout=LIST_SECONDS)
    if result.returncode != 0:
        raise RuntimeError(f"ansible-galaxy can't list the collections: {result.stderr.strip()[-500:]}")
    raw = json.loads(result.stdout)
    return [(name, (info or {}).get("version", "")) for path, cols in raw.items() if ".ansible/collections" in path
            for name, info in cols.items()]


def update_steps(task):
    """Returns (items, program, make_args, word) for a task."""

    if task == "pip":
        return outdated_packages(), VENV_PIP, lambda name: ["install", "--upgrade", name], "package(s)"
    return (user_collections(), ANSIBLE_GALAXY, lambda name: ["collection", "install", name, "--upgrade"],
            "collection(s)")


def job_was_cancelled(job_id):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT status FROM history_jobs WHERE job_id = %s", (job_id,))
        row = cur.fetchone()
        return bool(row and row[0] == "cancelled")
    finally:
        cur.close()
        conn.close()


def append_output(job_id, text):
    """Adds text to the live output of the job."""

    try:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("UPDATE history_jobs SET output = CONCAT(COALESCE(output, ''), %s) WHERE job_id = %s", (text, job_id))
            conn.commit()
        finally:
            cur.close()
            conn.close()
    except Exception as e:
        exec_logger.error(f"Failed to update live output for job {job_id}: {e}")


def run_update_job(job_id, task):
    """Runs an update in the executor: one item after the other, each as a line '[n/total] name … ok'."""

    started = time.time()
    lines = []

    def say(text):
        lines.append(text)
        append_output(job_id, text)

    failed = 0
    try:
        items, program, make_args, word = update_steps(task)
        say(f"{len(items)} {word} to update\n\n" if items else f"Everything is up to date, no {word} to update\n")
        for index, (name, detail) in enumerate(items, 1):
            if job_was_cancelled(job_id):
                say("\nStopped: the job was cancelled\n")
                break
            say(f"[{index}/{len(items)}] {name} {detail} … ")
            result = run_tool(program, make_args(name), env=tool_env(), timeout=ITEM_SECONDS)
            if result.returncode == 0:
                say("ok\n")
            else:
                failed += 1
                error = "\n".join(f"      {line}" for line in result.stderr.strip().splitlines()[-ERROR_LINES:])
                say(f"FAILED\n{error}\n")
                exec_logger.error(f"{UPDATE_TASKS[task]}: '{sanitize_log(name)}' failed: {sanitize_log(result.stderr)}")
        else:
            if items:
                say(f"\n{len(items) - failed} of {len(items)} updated" + (f", {failed} failed\n" if failed else "\n"))
    except Exception as e:
        failed += 1
        say(f"ERROR: {e}\n")

    status = "failed" if failed else "completed"
    save_job_result(job_id, status, "".join(lines), int(time.time() - started))
    exec_logger.info(f"{UPDATE_TASKS[task]} job #{job_id} {status}")
    notify_job_finished(job_id)
