"""Runs a script or playbook as a child process with output limit, timeout and live output."""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from datetime import datetime

from netpacapp.core.validation import forks_args
from netpacapp.services.host_vars import build_inventory, dump_inventory, group_vars
from netpacapp.services.job_output import JobOutput

from netpacapp.core.config import APP_DIR, PLAYBOOKS_DIR, SCRIPTS_DIR, VENV_DIR
from netpacapp.core.db import get_db
from netpacapp.core.environment import job_env
from netpacapp.core.logs import exec_logger
from netpacapp.core.paths import repo_folder_of, requirements_dir, resolve_repo_path
from netpacapp.core.requirements_rules import ansible_paths
from netpacapp.services.job_queue import encode_payload
from netpacapp.services.job_secrets import prepare_job_secrets, remove_temp_files, write_private_file
from netpacapp.services.netbox import load_inventory_vars
from netpacapp.services.notifications import notify_job_finished
from netpacapp.services.workflow_values import extra_vars_yaml, read_output_file, value_env, values_yaml


JOB_TIMEOUT_SECONDS = 4 * 3600

JOB_OUTPUT_READ_CHUNK = 64 * 1024

JOB_KILL_GRACE_SECONDS = 10


def stop_process_group(process):
    """Stops a job's process group: SIGTERM first, SIGKILL for whatever is left after a grace period."""

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=JOB_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        # still running after the grace period, it is killed below
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        # the process has already ended
        pass


def stream_job_output(process, job_id, append_live_output):
    """Reads a job's output with size limit and timeout; returns (output, timed_out)."""

    output = JobOutput()
    expired = threading.Event()
    with EXECUTOR_JOBS_LOCK:
        EXECUTOR_JOBS[job_id] = process

    def on_timeout():
        """Stops the job when JOB_TIMEOUT_SECONDS is exceeded."""

        expired.set()
        exec_logger.warning(f"Job {job_id} (PID {process.pid}) exceeded {JOB_TIMEOUT_SECONDS // 3600} h and is stopped")
        stop_process_group(process)

    timer = threading.Timer(JOB_TIMEOUT_SECONDS, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        last_update = time.time()
        for chunk in iter(lambda: process.stdout.readline(JOB_OUTPUT_READ_CHUNK), ""):
            output.add(chunk)
            if time.time() - last_update >= 1:
                live = output.take_live()
                if live:
                    append_live_output(live)
                last_update = time.time()
        process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            # reading failed: without this the job would count as failed while its process goes on
            stop_process_group(process)

    text = output.text()
    if expired.is_set():
        text += f"\n[NetPAC] Job was stopped after {JOB_TIMEOUT_SECONDS // 3600} hours (timeout).\n"
    return text, expired.is_set()


JOB_OUTPUT_FALLBACK_BYTES = 1024 * 1024


def save_job_result(job_id, status, output, duration):
    """Stores the final status and output of a job; stores only the end of the output if the full text is rejected."""

    attempts = (
        output,
        "[NetPAC] The output could not be stored completely, only the end is shown.\n\n" + output[-JOB_OUTPUT_FALLBACK_BYTES:],
        "[NetPAC] The output could not be stored.\n",
    )
    for text in attempts:
        try:
            conn = get_db()
        except Exception as e:
            exec_logger.error(f"Failed to store the result of job {job_id}: {e}")
            return
        cur = conn.cursor()
        try:
            cur.execute("""
                UPDATE history_jobs
                SET status = IF(status = 'cancelled', 'cancelled', %s),
                    output = CONCAT(%s, IF(status = 'cancelled', %s, '')),
                    finished_at = NOW(), duration = %s
                WHERE job_id = %s
            """, (status, text, JOB_CANCELLED_NOTE, duration, job_id))
            conn.commit()
            return
        except Exception as e:
            exec_logger.error(f"Failed to store the result of job {job_id} ({len(text)} characters): {e}")
        finally:
            try:
                cur.close()
                conn.close()
            except Exception:
                # the connection is already broken, nothing left to close
                pass


JOB_CANCELLED_NOTE = "\n[NetPAC] Job was cancelled.\n"

JOB_INTERRUPTED_NOTE = "\n[NetPAC] Job was interrupted (process no longer running, e.g. after a NetPAC restart).\n"

EXECUTOR_JOBS = {}


def cancel_job(job_id):
    """Cancels a queued or running job; returns its status before ('planned' or 'running'), or None if it has ended."""

    conn = get_db()
    cur = conn.cursor()
    previous = None
    try:
        # A queued job can start between the two statements; the second one then finds it running
        cur.execute("""
            UPDATE history_jobs SET status = 'cancelled', finished_at = NOW(), duration = 0, run_payload = NULL,
                output = CONCAT(COALESCE(output, ''), %s)
            WHERE job_id = %s AND status = 'planned'
        """, (JOB_CANCELLED_NOTE, job_id))
        if cur.rowcount == 1:
            previous = "planned"
        else:
            cur.execute("""
                UPDATE history_jobs
                SET status = 'cancelled', finished_at = NOW(), duration = TIMESTAMPDIFF(SECOND, started_at, NOW()),
                    output = CONCAT(COALESCE(output, ''), %s)
                WHERE job_id = %s AND status = 'running'
            """, (JOB_CANCELLED_NOTE, job_id))
            if cur.rowcount == 1:
                previous = "running"
        conn.commit()
    finally:
        cur.close()
        conn.close()
    if previous:
        notify_job_finished(job_id)
    return previous

EXECUTOR_JOBS_LOCK = threading.Lock()

EXECUTOR_STOPPING = set()


# Ansible's default folders stay in the list: the variable replaces the setting
CALLBACK_PLUGIN_DIRS = ":".join((os.path.join(APP_DIR, "netpacapp", "ansible_plugins", "callback"),
                                 "~/.ansible/plugins/callback", "/usr/share/ansible/plugins/callback"))


def prepare_output_file(env, temp_files):
    """Creates the empty file in which a workflow job stores values for the next steps; returns its path."""

    fd, path = tempfile.mkstemp(prefix="netpac_output_", suffix=".json")
    os.close(fd)
    temp_files.append(path)
    env["NETPAC_OUTPUT_FILE"] = path
    return path


def store_job_outputs(job_id, path):
    """Saves the values of a workflow job for the next steps; returns an error text or None."""

    values, error = read_output_file(path)
    if error:
        return error
    if values:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("UPDATE workflow_run_nodes SET outputs = %s WHERE job_id = %s", (encode_payload(values), job_id))
        except Exception as e:
            exec_logger.error(f"Failed to store the workflow values of job {job_id}: {e}")
            return "they could not be saved in the database"
        finally:
            cur.close()
            conn.close()
    return None


def execute_script_background(job_id, filename, target, variables, use_venv, secret_1, secret_2, secret_3, extra_env=None,
                              workflow_vars=None):
    """Runs a Python script and stores output and result in the job history.

    workflow_vars: values of earlier steps if the job belongs to a workflow (can be empty), else None.
    """

    exec_logger.info(f"Background executing: {filename}")

    venv_python = os.path.join(VENV_DIR, 'bin', 'python3')
    system_python = shutil.which("python3") or "/usr/bin/python3"
    python = venv_python if use_venv and os.path.exists(venv_python) else system_python
    
    vars_dict = json.loads(variables) if isinstance(variables, str) else variables
    var_count = int(vars_dict.get("varCount", 0))
    
    start_time = datetime.now()
    output_script = ""
    status = "completed"
    temp_hostfile = None
    temp_files = []
    env = job_env(PYTHONUNBUFFERED='1', **{**(extra_env or {}), **value_env(workflow_vars or {})})

    process = None 

    conn = get_db()
    cur = conn.cursor()

    def append_live_output(text):
        """Appends new output to the job while it is running."""

        try:
            live_conn = get_db()
            live_cur = live_conn.cursor()
            live_cur.execute(
                "UPDATE history_jobs SET output = CONCAT(COALESCE(output, ''), %s) WHERE job_id = %s",
                (text, job_id)
            )
            live_conn.commit()
            live_cur.close()
            live_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to update live output for job {job_id}: {e}")

    try:
        if target:
            resolved = set()
            for item in target.split(","):
                item = item.strip()
                if not item:
                    continue

                cur.execute("""
                    SELECT DISTINCT h.hostname FROM hosts h
                    JOIN host_group_membership m ON h.host_id = m.host_id
                    JOIN host_groups g ON m.group_id = g.group_id
                    WHERE g.name = %s and h.is_active = True and h.netbox_missing = 0
                """, (item,))
                group_matches = cur.fetchall()

                if group_matches:
                    resolved.update(row[0] for row in group_matches)
                else:
                    cur.execute("SELECT DISTINCT hostname FROM hosts WHERE hostname = %s and is_active = True and netbox_missing = 0", (item,))
                    host_match = cur.fetchall()
                    if host_match:
                        resolved.update(row[0] for row in host_match)
                    else:
                        raise ValueError(f"Target '{item}' not found in database")

            targets = [(h,) for h in sorted(resolved)]
        else:
            targets = []

        prepare_job_secrets(cur, [secret_1, secret_2, secret_3], env, temp_files, job_id=job_id)

        fd, temp_hostfile = tempfile.mkstemp(prefix="netpac_hosts_", suffix=".txt")
        with os.fdopen(fd, "w") as f:
            for t in targets:
                f.write(t[0] + "\n")

        _, script_path = resolve_repo_path(filename, SCRIPTS_DIR)

        if script_path is None:
            raise ValueError("Invalid script path")

        if not os.path.isfile(script_path):
            raise FileNotFoundError(f"Script not found: {filename}")

        env['NETPAC_HOSTFILE'] = temp_hostfile
        output_file = prepare_output_file(env, temp_files) if workflow_vars is not None else None
        script_dir = os.path.dirname(script_path)

        args = [python, '-u', script_path]
        for i in range(1, var_count + 1):
            args.append(vars_dict.get(f'variable{i}', ''))

        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            bufsize=1,
            env=env, cwd=script_dir,
            start_new_session=True
        )

        try:
            pid_conn = get_db()
            pid_cur = pid_conn.cursor()
            pid_cur.execute("UPDATE history_jobs SET pid = %s WHERE job_id = %s", (process.pid, job_id))
            pid_conn.commit()
            pid_cur.close()
            pid_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to store PID for job {job_id}: {e}")

        output_script, timed_out = stream_job_output(process, job_id, append_live_output)

        if timed_out:
            status = "timeout"
        elif process.returncode != 0:
            status = "failed"

        if output_file:
            output_error = store_job_outputs(job_id, output_file)
            if output_error:
                # the next steps would run without the values, so the job counts as failed
                output_script += f"\n[NetPAC] The values for the next workflow steps could not be read: {output_error}.\n"
                status = "failed" if status == "completed" else status

    except Exception as e:
        status = "failed"
        output_script = f"ERROR: {str(e)}"
        exec_logger.error(f"Unexpected error in background script: {e}")

    finally:
        if temp_hostfile and os.path.exists(temp_hostfile):
            os.remove(temp_hostfile)
        remove_temp_files(temp_files)

        end_time = datetime.now()
        duration = int((end_time - start_time).total_seconds())

        cur.close()
        conn.close()
        save_job_result(job_id, status, output_script, duration)

        notify_job_finished(job_id)


# Ansible's defaults, used after a repository's own folders
DEFAULT_COLLECTIONS_PATH = "~/.ansible/collections:/usr/share/ansible/collections"
DEFAULT_ROLES_PATH = "~/.ansible/roles:/usr/share/ansible/roles:/etc/ansible/roles"


def repo_ansible_paths(filename, env):
    """For a playbook from a Git repository: the collections and roles of its requirements come first."""

    folder = repo_folder_of(filename)
    if not folder:
        return {}
    return ansible_paths(requirements_dir(folder),
                         os.path.expanduser(env.get("ANSIBLE_COLLECTIONS_PATH") or DEFAULT_COLLECTIONS_PATH),
                         os.path.expanduser(env.get("ANSIBLE_ROLES_PATH") or DEFAULT_ROLES_PATH))


def execute_playbook_background(job_id, filename, target, extra_vars_str, secret_1, secret_2, secret_3, dry_run=False, forks=None,
                                workflow_vars=None, untrusted_vars=None):
    """Runs a playbook and stores output and result in the job history (workflow_vars: see execute_script_background).

    untrusted_vars: names of extra vars in which Ansible must not run templates.
    """

    exec_logger.info(f"Background executing playbook: {filename}" + (" (DRY RUN)" if dry_run else ""))


    start_time = datetime.now()
    output_script = ""
    status = "completed"
    temp_inventory = None
    temp_extra_vars = None
    temp_files = []
    env = job_env(PYTHONUNBUFFERED='1', ANSIBLE_FORCE_COLOR='1', ANSIBLE_STDOUT_CALLBACK='default')
    env.update(repo_ansible_paths(filename, env))

    ansible = shutil.which("ansible-playbook") or "/usr/bin/ansible-playbook"

    conn = get_db()
    cur = conn.cursor()

    def append_live_output(text):
        """Appends new output to the job while it is running."""

        try:
            live_conn = get_db()
            live_cur = live_conn.cursor()
            live_cur.execute(
                "UPDATE history_jobs SET output = CONCAT(COALESCE(output, ''), %s) WHERE job_id = %s",
                (text, job_id)
            )
            live_conn.commit()
            live_cur.close()
            live_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to update live output for job {job_id}: {e}")

    process = None

    try:
        if target == "localhost":
            targets = [("localhost",)]
            group_host_map = {}
        elif target:
            resolved = set()
            group_host_map = {}

            for item in target.split(","):
                item = item.strip()
                if not item:
                    continue

                cur.execute("""
                    SELECT DISTINCT h.hostname FROM hosts h
                    JOIN host_group_membership m ON h.host_id = m.host_id
                    JOIN host_groups g ON m.group_id = g.group_id
                    WHERE g.name = %s and h.is_active = True and h.netbox_missing = 0;
                """, (item,))
                group_matches = cur.fetchall()

                if group_matches:
                    hostnames = {row[0] for row in group_matches}
                    resolved.update(hostnames)
                    group_host_map.setdefault(item, set()).update(hostnames)
                else:
                    cur.execute("SELECT DISTINCT hostname FROM hosts WHERE hostname = %s and is_active = True and netbox_missing = 0", (item,))
                    host_match = cur.fetchall()
                    if host_match:
                        resolved.update(row[0] for row in host_match)
                    else:
                        raise ValueError(f"Target '{item}' not found in database")

            targets = [(h,) for h in sorted(resolved)]

            if resolved:
                placeholders = ", ".join(["%s"] * len(resolved))
                cur.execute(f"""
                    SELECT g.name, h.hostname FROM host_groups g
                    JOIN host_group_membership m ON g.group_id = m.group_id
                    JOIN hosts h ON h.host_id = m.host_id
                    WHERE h.hostname IN ({placeholders})
                """, sorted(resolved))
                for group_name, hostname in cur.fetchall():
                    group_host_map.setdefault(group_name, set()).add(hostname)
        else:
            targets = []
            group_host_map = {}

        secret_args = prepare_job_secrets(cur, [secret_1, secret_2, secret_3], env, temp_files, job_id=job_id)

        inventory_vars = load_inventory_vars(cur, [t[0] for t in targets])
        inventory_group_vars = {}
        for group_name in group_host_map:
            cur.execute("SELECT ansible_vars FROM host_groups WHERE name = %s", (group_name,))
            row = cur.fetchone()
            inventory_group_vars[group_name] = group_vars(row[0] if row else "")
        inventory = build_inventory([t[0] for t in targets], group_host_map, inventory_vars, inventory_group_vars)
        fd, temp_inventory = tempfile.mkstemp(prefix="netpac_inventory_", suffix=".yml")
        with os.fdopen(fd, "w") as f:
            dump_inventory(inventory, f)

        _, playbook_path = resolve_repo_path(filename, PLAYBOOKS_DIR)

        if playbook_path is None:
            raise ValueError("Invalid playbook path")

        if not os.path.isfile(playbook_path):
            raise FileNotFoundError(f"Playbook not found: {filename}")

        args = [ansible, playbook_path, '-i', temp_inventory] + secret_args + forks_args(forks)

        if extra_vars_str:
            fd, temp_extra_vars = tempfile.mkstemp(prefix="netpac_extra_vars_", suffix=".json")
            with os.fdopen(fd, "w") as f:
                f.write(extra_vars_yaml(json.loads(extra_vars_str), untrusted_vars) if untrusted_vars else extra_vars_str)
            args += ['-e', f"@{temp_extra_vars}"]

        output_file = None
        if workflow_vars is not None:
            output_file = prepare_output_file(env, temp_files)
            env["ANSIBLE_CALLBACK_PLUGINS"] = CALLBACK_PLUGIN_DIRS
        if workflow_vars:
            # after the extra vars of the template, so values of earlier steps win
            args += ['-e', f"@{write_private_file(values_yaml(workflow_vars), 'netpac_workflow_vars_', temp_files)}"]

        if dry_run:
            args += ['--check', '--diff']

        playbook_dir = os.path.dirname(playbook_path)

        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            bufsize=1,
            env=env, cwd=playbook_dir,
            start_new_session=True
        )

        try:
            pid_conn = get_db()
            pid_cur = pid_conn.cursor()
            pid_cur.execute("UPDATE history_jobs SET pid = %s WHERE job_id = %s", (process.pid, job_id))
            pid_conn.commit()
            pid_cur.close()
            pid_conn.close()
        except Exception as e:
            exec_logger.error(f"Failed to store PID for job {job_id}: {e}")

        output_script, timed_out = stream_job_output(process, job_id, append_live_output)

        if timed_out:
            status = "timeout"
        elif process.returncode != 0:
            status = "failed"

        if output_file:
            output_error = store_job_outputs(job_id, output_file)
            if output_error:
                # the next steps would run without the values, so the job counts as failed
                output_script += f"\n[NetPAC] The values for the next workflow steps could not be read: {output_error}.\n"
                status = "failed" if status == "completed" else status

    except Exception as e:
        status = "failed"
        output_script = f"ERROR: {str(e)}"
        exec_logger.error(f"Unexpected error in playbook execution: {e}")

    finally:
        if temp_inventory and os.path.exists(temp_inventory):
            os.remove(temp_inventory)
        if temp_extra_vars and os.path.exists(temp_extra_vars):
            os.remove(temp_extra_vars)
        remove_temp_files(temp_files)

        end_time = datetime.now()
        duration = int((end_time - start_time).total_seconds())

        cur.close()
        conn.close()
        save_job_result(job_id, status, output_script, duration)

        notify_job_finished(job_id)
