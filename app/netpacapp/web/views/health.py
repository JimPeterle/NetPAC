"""System health page (admin only)."""

import json
import os
import shutil
import subprocess
from datetime import datetime

from flask import Blueprint, render_template
from flask_login import login_required

from netpacapp.core.config import (DATA_DIR, PLAYBOOK_EXTENSIONS, PLAYBOOKS_DIR, SCRIPTS_DIR, VENV_DIR,
                                   db_database)
from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.environment import ANSIBLE_GALAXY, tool_env
from netpacapp.core.paths import REPO_PREFIX, REPOS_ROOT, repo_dir
from netpacapp.services.executor import MAX_PARALLEL_JOBS
from netpacapp.services.git_repos import load_git_repos
from netpacapp.services.heartbeat import HEARTBEAT_MAX_AGE, heartbeat_age, service_down_message
from netpacapp.services.repo_files import list_repo_files
from netpacapp.web.auth import role_required

bp = Blueprint("health", __name__)


@bp.route("/health")
@login_required
@role_required("admin")
def index():
    """System health page (database, scheduler, venv, collections)."""

    checks = {}
    
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT 1")
        number = cur.fetchone()[0]
        if number == 1:
            status = 'ok'
        else:
            status = 'not ok'

        cur.execute("SELECT VERSION()")
        mysql_version = cur.fetchone()[0]

        cur.close()
        conn.close()

        checks['mariadb'] = {
            'status': status,
            'version': mysql_version
        }

    except Exception as e:
        checks['mariadb'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT ROUND(SUM(data_length + index_length) / 1024 / 1024, 2) FROM information_schema.tables WHERE table_schema = %s", (db_database,))
        row = cur.fetchone()
        cur.close()
        conn.close()
        checks['sql-size'] = {'status': 'ok', 'message': f"{row[0]} MB"}
    except Exception as e:
        checks['sql-size'] = {'status': 'error', 'message': str(e)}

    try:
        python_path = shutil.which("python3")

        if python_path:
            result = subprocess.run(
                [python_path, '--version'],
                capture_output=True, text=True
            )
            version = (result.stdout or result.stderr).strip()
            checks['python'] = {
                'status': 'ok',
                'version': version
            }
        else:
            checks['python'] = {
                'status': 'error',
                'message': 'python3 not found in PATH'
            }

    except Exception as e:
        checks['python'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()

        scheduler_age = heartbeat_age(cur, "scheduler")
        scheduler_running = scheduler_age is not None and scheduler_age <= HEARTBEAT_MAX_AGE

        cur.execute("SELECT COUNT(*) FROM schedule_jobs WHERE is_active = 1")
        schedule_jobs = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM apscheduler_jobs")
        apscheduler_jobs = cur.fetchone()[0]

        active_jobs = f"Active jobs in 'schedule_jobs' table: {schedule_jobs} | Active jobs in 'apscheduler_jobs' table: {apscheduler_jobs}"

        cur.close()
        conn.close()

        checks['scheduler'] = {
            'status': 'ok' if scheduler_running else 'error',
            'jobs': active_jobs,
            'message': f"{service_down_message('scheduler', scheduler_age)} | {active_jobs}"
        }
    except Exception as e:
        checks['scheduler'] = {'status': 'error', 'message': str(e)}

    try:
        conn = get_db()
        cur = conn.cursor()
        executor_age = heartbeat_age(cur, "executor")
        executor_running = executor_age is not None and executor_age <= HEARTBEAT_MAX_AGE
        cur.execute("SELECT status, COUNT(*) FROM history_jobs WHERE status IN ('running', 'planned') GROUP BY status")
        counts = dict(cur.fetchall())
        cur.close()
        conn.close()

        queue_info = f"Running: {counts.get('running', 0)} of max. {MAX_PARALLEL_JOBS} | Queued: {counts.get('planned', 0)}"
        checks['executor'] = {
            'status': 'ok' if executor_running else 'error',
            'message': queue_info if executor_running else f"{service_down_message('executor', executor_age)}, no jobs are started | {queue_info}"
        }
    except Exception as e:
        checks['executor'] = {'status': 'error', 'message': str(e)}

    for key, folder, extensions in (('scripts_dir', SCRIPTS_DIR, ('.py',)), ('playbooks_dir', PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)):
        if not os.path.isdir(folder):
            checks[key] = {'status': 'error', 'message': f"{folder} does not exist — run maintenance/setup.sh again"}
        elif not os.access(folder, os.W_OK | os.X_OK):
            checks[key] = {'status': 'error', 'message': f"{folder} is not writable for the NetPAC user"}
        else:
            count = len([f for f in list_repo_files(folder, extensions) if not f.startswith(REPO_PREFIX)])
            checks[key] = {'status': 'ok', 'message': f"{folder} · {count} {'file' if count == 1 else 'files'}"}

    if not os.path.isdir(DATA_DIR):
        checks['data_dir'] = {'status': 'error', 'message': f"{DATA_DIR} does not exist — run netpac update or maintenance/setup.sh again"}
    elif not os.access(DATA_DIR, os.W_OK | os.X_OK):
        checks['data_dir'] = {'status': 'error', 'message': f"{DATA_DIR} is not writable for the NetPAC user"}
    else:
        checks['data_dir'] = {'status': 'ok', 'message': f"{DATA_DIR} · data that scripts keep between runs (NETPAC_DATA_DIR)"}

    repos = load_git_repos()
    if not repos:
        checks['git'] = {'status': 'ok', 'message': "No repository configured"}
    elif not os.access(REPOS_ROOT, os.W_OK | os.X_OK):
        checks['git'] = {'status': 'error', 'message': f"{REPOS_ROOT} is missing or not writable — run netpac update"}
    else:
        missing = [repo["name"] for repo in repos if not repo["synced"]]
        if missing:
            checks['git'] = {'status': 'error', 'message': f"Not synced yet: {', '.join(missing)}"}
        else:
            parts = []
            for repo in repos:
                marker = os.path.join(repo_dir(repo["name"]), ".git", "FETCH_HEAD")
                if not os.path.exists(marker):
                    marker = os.path.join(repo_dir(repo["name"]), ".git", "HEAD")
                parts.append(f"{repo['name']} @ {repo['branch']} · last sync "
                             f"{datetime.fromtimestamp(os.path.getmtime(marker)).strftime('%Y-%m-%d %H:%M')}")
            checks['git'] = {'status': 'ok', 'message': "; ".join(parts)}

    try:
        ansible = shutil.which("ansible-playbook")
        if not ansible:
            checks['ansible'] = {'status': 'error', 'message': 'ansible-playbook not found in PATH'}
        else:
            result = subprocess.run([ansible, '--version'], capture_output=True, text=True, timeout=15, env=tool_env())
            first_line = (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ""
            checks['ansible'] = {
                'status': 'ok' if result.returncode == 0 else 'error',
                'version': first_line.replace("ansible-playbook", "ansible-core").replace("[core ", "").rstrip("]") or "unknown version"
            }
    except Exception as e:
        checks['ansible'] = {'status': 'error', 'message': str(e)}

    try:
        checks['encryption'] = {
            'status': 'ok' if encryption.is_available() else 'error'
        }
    except Exception as e:
        checks['encryption'] = {'status': 'error', 'message': str(e)}

    try:
        venv_python = os.path.join(VENV_DIR, 'bin', 'python3')
        venv_pip = os.path.join(VENV_DIR, 'bin', 'pip')
        
        if os.path.exists(venv_python) and os.path.exists(venv_pip):
            result = subprocess.run(
                [venv_pip, 'list', '--format=json'],
                capture_output=True, text=True
            )
            pkg_count = len(json.loads(result.stdout)) if result.returncode == 0 else 0
            checks['venv'] = {
                'status': 'ok',
                'packages': pkg_count
            }
        else:
            checks['venv'] = {
                'status': 'error',
                'message': 'Virtual environment not found'
            }
    except Exception as e:
        checks['venv'] = {'status': 'error', 'message': str(e)}

    try:
        env = tool_env()
        result = subprocess.run(
            [ANSIBLE_GALAXY, 'collection', 'list', '--format', 'json'],
            capture_output=True, text=True, env=env
        )
        if result.returncode == 0:
            raw = json.loads(result.stdout)
            count = sum(len(cols) for cols in raw.values())
            checks['ansible_galaxy'] = {
                'status': 'ok',
                'collections': count
            }
        else:
            checks['ansible_galaxy'] = {
                'status': 'error',
                'message': result.stderr.strip()
            }
    except Exception as e:
        checks['ansible_galaxy'] = {'status': 'error', 'message': str(e)}

    order = ['mariadb', 'sql-size', 'encryption', 'scheduler', 'executor', 'python', 'venv', 'ansible', 'ansible_galaxy',
             'scripts_dir', 'playbooks_dir', 'data_dir', 'git']
    checks = {key: checks[key] for key in order if key in checks}

    overall = 'ok' if all(c['status'] == 'ok' for c in checks.values()) else 'error'
    
    return render_template("health.html", checks=checks, overall=overall)
