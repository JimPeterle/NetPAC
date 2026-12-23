"""Python scripts: file browser, view and run scripts, sync the Git repository."""

import json
import os

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.config import PLAYBOOK_EXTENSIONS, PLAYBOOKS_DIR, SCRIPTS_DIR
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, logger, sanitize_log
from netpacapp.core.paths import resolve_repo_path
from netpacapp.core.validation import parse_var_count
from netpacapp.services.git_jobs import queue_all_syncs
from netpacapp.services.git_repos import load_git_repos
from netpacapp.services.job_queue import enqueue_job
from netpacapp.services.repo_files import list_dir_entries, repo_file_entries, repo_folder_entries, sort_entries
from netpacapp.web.auth import audit, role_required, safe_back_url
from netpacapp.web.forms import load_secret_choices
from netpacapp.web.templating import new_design

bp = Blueprint("scripts", __name__)


@bp.route("/scripts")
@login_required
def index():
    """Script overview with folders and all Python scripts; in the new design all scripts and playbooks."""

    if not os.path.isdir(SCRIPTS_DIR):
        logger.error(f"Script directory {SCRIPTS_DIR} does not exist")
        flash(f"Script directory {SCRIPTS_DIR} does not exist — run maintenance/setup.sh again or create it", "warning")

    entries = list_dir_entries(SCRIPTS_DIR, "", SCRIPTS_DIR, ('.py',))
    entries = sort_entries(entries + repo_folder_entries(('.py',)))

    all_scripts = repo_file_entries(SCRIPTS_DIR, ('.py',))
    if new_design():
        return render_code_page(all_scripts)

    return render_template("scripts.html", entries=entries, git_repos=load_git_repos(), current_path="", all_scripts=all_scripts)


def render_code_page(all_scripts):
    """Code page of the new design: the folders and files of the scripts and the playbooks together."""

    path = request.args.get("path", "").strip("/")
    entries = code_entries(path)
    if entries is None:
        abort(404)
    playbooks = repo_file_entries(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)
    files = [dict(entry, kind="python") for entry in all_scripts] + [dict(entry, kind="ansible") for entry in playbooks]
    kind = request.args.get("kind")
    return render_template("code_new.html", entries=entries, current_path=path,
                           files=sorted(files, key=lambda f: f["path"].lower()),
                           kind=kind if kind in ("python", "ansible") else "all", git_repos=load_git_repos())


def code_entries(path):
    """Lists one folder of the scripts and the playbooks together; a folder in both is shown once; None if missing."""

    folders, files, found = {}, [], False
    for kind, local_dir, extensions in (("python", SCRIPTS_DIR, ('.py',)), ("ansible", PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)):
        base_dir, target = resolve_repo_path(path, local_dir)
        if target is None:
            abort(403)
        if not os.path.isdir(target):
            continue
        found = True
        entries = list_dir_entries(target, path, base_dir, extensions)
        if path == "":
            entries += repo_folder_entries(extensions)
        for entry in entries:
            if not entry["is_dir"]:
                files.append(dict(entry, kind=kind))
            elif entry["name"] in folders:
                # the same folder in both: its item count would mix both, so it is left out
                folders[entry["name"]]["count"] = None
            else:
                folders[entry["name"]] = dict(entry)
    if not found and path:
        return None
    return sort_entries(list(folders.values())) + sorted(files, key=lambda f: f["name"].lower())


@bp.route("/scripts/", defaults={"subpath": ""})
@bp.route("/scripts/<path:subpath>")
@login_required
def view(subpath):
    """Shows a script folder or a script with the run form."""

    base_dir, target = resolve_repo_path(subpath, SCRIPTS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.exists(target):
        abort(404)

    if os.path.isdir(target):
        if new_design():
            return redirect(url_for("scripts.index", path=subpath))
        return render_template("scripts.html", entries=list_dir_entries(target, subpath, base_dir, ('.py',)), current_path=subpath, git_repos=load_git_repos())

    try:
        with open(target, "r", encoding="utf-8") as f:
            content = f.read()

        return render_template("view_script.html", filename=subpath, content=content, secrets=load_secret_choices())

    except Exception as e:
        logger.error(f"Error reading script {sanitize_log(subpath)}: {sanitize_log(e)}")
        return abort(500)


@bp.route("/run_scripts/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def run(subpath):
    """Starts a Python script as a background job."""

    _, target_path = resolve_repo_path(subpath, SCRIPTS_DIR)

    if target_path is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)
    
    
    safe_filename = subpath
    
    target = request.form.get("target", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()
    var_count = parse_var_count(request.form.get("varCount"))
    vars_dict = {"varCount": var_count}
    for i in range(1, var_count + 1):
        vars_dict[f"variable{i}"] = request.form.get(f"variable{i}", "").strip()

    variables = json.dumps(vars_dict)

    secrets_json = {
        "secret_1": secret_1,
        "secret_2": secret_2,
        "secret_3": secret_3
    }
    
    use_venv = request.form.get("use_venv") == "on"

    try:
        job_id = enqueue_job(safe_filename, current_user.id, target, variables, json.dumps(secrets_json), 'python',
                             {"variables": variables, "use_venv": use_venv})
    except Exception as e:
        logger.error(f"Failed to queue job: {e}")
        flash("Failed to queue the script", "danger")
        return redirect(url_for("scripts.index"))

    exec_logger.info(f"Script '{sanitize_log(safe_filename)}' queued as job #{job_id} by {current_user.id}")
    audit("job.start", safe_filename, f"job #{job_id}")
    flash(f"Script '{safe_filename}' queued (Job #{job_id})", "success")
    return redirect(url_for("history.index", mode="python"))


@bp.route("/scripts/sync", methods=["POST"])
@login_required
@role_required("operator")
def sync():
    """Queues a sync of every Git repository and shows them in the history; the executor runs them."""

    conn = get_db()
    cur = conn.cursor()
    try:
        jobs = queue_all_syncs(cur, current_user.id, "manual")
        conn.commit()
    except Exception as e:
        logger.error(f"Git sync could not be queued: {e}")
        flash("The Git sync could not be started", "danger")
        return redirect(safe_back_url("scripts.index"))
    finally:
        cur.close()
        conn.close()

    if not jobs:
        flash("No Git repository has been configured. Please set it up in the settings first.", "warning")
        return redirect(safe_back_url("scripts.index"))
    for name, job_id, new in jobs:
        if new:
            audit("git.sync", f"job #{job_id}", f"manual, {name}")
    if len(jobs) == 1:
        if not jobs[0][2]:
            flash("A Git sync is already waiting or running — this is it", "info")
        return redirect(url_for("history.detail", job_id=jobs[0][1]))
    flash(f"{len(jobs)} repositories are syncing — each one is a job of its own", "success")
    return redirect(url_for("history.index", mode="git"))
