"""Python scripts: file browser, view and run scripts, sync the Git repository."""

import json
import os

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.config import GIT_DIR, PLAYBOOK_EXTENSIONS, PLAYBOOKS_DIR, SCRIPTS_DIR
from netpacapp.core.crypto import encryption
from netpacapp.core.logs import exec_logger, logger, sanitize_log
from netpacapp.core.paths import resolve_repo_path
from netpacapp.core.redaction import hide_url_login
from netpacapp.core.validation import parse_var_count
from netpacapp.services.git_sync import build_git_env, load_git_config, sync_repository
from netpacapp.services.job_queue import enqueue_job
from netpacapp.services.repo_files import file_entry, list_dir_entries, repo_file_entries, sort_entries
from netpacapp.web.auth import audit, role_required, safe_back_url
from netpacapp.web.forms import load_secret_choices
from netpacapp.web.messages import error_excerpt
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
    if os.path.exists(GIT_DIR):
        entries = sort_entries(entries + [file_entry(GIT_DIR, "git", "git", ('.py',))])

    all_scripts = repo_file_entries(SCRIPTS_DIR, ('.py',))
    if new_design():
        return render_code_page(all_scripts)

    return render_template("scripts.html", entries=entries, git_config=load_git_config(), current_path="", all_scripts=all_scripts)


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
                           kind=kind if kind in ("python", "ansible") else "all", git_config=load_git_config())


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
        if path == "" and os.path.exists(GIT_DIR):
            entries.append(file_entry(GIT_DIR, "git", "git", extensions))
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
        return render_template("scripts.html", entries=list_dir_entries(target, subpath, base_dir, ('.py',)), current_path=subpath, git_config=load_git_config())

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
    """Clones or pulls the configured Git repository; used by the script and the playbook page and returns to either."""

    git_config  = load_git_config()
    repo_url    = git_config.get("repo_url", "")
    branch      = git_config.get("branch", "main")
    token_enc   = git_config.get("token_encrypted", "")

    if not repo_url:
        flash("No Git repository has been configured. Please set it up in the settings first.", "warning")
        return redirect(safe_back_url("scripts.index"))
    
    token = ""
    if token_enc and encryption.is_available():
        try:
            token = encryption.decrypt(token_enc)
        except Exception as e:
            logger.error(f"Error decrypting git token: {e}")
            flash("Error decrypting git token", "danger")
            return redirect(safe_back_url("scripts.index"))

    git_env = build_git_env(token)

    try:
        ok, error = sync_repository(repo_url, branch, GIT_DIR, git_env)

        if ok:
            logger.info(f"Git sync successful by {current_user.id}: {hide_url_login(repo_url)} @ {branch}")
            audit("git.sync", hide_url_login(repo_url), f"branch: {branch}")
            flash("Git sync successful", "success")
        else:
            safe_stderr = hide_url_login(error.replace(token, "***") if token else error)
            logger.error(f"Git sync failed for {current_user.id}: {safe_stderr}")
            flash(f"Sync failed: {error_excerpt(safe_stderr)}", "danger")

    except Exception as e:
        safe_err = hide_url_login(str(e).replace(token, "***") if token else str(e))
        logger.error(f"Git sync error: {safe_err}")
        flash(f"Error sync: {error_excerpt(safe_err)}", "danger")

    return redirect(safe_back_url("scripts.index"))
