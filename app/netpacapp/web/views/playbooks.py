"""Ansible playbooks: file browser, graph, syntax check and run."""

import hashlib
import json
import os
import re
import shutil
import subprocess

from flask import (Blueprint, abort, flash, make_response, redirect, render_template, request, send_from_directory,
                   url_for)
from flask_login import current_user, login_required

from netpacapp.core.config import GIT_DIR, PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS
from netpacapp.core.environment import tool_env
from netpacapp.core.logs import exec_logger, logger, sanitize_log
from netpacapp.core.process import LIST_SECONDS, run_tool
from netpacapp.core.paths import resolve_repo_path
from netpacapp.core.redaction import history_variables
from netpacapp.core.validation import forks_info, parse_extra_vars, parse_forks
from netpacapp.services.git_sync import load_git_config
from netpacapp.services.graph_builder import GraphError, build_playbook_dot
from netpacapp.services.job_queue import enqueue_job
from netpacapp.services.repo_files import file_entry, list_dir_entries, repo_file_entries, sort_entries
from netpacapp.web.auth import audit, role_required
from netpacapp.web.forms import load_secret_choices
from netpacapp.web.messages import error_excerpt
from netpacapp.web.templating import new_design

bp = Blueprint("playbooks", __name__)


@bp.route("/playbooks/", defaults={"subpath": ""})
@bp.route("/playbooks/<path:subpath>")
@login_required
def browse(subpath):
    """Shows a playbook folder or a playbook with the run form."""

    base_dir, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if new_design() and (subpath == "" or os.path.isdir(target)):
        # the new design shows the playbook folders on the code page together with the scripts
        return redirect(url_for("scripts.index", path=subpath or None, kind=None if subpath else "ansible"))

    if subpath == "" and not os.path.isdir(target):
        logger.error(f"Playbook directory {sanitize_log(target)} does not exist")
        flash(f"Playbook directory {target} does not exist — run maintenance/setup.sh again or create it", "warning")
    elif not os.path.exists(target):
        abort(404)

    if subpath == "" or os.path.isdir(target):
        entries = list_dir_entries(target, subpath, base_dir, PLAYBOOK_EXTENSIONS)
        if subpath == "" and os.path.exists(GIT_DIR):
            entries = sort_entries(entries + [file_entry(GIT_DIR, "git", "git", PLAYBOOK_EXTENSIONS)])

        all_playbooks = repo_file_entries(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)

        return render_template("playbooks.html", entries=entries, all_playbooks=all_playbooks, secrets=load_secret_choices(), current_path=subpath, git_config=load_git_config())

    elif os.path.isfile(target) and target.endswith(PLAYBOOK_EXTENSIONS):
        try:
            with open(target, "r", encoding="utf-8") as f:
                content = f.read()

            return render_template("view_playbook.html", filename=subpath, content=content, secrets=load_secret_choices())

        except Exception as e:
            logger.error(f"Error reading playbook {sanitize_log(subpath)}: {sanitize_log(e)}")
            return abort(500)

    return abort(404)


@bp.route("/playbook_graph/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def graph(subpath):
    """Draws a graph of a playbook from its YAML files with Graphviz; the playbook is not executed."""

    base_dir, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.isfile(target):
        abort(404)

    env = tool_env()
    dot = shutil.which("dot", path=env.get("PATH"))
    if not dot:
        flash("Graphviz is not installed — install it with: sudo apt install graphviz -y", "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    try:
        dot_source, unresolved = build_playbook_dot(target, base_dir)
    except GraphError as e:
        flash(f"Graph generation failed: {e}", "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    os.makedirs(GRAPH_DIR, exist_ok=True)
    graph_name = graph_file_name(subpath)
    output_path = os.path.join(GRAPH_DIR, f"{graph_name}.svg")

    try:
        result = subprocess.run(
            [dot, "-Tsvg", "-o", output_path],
            input=dot_source, capture_output=True, text=True,
            timeout=GRAPH_TIMEOUT_SECONDS, env=env
        )
    except subprocess.TimeoutExpired:
        flash("Graph generation failed: the playbook is too large to draw", "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    if result.returncode != 0:
        logger.error(f"Graphviz failed for '{sanitize_log(subpath)}': {sanitize_log(result.stderr)}")
        flash("Graph generation failed: Graphviz could not draw the playbook", "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    if unresolved:
        flash(f"{unresolved} element(s) could not be followed without running the playbook — they are marked in red", "warning")
    return redirect(url_for("playbooks.view_graph", filename=graph_name))


GRAPH_DIR = "/var/lib/netpac/graphs"


def graph_file_name(subpath):
    """Returns the file name of a playbook's graph: readable, plus a short hash of the path so that
    playbooks like 'a/b.yml' and 'a_b.yml' get different files."""

    readable = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.splitext(subpath)[0].replace("/", "_"))[:80]
    return f"{readable}-{hashlib.sha256(subpath.encode()).hexdigest()[:10]}"


GRAPH_TIMEOUT_SECONDS = 30


def resolve_graph_path(filename):
    """Returns (graph_dir, svg_path) of a graph or aborts with 403/404."""

    graph_dir = os.path.realpath(GRAPH_DIR)
    graph_path = os.path.realpath(os.path.join(graph_dir, filename + ".svg"))

    if graph_path.startswith(graph_dir + os.sep):
        if os.path.isfile(graph_path):
            return graph_dir, graph_path
        return abort(404)

    logger.warning(f"Path traversal attempt detected: {sanitize_log(filename)}")
    return abort(403)


@bp.route("/playbook_graph/view/<filename>")
@login_required
def view_graph(filename):
    """Page that shows a playbook graph."""

    resolve_graph_path(filename)
    return render_template("playbook_graph.html", filename=filename)


@bp.route("/playbook_graph/raw/<filename>.svg")
@login_required
def raw_graph(filename):
    """Serves the graph SVG with a CSP that blocks scripts."""

    graph_dir, graph_path = resolve_graph_path(filename)

    response = make_response(send_from_directory(graph_dir, os.path.basename(graph_path), mimetype="image/svg+xml"))
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@bp.route("/playbook_syntax_check/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def syntax_check(subpath):
    """Runs ansible-playbook --syntax-check on a playbook."""

    _, target = resolve_repo_path(subpath, PLAYBOOKS_DIR)

    if target is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    if not os.path.exists(target):
        abort(404)

    ansible = shutil.which("ansible-playbook") or "/usr/bin/ansible-playbook"

    env = tool_env()

    result = run_tool(ansible, ['--syntax-check', target], env=env, timeout=LIST_SECONDS)

    if result.returncode == 0:
        flash(f"Syntax check passed — {subpath} is valid", "success")
    else:
        logger.warning(f"Syntax check of '{sanitize_log(subpath)}' failed: {sanitize_log(result.stderr)}")
        flash(f"Syntax check failed: {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("playbooks.browse", subpath=subpath))


@bp.route("/run_playbook/<path:subpath>", methods=["POST"])
@login_required
@role_required("operator")
def run(subpath):
    """Starts a playbook as a background job."""

    _, target_path = resolve_repo_path(subpath, PLAYBOOKS_DIR)
    dry_run = request.form.get("dry_run") == "on"

    if target_path is None:
        logger.warning(f"Path traversal attempt detected: {sanitize_log(subpath)}")
        abort(403)

    target_required = request.form.get("targetRequired", "yes")
    target = request.form.get("target", "").strip()

    if target_required == "no":
        target = "localhost"
    elif not target:
        flash("Please provide a target host or group.", "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    forks, error = parse_forks(request.form.get("forks"))
    if error:
        flash(error, "danger")
        return redirect(url_for("playbooks.browse", subpath=subpath))

    extra_vars = parse_extra_vars(request.form.get("extra_vars_raw", ""))
    extra_vars_str = json.dumps(extra_vars) if extra_vars else ""

    variables = history_variables(extra_vars, **forks_info(forks))
    secrets_json = json.dumps({"secret_1": secret_1, "secret_2": secret_2, "secret_3": secret_3})

    try:
        job_id = enqueue_job(subpath, current_user.id, target, variables, secrets_json, 'ansible',
                             {"extra_vars": extra_vars_str, **forks_info(forks)}, dry_run)
    except Exception as e:
        logger.error(f"Failed to queue playbook job: {e}")
        flash("Failed to queue the playbook", "danger")
        return redirect(url_for("playbooks.browse", subpath=""))

    exec_logger.info(f"Playbook '{sanitize_log(subpath)}' queued as job #{job_id} by {current_user.id}" + (" (dry run)" if dry_run else ""))
    audit("job.start", subpath, f"job #{job_id}" + (" (dry run)" if dry_run else ""))
    flash(f"Playbook '{subpath}' queued {'(Dry Run) ' if dry_run else ''}(Job #{job_id})", "success")
    return redirect(url_for("history.index", mode="ansible"))
