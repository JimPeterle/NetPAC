"""Workflows: list, graph editor, start, live view of a run, approvals and cancel."""

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, logger, sanitize_log
from netpacapp.services.scheduling import scheduler
from netpacapp.services.workflow_rules import parse_graph
from netpacapp.services.workflows import (cancel_workflow_run, decide_approval, delete_workflow, load_recent_runs,
                                          load_run, load_step_templates, load_workflow, load_workflow_list,
                                          save_workflow, start_workflow)
from netpacapp.web.auth import audit, role_required

bp = Blueprint("workflows", __name__)


@bp.route("/workflows")
@login_required
def index():
    """Lists the workflows and their newest runs."""

    conn = get_db()
    cur = conn.cursor()
    try:
        return render_template("workflows.html", workflows=load_workflow_list(cur), runs=load_recent_runs(cur))
    finally:
        cur.close()
        conn.close()


@bp.route("/workflows/new")
@login_required
@role_required("operator")
def new():
    """Opens the editor with an empty workflow."""

    conn = get_db()
    cur = conn.cursor()
    try:
        templates = load_step_templates(cur)
    finally:
        cur.close()
        conn.close()
    workflow = {"workflow_id": None, "name": "", "description": "", "nodes": {}, "edges": []}
    return render_template("workflow_editor.html", workflow=workflow, step_templates=templates)


@bp.route("/workflows/<int:workflow_id>")
@login_required
def edit(workflow_id):
    """Opens a workflow in the editor (read-only for viewers)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        workflow = load_workflow(cur, workflow_id)
        templates = load_step_templates(cur)
    finally:
        cur.close()
        conn.close()
    if not workflow:
        abort(404)
    return render_template("workflow_editor.html", workflow=workflow, step_templates=templates)


def save_from_request(workflow_id):
    """Saves the graph of a JSON request and returns the JSON answer for the editor."""

    graph, error = parse_graph(request.get_json(silent=True))
    if not error:
        try:
            saved_id, error = save_workflow(workflow_id, graph["name"], graph["description"], graph["nodes"], graph["edges"],
                                            current_user.id)
        except Exception as e:
            logger.error(f"Failed to save workflow: {sanitize_log(e)}")
            return jsonify({"success": False, "message": "The workflow could not be saved"}), 500
    if error:
        return jsonify({"success": False, "message": error}), 400
    audit("workflow.update" if workflow_id else "workflow.create", graph["name"], f"#{saved_id}, {len(graph['nodes'])} step(s)")
    return jsonify({"success": True, "workflow_id": saved_id})


@bp.route("/workflows/create", methods=["POST"])
@login_required
@role_required("operator", json=True)
def create():
    """Saves a new workflow."""

    return save_from_request(None)


@bp.route("/workflows/<int:workflow_id>/save", methods=["POST"])
@login_required
@role_required("operator", json=True)
def save(workflow_id):
    """Saves the changes to a workflow."""

    return save_from_request(workflow_id)


@bp.route("/workflows/<int:workflow_id>/delete", methods=["POST"])
@login_required
@role_required("operator")
def delete(workflow_id):
    """Deletes a workflow and its schedules; its runs stay in the history."""

    try:
        name, schedule_ids = delete_workflow(workflow_id)
    except Exception as e:
        logger.error(f"Failed to delete workflow {sanitize_log(workflow_id)}: {sanitize_log(e)}")
        flash("Failed to delete workflow", "danger")
        return redirect(url_for("workflows.index"))
    if name is None:
        abort(404)
    for schedule_id in schedule_ids:
        try:
            scheduler.remove_job(str(schedule_id))
        except Exception:
            # the schedule is not registered (any more), nothing to remove
            pass
    schedules = f"{len(schedule_ids)} schedule(s)"
    audit("workflow.delete", name, f"#{workflow_id}" + (f", {schedules} deleted" if schedule_ids else ""))
    flash(f"Workflow '{name}' deleted" + (f" together with {schedules}" if schedule_ids else ""), "success")
    return redirect(url_for("workflows.index"))


@bp.route("/workflows/<int:workflow_id>/launch", methods=["POST"])
@login_required
@role_required("operator")
def launch(workflow_id):
    """Starts a workflow; the executor runs its steps."""

    try:
        run_id, error = start_workflow(workflow_id, current_user.id)
    except Exception as e:
        logger.error(f"Failed to start workflow {sanitize_log(workflow_id)}: {sanitize_log(e)}")
        run_id, error = None, "The workflow could not be started"
    if error:
        flash(error, "danger")
        return redirect(url_for("workflows.index"))
    exec_logger.info(f"Workflow #{sanitize_log(workflow_id)} started as run #{run_id} by {current_user.id}")
    audit("workflow.launch", f"#{workflow_id}", f"run #{run_id}")
    return redirect(url_for("workflows.run", run_id=run_id))


def load_run_or_404(run_id):
    """Returns (run, templates) or answers 404."""

    conn = get_db()
    cur = conn.cursor()
    try:
        run_data = load_run(cur, run_id)
        templates = load_step_templates(cur)
    finally:
        cur.close()
        conn.close()
    if not run_data:
        abort(404)
    return run_data, templates


@bp.route("/workflows/runs/<int:run_id>")
@login_required
def run(run_id):
    """Shows a run as graph with the live status of its steps."""

    run_data, templates = load_run_or_404(run_id)
    return render_template("workflow_run.html", run=run_data, state=run_state(run_data), step_templates=templates)


def run_state(run_data):
    """Returns the part of a run that changes while it is running."""

    return {"status": run_data["status"],
            "finished_at": run_data["finished_at"].strftime("%Y-%m-%d %H:%M:%S") if run_data["finished_at"] else None,
            "nodes": {key: {name: node[name] for name in ("status", "job_id", "message", "duration", "values", "approval_since")}
                      for key, node in run_data["nodes"].items()}}


@bp.route("/workflows/runs/<int:run_id>/status")
@login_required
def run_status(run_id):
    """Returns the status of a run and its steps as JSON (the run page asks every 2 seconds)."""

    return jsonify(run_state(load_run_or_404(run_id)[0]))


@bp.route("/workflows/runs/<int:run_id>/cancel", methods=["POST"])
@login_required
@role_required("operator")
def cancel(run_id):
    """Cancels a running workflow and its jobs."""

    try:
        cancelled = cancel_workflow_run(run_id)
    except Exception as e:
        logger.error(f"Failed to cancel workflow run {sanitize_log(run_id)}: {sanitize_log(e)}")
        flash("The workflow could not be cancelled, please try again", "danger")
        return redirect(url_for("workflows.run", run_id=run_id))
    if cancelled:
        exec_logger.info(f"Workflow run #{sanitize_log(run_id)} cancelled by {current_user.id}")
        audit("workflow.cancel", f"run #{run_id}")
        flash(f"Workflow run #{run_id} cancelled — running jobs stop within a few seconds", "success")
    else:
        flash(f"Workflow run #{run_id} is not running anymore", "warning")
    return redirect(url_for("workflows.run", run_id=run_id))


@bp.route("/workflows/runs/<int:run_id>/steps/<node_key>/decide", methods=["POST"])
@login_required
@role_required("operator")
def decide(run_id, node_key):
    """Approves or rejects a step that waits for a person."""

    decision = request.form.get("decision")
    if decision not in ("approve", "reject"):
        abort(400)
    approved = decision == "approve"
    try:
        name = decide_approval(run_id, node_key, approved, current_user.id, request.form.get("comment", "").strip())
    except Exception as e:
        logger.error(f"Failed to decide on workflow run {sanitize_log(run_id)}: {sanitize_log(e)}")
        flash("The decision could not be saved, please try again", "danger")
        return redirect(url_for("workflows.run", run_id=run_id))
    if name is None:
        flash("This step is not waiting for an approval anymore", "warning")
    else:
        word = "approved" if approved else "rejected"
        exec_logger.info(f"Workflow run #{sanitize_log(run_id)}, step '{sanitize_log(name)}' {word} by {current_user.id}")
        audit(f"workflow.{decision}", f"run #{run_id}", name)
        flash(f"Step '{name}' {word}", "success")
    return redirect(url_for("workflows.run", run_id=run_id))
