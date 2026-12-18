"""REST API v1 for jobs: start templates and workflows, read status and output, cancel.

Only tokens with the right 'jobs' get in. Approvals are left out on purpose: they need a person in the web interface.
"""

import functools

from flask import Blueprint, g, jsonify, request, url_for

from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, sanitize_log
from netpacapp.services.job_queue import enqueue_job, read_job_output
from netpacapp.services.job_runner import cancel_job
from netpacapp.services.survey import survey_form_from_values
from netpacapp.services.templates import build_template_job, load_template_fields
from netpacapp.services.workflows import cancel_workflow_run, load_run, load_workflow, load_workflow_list, start_workflow
from netpacapp.web.api_rules import clean_launch, job_to_dict, public_status, run_to_dict, template_to_dict
from netpacapp.web.auth import audit
from netpacapp.web.extensions import csrf, limiter
from netpacapp.web.views.api import API_RATE_LIMIT, api_audit, api_error, api_json_body, api_token_required

bp = Blueprint("api_jobs", __name__)


def jobs_allowed(view):
    """Allows a route only with a token that may start and read jobs (used inside api_token_required)."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        """Checks the right of the token before running the view."""

        if not g.api_allow_jobs:
            audit("access.denied", request.endpoint, f"API token '{g.api_token}' without the right 'jobs'", user=g.api_user)
            return api_error(403, "This API token may only manage hosts and groups — create one with 'May run jobs'")
        return view(*args, **kwargs)
    return wrapper


def launch_body(allowed=()):
    """Returns (values, error) for the optional JSON body of a launch request."""

    if not request.get_data():
        return clean_launch({}, allowed)
    return clean_launch(api_json_body(), allowed)


def load_templates(cur, where="", params=()):
    """Returns templates as API dicts; 'where' is a fixed SQL condition with placeholders."""

    cur.execute(f"""
        SELECT template_id, name, description, COALESCE(job_type, 'ansible'), playbook_path, target
        FROM playbook_templates {where} ORDER BY name, template_id
    """, params)
    return [template_to_dict(row, load_template_fields(cur, row[0])) for row in cur.fetchall()]


def load_job(cur, job_id):
    """Returns a job as API dict, or None."""

    cur.execute("""
        SELECT job_id, job_type, script_name, target, user_id, status, ansible_dry_run, started_at, finished_at, duration, variables
        FROM history_jobs WHERE job_id = %s
    """, (job_id,))
    row = cur.fetchone()
    return job_to_dict(row) if row else None


def accepted(data, location):
    """Returns the answer to a launch: 202, the new job or run and where to ask for its status."""

    response = jsonify(data)
    response.status_code = 202
    response.headers["Location"] = location
    return response


@bp.route("/api/v1/templates", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def list_templates():
    """API: lists all templates with their survey fields, optionally by name (?name=…)."""

    name = request.args.get("name", "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        return jsonify(load_templates(cur, "WHERE name = %s", (name,)) if name else load_templates(cur))
    finally:
        cur.close()
        conn.close()


@bp.route("/api/v1/templates/<int:template_id>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def get_template(template_id):
    """API: returns one template."""

    conn = get_db()
    cur = conn.cursor()
    try:
        found = load_templates(cur, "WHERE template_id = %s", (template_id,))
    finally:
        cur.close()
        conn.close()
    return jsonify(found[0]) if found else api_error(404, f"Template {template_id} not found")


@bp.route("/api/v1/templates/<int:template_id>/launch", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def launch_template(template_id):
    """API: starts a template; missing survey values use their default."""

    values, error = launch_body({"vars", "dry_run"})
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT COALESCE(job_type, 'ansible') FROM playbook_templates WHERE template_id = %s", (template_id,))
        row = cur.fetchone()
        if not row:
            return api_error(404, f"Template {template_id} not found")
        if values["dry_run"] and row[0] != "ansible":
            return api_error(400, "dry_run is only possible for playbooks")
        form, error = survey_form_from_values(load_template_fields(cur, template_id), values["vars"])
        if error:
            return api_error(400, error)
        job, error = build_template_job(cur, template_id, form)
        if error:
            return api_error(400, error)
        job_id = enqueue_job(job["script_name"], g.api_user, job["target"], job["variables"], job["secrets_json"],
                             job["job_type"], job["payload"], values["dry_run"])
        created = load_job(cur, job_id)
    finally:
        cur.close()
        conn.close()

    note = " (dry run)" if values["dry_run"] else ""
    exec_logger.info(f"Template '{sanitize_log(job['name'])}' queued as job #{job_id} via API by {g.api_user}{note}")
    api_audit("template.launch", job["name"], f"job #{job_id}{note}")
    return accepted(created, url_for("api_jobs.get_job", job_id=job_id))


@bp.route("/api/v1/jobs/<int:job_id>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def get_job(job_id):
    """API: returns the status of a job."""

    conn = get_db()
    cur = conn.cursor()
    try:
        job = load_job(cur, job_id)
    finally:
        cur.close()
        conn.close()
    return jsonify(job) if job else api_error(404, f"Job {job_id} not found")


@bp.route("/api/v1/jobs/<int:job_id>/output", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def get_job_output(job_id):
    """API: returns the output of a job, optionally only the part after ?offset=."""

    conn = get_db()
    cur = conn.cursor()
    try:
        result = read_job_output(cur, job_id, max(0, request.args.get("offset", 0, type=int)))
    finally:
        cur.close()
        conn.close()
    if not result:
        return api_error(404, f"Job {job_id} not found")
    return jsonify({"status": public_status(result["status"]), "output": result["output"], "offset": result["offset"],
                    "next_offset": result["length"]})


@bp.route("/api/v1/jobs/<int:job_id>/cancel", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def cancel_one_job(job_id):
    """API: cancels a queued or running job."""

    previous = cancel_job(job_id)
    conn = get_db()
    cur = conn.cursor()
    try:
        job = load_job(cur, job_id)
    finally:
        cur.close()
        conn.close()
    if not job:
        return api_error(404, f"Job {job_id} not found")
    if not previous:
        return api_error(409, f"Job {job_id} is not running anymore")
    exec_logger.info(f"Job {job_id} cancelled via API by {g.api_user}")
    api_audit("job.cancel", f"job #{job_id}", "while queued" if previous == "planned" else None)
    return jsonify(job)


@bp.route("/api/v1/workflows", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def list_workflows():
    """API: lists all workflows with their last run, optionally by name (?name=…)."""

    name = request.args.get("name", "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        workflows = load_workflow_list(cur)
    finally:
        cur.close()
        conn.close()
    return jsonify([{"id": w["workflow_id"], "name": w["name"], "description": w["description"] or "", "steps": w["steps"],
                     "last_run": {"id": w["run_id"], "status": public_status(w["run_status"])} if w["run_id"] else None}
                    for w in workflows if not name or w["name"].lower() == name.lower()])


@bp.route("/api/v1/workflows/<int:workflow_id>/launch", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def launch_workflow(workflow_id):
    """API: starts a workflow."""

    _, error = launch_body()
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        workflow = load_workflow(cur, workflow_id)
        if not workflow:
            return api_error(404, f"Workflow {workflow_id} not found")
        run_id, error = start_workflow(workflow_id, g.api_user)
        if error:
            return api_error(409, error)
        run = run_to_dict(load_run(cur, run_id))
    finally:
        cur.close()
        conn.close()

    exec_logger.info(f"Workflow #{workflow_id} started as run #{run_id} via API by {g.api_user}")
    api_audit("workflow.launch", f"#{workflow_id}", f"run #{run_id}")
    return accepted(run, url_for("api_jobs.get_workflow_run", run_id=run_id))


@bp.route("/api/v1/workflow_runs/<int:run_id>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def get_workflow_run(run_id):
    """API: returns the status of a workflow run and its steps."""

    conn = get_db()
    cur = conn.cursor()
    try:
        run = load_run(cur, run_id)
    finally:
        cur.close()
        conn.close()
    return jsonify(run_to_dict(run)) if run else api_error(404, f"Workflow run {run_id} not found")


@bp.route("/api/v1/workflow_runs/<int:run_id>/cancel", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
@jobs_allowed
def cancel_run(run_id):
    """API: cancels a running workflow and its jobs."""

    cancelled = cancel_workflow_run(run_id)
    conn = get_db()
    cur = conn.cursor()
    try:
        run = load_run(cur, run_id)
    finally:
        cur.close()
        conn.close()
    if not run:
        return api_error(404, f"Workflow run {run_id} not found")
    if not cancelled:
        return api_error(409, f"Workflow run {run_id} is not running anymore")
    exec_logger.info(f"Workflow run #{run_id} cancelled via API by {g.api_user}")
    api_audit("workflow.cancel", f"run #{run_id}")
    return jsonify(run_to_dict(run))
