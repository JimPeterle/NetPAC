"""Job history: list, job details with live output, rerun of failed hosts, cancel and text export."""

import json
import re

from flask import Blueprint, abort, flash, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, sanitize_log
from netpacapp.core.validation import forks_info
from netpacapp.services.job_queue import decode_payload, enqueue_job, read_job_output
from netpacapp.services.job_runner import cancel_job
from netpacapp.web.auth import audit, role_required
from netpacapp.web.templating import new_design

bp = Blueprint("history", __name__)


JOBS_PER_PAGE = 100


def job_filter(mode, search):
    """Returns the WHERE clause and its parameters for a type (python, ansible, anything else: all) and a search text."""

    where_parts = []
    params = []

    if mode == "python":
        where_parts.append("(job_type IS NULL OR job_type = 'python')")
    elif mode == "ansible":
        where_parts.append("job_type = %s")
        params.append(mode)

    if search:
        where_parts.append("""(
            CAST(job_id AS CHAR) LIKE %s
            OR script_name LIKE %s
            OR target LIKE %s
            OR status LIKE %s
            OR CAST(started_at AS CHAR) LIKE %s
            OR CAST(duration AS CHAR) LIKE %s
        )""")
        params += [f"%{search}%"] * 6

    return ("WHERE " + " AND ".join(where_parts)) if where_parts else "", params


def load_job_list(cur, mode, search, page):
    """Returns one page of the job list with the values its template needs."""

    where_clause, params = job_filter(mode, search)
    cur.execute(f"SELECT COUNT(*) FROM history_jobs {where_clause}", params)
    total_jobs = cur.fetchone()[0]

    cur.execute(f"""
        SELECT job_id, script_name, target, status, started_at, finished_at, duration, job_type, ansible_dry_run
        FROM history_jobs
        {where_clause}
        ORDER BY job_id DESC
        LIMIT %s OFFSET %s
    """, params + [JOBS_PER_PAGE, (page - 1) * JOBS_PER_PAGE])

    jobs = [{
        'job_id': row[0],
        'script_name': row[1],
        'target': row[2],
        'status': row[3],
        'started_at': row[4],
        'finished_at': row[5],
        'duration': row[6],
        'job_type': row[7] if row[7] else 'python',
        'dry_run': bool(row[8])
    } for row in cur.fetchall()]

    return {"jobs": jobs, "page": page, "total_pages": max(1, (total_jobs + JOBS_PER_PAGE - 1) // JOBS_PER_PAGE),
            "total_jobs": total_jobs, "search": search, "mode": mode}


def page_of_job(cur, mode, search, job_id):
    """Returns the page of the job list on which a job is."""

    where_clause, params = job_filter(mode, search)
    cur.execute(f"SELECT COUNT(*) FROM history_jobs {where_clause} {'AND' if where_clause else 'WHERE'} job_id > %s", params + [job_id])
    return cur.fetchone()[0] // JOBS_PER_PAGE + 1


@bp.route("/history")
@login_required
def index():
    """Job history with search and pagination."""

    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("search", "").strip()
    mode = request.args.get("mode", "all" if new_design() else "python").strip()

    conn = get_db()
    cur = conn.cursor()
    try:
        job_list = load_job_list(cur, mode, search, page)
        if not new_design():
            return render_template("history.html", **job_list)
        if request.args.get("part") == "list":
            return render_template("_design_history_list.html", **job_list, selected=request.args.get("job", type=int))
        # the new design shows the list and a job side by side: the newest one until another one is chosen
        shown = load_job(cur, job_list["jobs"][0]["job_id"]) if job_list["jobs"] else None
        return render_template("history_new.html", **job_list, **(shown or {}), chosen=False)
    finally:
        cur.close()
        conn.close()


def load_job(cur, job_id):
    """Returns a job and its results per host for the detail page, or None."""

    cur.execute("""
        SELECT job_id, script_name, user_id, target, variables, status,
            output, started_at, finished_at, duration, credential, job_type, ansible_dry_run
        FROM history_jobs
        WHERE job_id = %s
    """, (job_id,))
    row = cur.fetchone()
    if not row:
        return None

    job = {
        'job_id': row[0],
        'script_name': row[1],
        'user_id': row[2],
        'target': row[3],
        'variables': json.loads(row[4]) if row[4] else None,
        'status': row[5],
        'output': row[6],
        'started_at': row[7],
        'finished_at': row[8],
        'duration': row[9],
        'secrets': json.loads(row[10]) if row[10] else None,
        'job_type': row[11] or 'python',
        'dry_run': bool(row[12])
    }

    hosts = parse_play_recap(job['output']) if job['job_type'] == 'ansible' and job['status'] != 'running' else []
    hosts.sort(key=lambda h: (-(h['failed'] + h['unreachable']), -h['changed'], h['host']))
    return {"job": job, "hosts": hosts, "failed_hosts": [h['host'] for h in hosts if h['failed'] or h['unreachable']]}


@bp.route("/history/<int:job_id>")
@login_required
def detail(job_id):
    """Details and output of one job."""

    conn = get_db()
    cur = conn.cursor()
    try:
        shown = load_job(cur, job_id)
        if not shown:
            abort(404)
        if not new_design():
            return render_template("history_detail.html", **shown)
        mode = request.args.get("mode", "all").strip()
        search = request.args.get("search", "").strip()
        page = request.args.get("page", type=int) or page_of_job(cur, mode, search, job_id)
        return render_template("history_new.html", **load_job_list(cur, mode, search, max(1, page)), **shown, chosen=True)
    finally:
        cur.close()
        conn.close()


RECAP_LINE_RE = re.compile(
    r"^(?P<host>\S+)\s*:\s*ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)\s+unreachable=(?P<unreachable>\d+)"
    r"\s+failed=(?P<failed>\d+)(?:\s+skipped=(?P<skipped>\d+))?(?:\s+rescued=(?P<rescued>\d+))?(?:\s+ignored=(?P<ignored>\d+))?"
)


def parse_play_recap(output):
    """Returns the per-host results from the PLAY RECAP of an Ansible output."""

    text = ANSI_ESCAPE_RE.sub("", output or "")
    start = text.rfind("PLAY RECAP")
    if start == -1:
        return []
    results = []
    for line in text[start:].splitlines()[1:]:
        match = RECAP_LINE_RE.match(line.strip())
        if match:
            values = match.groupdict()
            results.append({"host": values.pop("host"), **{k: int(v or 0) for k, v in values.items()}})
    return results


@bp.route("/history/<int:job_id>/rerun_failed", methods=["POST"])
@login_required
@role_required("operator")
def rerun_failed(job_id):
    """Starts the playbook of a job again, limited to the hosts that failed or were unreachable."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT script_name, variables, credential, job_type, ansible_dry_run, status, output, run_payload
            FROM history_jobs WHERE job_id = %s
        """, (job_id,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if not row:
        abort(404)

    script_name, variables_raw, credential, job_type, dry_run, status, output, payload_raw = row
    if job_type != 'ansible' or status in ('running', 'planned'):
        flash("Only finished playbook jobs can be re-run for failed hosts", "warning")
        return redirect(url_for("history.detail", job_id=job_id))

    variables = json.loads(variables_raw) if variables_raw else {}
    # values from earlier workflow steps; the re-run itself is not part of the workflow
    workflow_vars = variables.get("workflow_vars")
    if variables.get("redacted_fields"):
        try:
            payload = decode_payload(payload_raw) if payload_raw else {}
            extra_vars_str = payload.get("extra_vars", "") if payload_raw else None
            workflow_vars = payload.get("workflow_vars")
        except Exception:
            extra_vars_str = None
        if extra_vars_str is None:
            flash("The hidden password values of this job are no longer available — start it again instead", "warning")
            return redirect(url_for("history.detail", job_id=job_id))
    else:
        extra_vars = variables.get("extra_vars") or {}
        extra_vars_str = json.dumps(extra_vars) if extra_vars else ""

    failed_hosts = [h['host'] for h in parse_play_recap(output) if h['failed'] or h['unreachable']]
    if not failed_hosts:
        flash("This job has no failed or unreachable hosts", "warning")
        return redirect(url_for("history.detail", job_id=job_id))

    target = ",".join(failed_hosts)
    # the new job is not a step of the workflow run
    shown = {k: v for k, v in variables.items() if k not in ("workflow", "workflow_run")}
    payload = {"extra_vars": extra_vars_str, "workflow_vars": workflow_vars or None,
               "untrusted_vars": variables.get("untrusted_vars"), **forks_info(variables.get("forks"))}
    new_job_id = enqueue_job(script_name, current_user.id, target, json.dumps({**shown, "rerun_of": job_id}), credential,
                             'ansible', payload, dry_run)

    exec_logger.info(f"Playbook '{sanitize_log(script_name)}' re-run for failed hosts of job #{sanitize_log(job_id)} queued as job #{sanitize_log(new_job_id)} by {current_user.id}")
    audit("job.rerun_failed", script_name, f"job #{new_job_id} from #{job_id}: {target}")
    flash(f"Re-run of {len(failed_hosts)} failed host(s) queued as job #{new_job_id}", "success")
    return redirect(url_for("history.detail", job_id=new_job_id))


@bp.route("/history/<int:job_id>/status")
@login_required
def job_status(job_id):
    """Returns status and output of a job as JSON (live view)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        result = read_job_output(cur, job_id, max(0, request.args.get("offset", 0, type=int)))
    finally:
        cur.close()
        conn.close()
    return result or ({"error": "not found"}, 404)


@bp.route("/history/<int:job_id>/cancel", methods=["POST"])
@login_required
@role_required("operator")
def cancel(job_id):
    """Stops a running job or removes a queued one from the queue."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT job_id FROM history_jobs WHERE job_id = %s", (job_id,))
        if not cur.fetchone():
            abort(404)
    finally:
        cur.close()
        conn.close()

    previous = cancel_job(job_id)
    if not previous:
        flash(f"Job #{job_id} is not running anymore", "warning")
    elif previous == "planned":
        exec_logger.info(f"Queued job {sanitize_log(job_id)} cancelled by {current_user.id}")
        audit("job.cancel", f"job #{job_id}", "while queued")
        flash(f"Job #{job_id} removed from the queue", "success")
    else:
        exec_logger.info(f"Job {sanitize_log(job_id)} cancelled by {current_user.id}")
        audit("job.cancel", f"job #{job_id}")
        flash(f"Job #{job_id} cancelled — the executor stops its process within a few seconds", "success")
    return redirect(url_for("history.detail", job_id=job_id))


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@bp.route('/export_history_txt/<int:job_id>')
@login_required
def export_txt(job_id):
    """Downloads the output of a job as a text file."""

    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("SELECT script_name, output FROM history_jobs WHERE job_id = %s", (job_id,))
    row = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if not row:
        abort(404)
    
    script_name, output = row
    
    output = ANSI_ESCAPE_RE.sub("", output or "") or "No output available."
    
    name = secure_filename(script_name)
    safe_name = name.replace(".py", "")
    filename = f"{safe_name}_{job_id}.txt"

    response = make_response(output)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    return response
