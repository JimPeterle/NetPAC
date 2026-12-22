"""Schedules: list, add, edit, pause and delete scheduled scripts, playbooks, templates and workflows."""

import json

from apscheduler.triggers.cron import CronTrigger
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.exceptions import HTTPException

from netpacapp.core.config import PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS, SCRIPTS_DIR
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log, scheduler_logger
from netpacapp.core.validation import forks_info, parse_extra_vars, parse_forks, parse_var_count
from netpacapp.services.repo_files import list_repo_files
from netpacapp.services.scheduling import (SCHEDULE_JOB_COLUMNS, parse_schedule, register_schedule_job,
                                           schedule_owner_allowed, scheduler)
from netpacapp.services.templates import build_template_job
from netpacapp.services.workflows import load_workflow, start_problem
from netpacapp.web.auth import audit, role_required
from netpacapp.web.forms import load_secret_choices, parse_playbook_target
from netpacapp.web.templating import new_design

bp = Blueprint("schedule", __name__)


@bp.route("/schedule")
@login_required
def index():
    """Lists all schedules with the form for new ones."""

    return render_template("schedule.html", **load_schedule_page())


def load_schedule_page():
    """Returns the schedules and the choices of the schedule form (templates, workflows, files, secrets)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT job_id, script_name, user_id, target, variables, is_active, created_at, schedule_expression, credential,
                   use_venv, job_type, template_id, workflow_id
            FROM schedule_jobs ORDER BY created_at DESC
        """)
        jobs = cur.fetchall()

        cur.execute("SELECT template_id, name, job_type FROM playbook_templates ORDER BY name")
        templates = []
        for template_id, name, template_type in cur.fetchall():
            job, error = build_template_job(cur, template_id)
            templates.append({"id": template_id, "name": name, "job_type": template_type or "ansible", "problem": error,
                              "playbook": job["script_name"] if job else "", "target": job["target"] if job else ""})

        cur.execute("SELECT workflow_id FROM workflows ORDER BY name, workflow_id")
        workflows = []
        for (workflow_id,) in cur.fetchall():
            workflow = load_workflow(cur, workflow_id)
            workflows.append({"id": workflow_id, "name": workflow["name"], "steps": len(workflow["nodes"]),
                              "problem": start_problem(cur, workflow)})
    finally:
        cur.close()
        conn.close()

    return {"jobs": jobs, "secrets": load_secret_choices(), "templates": templates,
            "template_names": {t["id"]: t for t in templates},
            "workflows": workflows, "workflow_names": {w["id"]: w for w in workflows},
            "scripts": list_repo_files(SCRIPTS_DIR, ('.py',)),
            "playbooks": list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)}


def schedule_edit_data(job):
    """Returns a schedule row as the values the schedule form is filled with (as the list of the old design does)."""

    return {"id": job[0], "job_type": job[10] or "python", "script_name": job[1], "target": job[3] or "",
            "schedule": job[7], "variables": json.loads(job[4]) if job[4] else {},
            "secrets": json.loads(job[8]) if job[8] else {}, "use_venv": job[9],
            "template_id": job[11], "workflow_id": job[12]}


@bp.route("/schedule/new")
@login_required
@role_required("operator")
def new_page():
    """Page to add a schedule (new design); the old design adds schedules in a dialog."""

    if not new_design():
        return redirect(url_for("schedule.index"))
    return render_template("schedule_form_new.html", schedule=None, **load_schedule_page())


@bp.route("/schedule/edit/<int:cron_id>")
@login_required
@role_required("operator")
def edit_page(cron_id):
    """Page to edit a schedule (new design); the old design edits schedules in a dialog."""

    if not new_design():
        return redirect(url_for("schedule.index"))
    data = load_schedule_page()
    job = next((job for job in data["jobs"] if job[0] == cron_id), None)
    if job is None:
        abort(404)
    return render_template("schedule_form_new.html", schedule=schedule_edit_data(job), **data)


def back_to_form(cron_id=None):
    """Where a schedule form goes after an error: back to its page in the new design, else to the list."""

    if new_design():
        return redirect(url_for("schedule.edit_page", cron_id=cron_id) if cron_id else url_for("schedule.new_page"))
    return redirect(url_for("schedule.index"))


def parse_schedule_form(form):
    """Reads and validates the schedule form; returns (data, error)."""

    job_type = form.get("job_type", "python").strip()
    script_name = form.get("script_name", "").strip()
    target = form.get("target", "").strip()
    schedule_type = form.get("schedule_type", "").strip()
    secret_1 = form.get("secret_1", "").strip()
    secret_2 = form.get("secret_2", "").strip()
    secret_3 = form.get("secret_3", "").strip()

    if job_type not in ("python", "ansible", "workflow"):
        return None, "Invalid job type"

    template_id = workflow_id = None
    if job_type == "workflow":
        try:
            workflow_id = int(form.get("workflow_id", ""))
        except ValueError:
            return None, "Please select a workflow"
        # short name for logs and the lock in trigger_schedule_job(); the pages show the current workflow name
        script_name, target, variables, use_venv = f"workflow #{workflow_id}", "", "{}", 0
        secret_1 = secret_2 = secret_3 = ""
    elif form.get("source") == "template":
        try:
            template_id = int(form.get("template_id", ""))
        except ValueError:
            return None, "Please select a template"
        script_name, target, variables, use_venv = "template", "", "{}", 0
    elif job_type == "ansible":
        target, error = parse_playbook_target(form)
        if error:
            return None, error
        forks, error = parse_forks(form.get("forks"))
        if error:
            return None, error
        extra_vars = parse_extra_vars(form.get("extra_vars_raw", ""))
        variables = json.dumps({"extra_vars": extra_vars, **forks_info(forks)})
        use_venv = 0
    else:
        var_count = parse_var_count(form.get("varCount"))
        vars_dict = {"varCount": var_count}
        for i in range(1, var_count + 1):
            vars_dict[f"variable{i}"] = form.get(f"variable{i}", "").strip()
        variables = json.dumps(vars_dict)
        use_venv = 1 if form.get("use_venv") == "on" else 0

    secrets_json = json.dumps({
        "secret_1": secret_1,
        "secret_2": secret_2,
        "secret_3": secret_3
    })

    if schedule_type == "hourly":
        schedule = "0 * * * *"
    elif schedule_type == "daily":
        hour = form.get("hour", "0")
        minute = form.get("minute", "0")
        schedule = f"{minute} {hour} * * *"
    elif schedule_type == "weekly":
        hour = form.get("hour", "0")
        minute = form.get("minute", "0")
        weekday = form.get("weekday", "0")
        schedule = f"{minute} {hour} * * {weekday}"
    elif schedule_type == "custom":
        schedule = form.get("schedule", "").strip()
    else:
        return None, "Invalid schedule type"

    if not script_name or not schedule:
        return None, "Script/Playbook and schedule are required"

    try:
        if len(schedule.split()) != 5:
            raise ValueError("expected 5 fields")
        CronTrigger(**parse_schedule(schedule))
    except Exception as e:
        return None, f"Invalid schedule '{schedule}': {e}"

    return {"job_type": job_type, "script_name": script_name, "target": target, "schedule": schedule,
            "variables": variables, "secrets_json": secrets_json, "use_venv": use_venv, "template_id": template_id,
            "workflow_id": workflow_id}, None


def check_schedule_workflow(data):
    """Returns why the workflow of a schedule can't be started, or None."""

    if not data["workflow_id"]:
        return None
    conn = get_db()
    cur = conn.cursor()
    try:
        workflow = load_workflow(cur, data["workflow_id"])
        return start_problem(cur, workflow) if workflow else "Workflow not found"
    finally:
        cur.close()
        conn.close()


def apply_schedule_template(data):
    """Fills a schedule that runs a template with the template's playbook, target and secrets; returns an error or None."""

    if not data["template_id"]:
        return None
    conn = get_db()
    cur = conn.cursor()
    try:
        job, error = build_template_job(cur, data["template_id"])
    finally:
        cur.close()
        conn.close()
    if error:
        return error
    if job["job_type"] != data["job_type"]:
        return f"Template '{job['name']}' is for {'Ansible playbooks' if job['job_type'] == 'ansible' else 'Python scripts'}"
    data.update(script_name=job["script_name"], target=job["target"], secrets_json=job["secrets_json"],
                use_venv=int(job["use_venv"]), variables=json.dumps({"template": job["name"]}))
    return None


@bp.route("/schedule/add", methods=["POST"])
@login_required
@role_required("operator")
def add():
    """Creates a schedule and registers it in the scheduler."""

    data, error = parse_schedule_form(request.form)
    error = error or check_schedule_workflow(data) or apply_schedule_template(data)
    if error:
        flash(error, "danger")
        return back_to_form()
    job_type, script_name, target, schedule = data["job_type"], data["script_name"], data["target"], data["schedule"]
    variables, secrets_json, use_venv = data["variables"], data["secrets_json"], data["use_venv"]

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            INSERT INTO schedule_jobs 
            (script_name, user_id, target, schedule_expression, variables, credential, is_active, created_at, use_venv, job_type,
             template_id, workflow_id)
            VALUES (%s, %s, %s, %s, %s, %s, TRUE, NOW(), %s, %s, %s, %s)
        """, (script_name, current_user.id, target, schedule, variables, secrets_json, use_venv, job_type, data["template_id"],
              data["workflow_id"]))
        cron_id = cur.lastrowid

        register_schedule_job(cron_id, script_name, current_user.id, target, variables,
                              secrets_json, use_venv, job_type, schedule)
        conn.commit()
        logger.info(f"Schedule #{sanitize_log(cron_id)} ({sanitize_log(script_name)}, '{sanitize_log(schedule)}') added by {current_user.id}")
        audit("schedule.create", script_name, f"#{cron_id}, {schedule}")
        flash("Schedule added", "success")

    except Exception as e:
        logger.error(f"Error adding schedule: {e}")
        conn.rollback()
        flash("Error adding schedule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule.index"))


@bp.route("/schedule/edit/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit(cron_id):
    """Changes a schedule; an active schedule is re-registered with the new settings."""

    data, error = parse_schedule_form(request.form)
    error = error or check_schedule_workflow(data) or apply_schedule_template(data)
    if error:
        flash(error, "danger")
        return back_to_form(cron_id)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT user_id, is_active FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        row = cur.fetchone()
        if not row:
            abort(404)
        owner, is_active = row

        conn.begin()
        cur.execute("""
            UPDATE schedule_jobs
            SET script_name = %s, target = %s, schedule_expression = %s, variables = %s,
                credential = %s, use_venv = %s, job_type = %s, template_id = %s, workflow_id = %s
            WHERE job_id = %s
        """, (data["script_name"], data["target"], data["schedule"], data["variables"],
              data["secrets_json"], data["use_venv"], data["job_type"], data["template_id"], data["workflow_id"], cron_id))
        if is_active:
            register_schedule_job(cron_id, data["script_name"], owner, data["target"], data["variables"],
                                  data["secrets_json"], data["use_venv"], data["job_type"], data["schedule"])
        conn.commit()
        logger.info(f"Schedule #{sanitize_log(cron_id)} ({sanitize_log(data['script_name'])}, '{sanitize_log(data['schedule'])}') changed by {current_user.id}")
        audit("schedule.edit", data["script_name"], f"#{cron_id}, {data['schedule']}")
        flash("Schedule saved", "success")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error changing schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
        flash("Error saving schedule", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule.index"))


@bp.route("/schedule/toggle/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def toggle(cron_id):
    """Activates or deactivates a schedule."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT is_active, user_id FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        row = cur.fetchone()

        if not row:
            abort(404)

        new_status = not row[0]
        cur.execute("UPDATE schedule_jobs SET is_active = %s WHERE job_id = %s", (new_status, cron_id))
        if new_status and not schedule_owner_allowed(cur, row[1]):
            cur.execute("UPDATE schedule_jobs SET user_id = %s WHERE job_id = %s", (current_user.id, cron_id))
            audit("schedule.owner", f"#{cron_id}", f"{row[1]} -> {current_user.id}")
            flash(f"The previous owner ({row[1]}) is no longer an operator — the schedule now runs as {current_user.id}", "warning")
        conn.commit()

        if new_status:
            cur.execute(f"SELECT {SCHEDULE_JOB_COLUMNS} FROM schedule_jobs WHERE job_id = %s", (cron_id,))
            register_schedule_job(*cur.fetchone())
        else:
            try:
                scheduler.remove_job(str(cron_id))
                scheduler_logger.info(f"Job {sanitize_log(cron_id)} removed from scheduler")
            except Exception as e:
                scheduler_logger.error(f"Could not remove job {sanitize_log(cron_id)}: {sanitize_log(e)}")

        logger.info(f"Schedule #{sanitize_log(cron_id)} {'activated' if new_status else 'deactivated'} by {current_user.id}")
        audit("schedule.toggle", f"#{cron_id}", "activated" if new_status else "deactivated")
        flash("Schedule updated", "success")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error toggling schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule.index"))


@bp.route("/schedule/delete/<int:cron_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete(cron_id):
    """Deletes a schedule."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("DELETE FROM schedule_jobs WHERE job_id = %s", (cron_id,))
        conn.commit()

        try:
            scheduler.remove_job(str(cron_id))
        except Exception:
            # the schedule is not registered (any more), nothing to remove
            pass

        logger.info(f"Schedule #{sanitize_log(cron_id)} deleted by {current_user.id}")
        audit("schedule.delete", f"#{cron_id}")
        flash("Schedule deleted", "success")

    except Exception as e:
        logger.error(f"Error deleting schedule {sanitize_log(cron_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("schedule.index"))
