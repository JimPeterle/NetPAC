"""Job templates (script or playbook with fixed settings and survey fields): list, create, edit, delete and launch."""

import json

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.config import PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS, SCRIPTS_DIR
from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, logger, sanitize_log
from netpacapp.core.validation import MAX_SCRIPT_VARS, parse_forks
from netpacapp.services.job_queue import enqueue_job
from netpacapp.services.repo_files import list_repo_files
from netpacapp.services.scheduling import scheduler
from netpacapp.services.survey import parse_template_fields
from netpacapp.services.templates import build_template_job, load_template_fields, save_template_fields
from netpacapp.web.auth import audit, role_required
from netpacapp.web.forms import load_secret_choices, parse_playbook_target
from netpacapp.web.templating import new_design

bp = Blueprint("templates", __name__)


@bp.route("/playbook_templates")
@login_required
def index():
    """Lists the templates of the current mode (Python scripts or Ansible playbooks); the new design lists all."""

    if new_design():
        # the new design shows Python and Ansible templates in one list
        return render_template("templates_new.html", templates=load_templates(None), secrets=load_secret_choices(),
                               scripts=list_repo_files(SCRIPTS_DIR, ('.py',)),
                               playbooks=list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS))

    mode = request.args.get("mode", "python")
    if mode not in ("python", "ansible"):
        mode = "python"
    files = list_repo_files(SCRIPTS_DIR, ('.py',)) if mode == "python" else list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS)
    return render_template("playbook_templates.html", templates=load_templates(mode), mode=mode,
                           playbooks=files, secrets=load_secret_choices())


def load_templates(job_type):
    """Returns the templates of one type ("python" or "ansible", None for all) with fields, schedules and workflows."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT template_id, name, description, playbook_path, target, extra_vars, secret_1, secret_2, secret_3,
                   created_at, created_by, script_args, use_venv, forks, COALESCE(job_type, 'ansible')
            FROM playbook_templates WHERE %s IS NULL OR COALESCE(job_type, 'ansible') = %s ORDER BY name
        """, (job_type, job_type))
        rows = cur.fetchall()
        templates = [dict(zip(['template_id', 'name', 'description', 'playbook_path', 'target', 'extra_vars', 'secret_1',
                               'secret_2', 'secret_3', 'created_at', 'created_by', 'script_args', 'use_venv', 'forks',
                               'job_type'], row)) for row in rows]
        cur.execute("SELECT template_id, job_id, schedule_expression FROM schedule_jobs WHERE template_id IS NOT NULL")
        schedules_by_template = {}
        for template_id, job_id, expression in cur.fetchall():
            schedules_by_template.setdefault(template_id, []).append(f"#{job_id} ({expression})")
        cur.execute("""
            SELECT DISTINCT n.template_id, w.name FROM workflow_nodes n
            JOIN workflows w ON w.workflow_id = n.workflow_id WHERE n.template_id IS NOT NULL ORDER BY w.name
        """)
        workflows_by_template = {}
        for template_id, workflow_name in cur.fetchall():
            workflows_by_template.setdefault(template_id, []).append(workflow_name)
        for template in templates:
            template['workflows'] = workflows_by_template.get(template['template_id'], [])
            template['fields'] = load_template_fields(cur, template['template_id'])
            template['schedules'] = schedules_by_template.get(template['template_id'], [])
    finally:
        cur.close()
        conn.close()
    return templates


def parse_template_form(form):
    """Reads type, target, fixed values and venv of the template form; returns (data, error)."""

    job_type = form.get("job_type", "ansible")
    if job_type not in ("python", "ansible"):
        return None, "Invalid template type"
    if job_type == "ansible":
        target, error = parse_playbook_target(form)
        if error:
            return None, error
        forks, error = parse_forks(form.get("forks"))
        if error:
            return None, error
        return {"job_type": job_type, "target": target, "extra_vars": form.get("extra_vars", "").strip(),
                "script_args": None, "use_venv": 0, "forks": forks}, None
    script_args = "\n".join(line.strip() for line in form.get("script_args", "").splitlines() if line.strip())
    if len(script_args.splitlines()) > MAX_SCRIPT_VARS:
        return None, f"At most {MAX_SCRIPT_VARS} arguments are allowed"
    return {"job_type": job_type, "target": form.get("target", "").strip(), "extra_vars": "",
            "script_args": script_args, "use_venv": 1 if form.get("use_venv") == "on" else 0, "forks": None}, None


def template_values(template=None, form=None, kind="python"):
    """Returns the values of the template page: of a saved template, of a form sent back after an error, or empty."""

    if form is not None:
        try:
            fields = json.loads(form.get("fields_json") or "[]")
        except ValueError:
            fields = []
        return {"name": form.get("name", ""), "description": form.get("description", ""),
                "file": form.get("playbook_path", ""), "kind": form.get("job_type", kind),
                "target": form.get("target", ""), "run_local": form.get("run_local") == "on",
                "extra_vars": form.get("extra_vars", ""), "script_args": form.get("script_args", ""),
                "use_venv": form.get("use_venv") == "on", "forks": form.get("forks", ""),
                "secrets": [form.get(f"secret_{n}", "") for n in (1, 2, 3)],
                "fields": fields if isinstance(fields, list) else []}
    if template is not None:
        local = template["job_type"] == "ansible" and template["target"] == "localhost"
        return {"name": template["name"], "description": template["description"] or "", "file": template["playbook_path"],
                "kind": template["job_type"], "target": "" if local else template["target"] or "", "run_local": local,
                "extra_vars": template["extra_vars"] or "", "script_args": template["script_args"] or "",
                "use_venv": bool(template["use_venv"]), "forks": template["forks"] or "",
                "secrets": [template[f"secret_{n}"] or "" for n in (1, 2, 3)], "fields": template["fields"]}
    return {"name": "", "description": "", "file": "", "kind": kind, "target": "", "run_local": False, "extra_vars": "",
            "script_args": "", "use_venv": False, "forks": "", "secrets": ["", "", ""], "fields": []}


def render_template_page(template_id=None, values=None):
    """Shows the page to add (template_id None) or edit a template in the new design."""

    template = None
    if template_id is not None:
        template = next((t for t in load_templates(None) if t["template_id"] == template_id), None)
        if template is None:
            abort(404)
    if values is None:
        kind = request.args.get("kind")
        values = template_values(template, kind=kind if kind in ("python", "ansible") else "python")
    return render_template("template_form_new.html", template=template, values=values, secrets=load_secret_choices(),
                           scripts=list_repo_files(SCRIPTS_DIR, ('.py',)),
                           playbooks=list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS))


def form_error(error, mode, template_id=None):
    """Answers a template form with an error: the new design shows the page again with the values, the old the list."""

    flash(error, "danger")
    if new_design():
        return render_template_page(template_id, template_values(form=request.form, kind=mode))
    return redirect(url_for("templates.index", mode=mode))


@bp.route("/playbook_templates/new")
@login_required
@role_required("operator")
def new_page():
    """Page to add a template (new design); the old design adds templates in a dialog."""

    if not new_design():
        return redirect(url_for("templates.index"))
    return render_template_page()


@bp.route("/playbook_templates/edit/<int:template_id>")
@login_required
@role_required("operator")
def edit_page(template_id):
    """Page to edit a template (new design); the old design edits templates in a dialog."""

    if not new_design():
        return redirect(url_for("templates.index"))
    return render_template_page(template_id)


@bp.route("/playbook_templates/create", methods=["POST"])
@login_required
@role_required("operator")
def create():
    """Creates a script or playbook template."""

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    playbook_path = request.form.get("playbook_path", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    data, error = parse_template_form(request.form)
    mode = data["job_type"] if data else "ansible"
    if not error and (not name or not playbook_path):
        error = "Name and " + ("script" if mode == "python" else "playbook") + " are required"
    if error:
        return form_error(error, mode)
    target, extra_vars = data["target"], data["extra_vars"]

    fields, error = parse_template_fields(request.form.get("fields_json"))
    if error:
        return form_error(error, mode)

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            INSERT INTO playbook_templates
            (name, description, playbook_path, job_type, target, extra_vars, script_args, use_venv, forks,
             secret_1, secret_2, secret_3, created_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (name, description, playbook_path, mode, target, extra_vars, data["script_args"], data["use_venv"], data["forks"],
              secret_1, secret_2, secret_3, current_user.id))
        save_template_fields(cur, cur.lastrowid, fields)
        conn.commit()
        logger.info(f"Template '{sanitize_log(name)}' ({sanitize_log(playbook_path)}) created by {current_user.id}")
        audit("template.create", name, f"playbook: {playbook_path}")
        flash(f"Template '{name}' created", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to create template: {e}")
        flash("Failed to create template", "danger")
        failed = True
    else:
        failed = False
    finally:
        cur.close()
        conn.close()

    if failed and new_design():
        return render_template_page(None, template_values(form=request.form, kind=mode))
    return redirect(url_for("templates.index", mode=mode))


@bp.route("/playbook_templates/edit/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit(template_id):
    """Updates a script or playbook template."""

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    playbook_path = request.form.get("playbook_path", "").strip()
    secret_1 = request.form.get("secret_1", "").strip()
    secret_2 = request.form.get("secret_2", "").strip()
    secret_3 = request.form.get("secret_3", "").strip()

    data, error = parse_template_form(request.form)
    mode = data["job_type"] if data else "ansible"
    if not error and (not name or not playbook_path):
        error = "Name and " + ("script" if mode == "python" else "playbook") + " are required"
    if error:
        return form_error(error, mode, template_id)
    target, extra_vars = data["target"], data["extra_vars"]

    fields, error = parse_template_fields(request.form.get("fields_json"))
    if error:
        return form_error(error, mode, template_id)

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("""
            UPDATE playbook_templates
            SET name=%s, description=%s, playbook_path=%s, job_type=%s, target=%s,
                extra_vars=%s, script_args=%s, use_venv=%s, forks=%s, secret_1=%s, secret_2=%s, secret_3=%s
            WHERE template_id=%s
        """, (name, description, playbook_path, mode, target, extra_vars, data["script_args"], data["use_venv"], data["forks"],
              secret_1, secret_2, secret_3, template_id))
        save_template_fields(cur, template_id, fields)
        conn.commit()
        logger.info(f"Template {sanitize_log(template_id)} ('{sanitize_log(name)}') updated by {current_user.id}")
        audit("template.update", name, f"playbook: {playbook_path}")
        flash(f"Template '{name}' updated", "success")
        cur.execute("SELECT COUNT(*) FROM schedule_jobs WHERE template_id = %s", (template_id,))
        linked = cur.fetchone()[0]
        if linked:
            _, problem = build_template_job(cur, template_id)
            if problem:
                flash(f"{linked} schedule(s) use this template and will be skipped: {problem}", "warning")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to update template {sanitize_log(template_id)}: {sanitize_log(e)}")
        flash("Failed to update template", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("templates.index", mode=mode))


@bp.route("/playbook_templates/delete/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete(template_id):
    """Deletes a playbook template and the schedules that run it."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT job_id FROM schedule_jobs WHERE template_id = %s", (template_id,))
        schedule_ids = [row[0] for row in cur.fetchall()]
        cur.execute("DELETE FROM schedule_jobs WHERE template_id = %s", (template_id,))
        cur.execute("DELETE FROM playbook_templates WHERE template_id = %s", (template_id,))
        conn.commit()
        for schedule_id in schedule_ids:
            try:
                scheduler.remove_job(str(schedule_id))
            except Exception:
                # the schedule is not registered (any more), nothing to remove
                pass
        logger.info(f"Template {sanitize_log(template_id)} deleted by {current_user.id}" + (f" with schedules {sanitize_log(schedule_ids)}" if schedule_ids else ""))
        audit("template.delete", f"#{template_id}", f"{len(schedule_ids)} schedule(s) deleted" if schedule_ids else None)
        flash("Template deleted" + (f" together with {len(schedule_ids)} schedule(s)" if schedule_ids else ""), "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to delete template: {e}")
        flash("Failed to delete template", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("templates.index"))


@bp.route("/playbook_templates/launch/<int:template_id>", methods=["POST"])
@login_required
@role_required("operator")
def launch(template_id):
    """Starts a script or playbook from a template as a background job."""

    dry_run = request.form.get("dry_run") == "on"

    conn = get_db()
    cur = conn.cursor()
    try:
        job, error = build_template_job(cur, template_id, request.form)
        cur.execute("SELECT job_type FROM playbook_templates WHERE template_id = %s", (template_id,))
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    mode = row[0] if row and row[0] else "ansible"
    if error:
        flash(error, "danger")
        return redirect(url_for("templates.index", mode=mode))
    dry_run = dry_run and job["job_type"] == "ansible"

    try:
        job_id = enqueue_job(job["script_name"], current_user.id, job["target"], job["variables"], job["secrets_json"],
                             job["job_type"], job["payload"], dry_run)
    except Exception as e:
        logger.error(f"Failed to queue template job: {e}")
        flash("Failed to launch template", "danger")
        return redirect(url_for("templates.index", mode=mode))

    name = job["name"]
    exec_logger.info(f"Template '{sanitize_log(name)}' queued as job #{job_id} by {current_user.id}" + (" (dry run)" if dry_run else ""))
    audit("template.launch", name, f"job #{job_id}" + (" (dry run)" if dry_run else ""))
    flash(f"Template '{name}' queued {'(Dry Run) ' if dry_run else ''}(Job #{job_id})", "success")
    return redirect(url_for("history.index", mode=job["job_type"]))
