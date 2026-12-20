"""Preview of the new design: /design/new switches it on in this browser, /design/old switches it off.

No page links to it. The preview consists of this file, static/design-new.css, static/design-new.js,
static/design-login.svg, the templates _design*.html and *_new.html, and tests/test_design.py. The other files use it
through new_design() in Python and {% if new_design %} in templates, "design" in web/factory.py and the tests named
test_new_design_… in test_pages.py.
"""

from datetime import date, datetime, timedelta

from flask import Blueprint, abort, jsonify, redirect, request, url_for
from flask_login import login_required

from netpacapp.core.config import PLAYBOOK_EXTENSIONS, PLAYBOOKS_DIR, SCRIPTS_DIR
from netpacapp.core.db import get_db
from netpacapp.services.repo_files import list_repo_files
from netpacapp.web.templating import DESIGN_COOKIE

bp = Blueprint("design", __name__)

DESIGN_COOKIE_SECONDS = 180 * 24 * 3600

SEARCH_LIMIT = 5


@bp.route("/design/<name>")
@login_required
def switch(name):
    """Switches the design of this browser and opens the dashboard."""

    if name not in ("new", "old"):
        abort(404)
    response = redirect(url_for("dashboard.index"))
    if name == "new":
        response.set_cookie(DESIGN_COOKIE, "new", max_age=DESIGN_COOKIE_SECONDS, secure=True, httponly=True, samesite="Lax")
    else:
        response.delete_cookie(DESIGN_COOKIE, secure=True, httponly=True, samesite="Lax")
    return response


# --------------------
#   Search
# --------------------
def file_results(files, text, endpoint):
    """Returns the search results for scripts or playbooks."""

    return [{"name": path, "hint": "", "url": url_for(endpoint, subpath=path)}
            for path in files if text.lower() in path.lower()][:SEARCH_LIMIT]


@bp.route("/design/search")
@login_required
def search():
    """Searches hosts, groups, workflows, templates, files and jobs; answers [{title, items: [{name, hint, url}]}]."""

    text = request.args.get("q", "").strip()[:100]
    if len(text) < 2:
        return jsonify([])
    # ! as escape character: a backslash is treated differently depending on the SQL mode
    like = "%" + text.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"

    conn = get_db()
    cur = conn.cursor()
    try:
        def rows(sql, *params):
            """Returns the first rows of a query."""

            cur.execute(f"{sql} LIMIT {SEARCH_LIMIT}", params)
            return cur.fetchall()

        hosts = [{"name": name, "hint": description or "", "url": url_for("hosts.index", host=name)} for name, description in rows(
            "SELECT hostname, description FROM hosts WHERE hostname LIKE %s ESCAPE '!' OR description LIKE %s ESCAPE '!' "
            "ORDER BY hostname", like, like)]
        groups = [{"name": name, "hint": "", "url": url_for("hosts.by_group", group_id=group_id)} for group_id, name in rows(
            "SELECT group_id, name FROM host_groups WHERE name LIKE %s ESCAPE '!' ORDER BY name", like)]
        workflows = [{"name": name, "hint": "", "url": url_for("workflows.edit", workflow_id=workflow_id)} for workflow_id, name in rows(
            "SELECT workflow_id, name FROM workflows WHERE name LIKE %s ESCAPE '!' ORDER BY name", like)]
        templates = [{"name": name, "hint": path, "url": url_for("templates.index", mode=job_type)} for name, path, job_type in rows(
            "SELECT name, playbook_path, COALESCE(job_type, 'ansible') FROM playbook_templates "
            "WHERE name LIKE %s ESCAPE '!' OR playbook_path LIKE %s ESCAPE '!' ORDER BY name", like, like)]
        number = int(text.lstrip("#")) if text.lstrip("#").isdecimal() and len(text) < 12 else 0
        jobs = [{"name": f"#{job_id} {name}", "hint": f"{status} · {target or 'no target'}",
                 "url": url_for("history.detail", job_id=job_id)} for job_id, name, status, target in rows(
            "SELECT job_id, script_name, status, target FROM history_jobs WHERE job_id = %s OR script_name LIKE %s ESCAPE '!' "
            "ORDER BY job_id DESC", number, like)]
    finally:
        cur.close()
        conn.close()

    found = [("Hosts", hosts), ("Groups", groups), ("Workflows", workflows), ("Templates", templates),
             ("Scripts", file_results(list_repo_files(SCRIPTS_DIR, (".py",)), text, "scripts.view")),
             ("Playbooks", file_results(list_repo_files(PLAYBOOKS_DIR, PLAYBOOK_EXTENSIONS), text, "playbooks.browse")),
             ("Jobs", jobs)]
    return jsonify([{"title": title, "items": items} for title, items in found if items])


# --------------------
#   Dashboard
# --------------------
def in_words(seconds):
    """Returns a time span as rough text: '5 min', '3 h' or '2 days'."""

    minutes = max(0, round(seconds / 60))
    if minutes < 1:
        return "less than a minute"
    if minutes < 60:
        return f"{minutes} min"
    if minutes < 48 * 60:
        return f"{round(minutes / 60)} h"
    return f"{round(minutes / 1440)} days"


def load_next_schedules(cur, limit=5):
    """Returns the active schedules that run next, with their start time from the scheduler."""

    cur.execute("SELECT id, next_run_time FROM apscheduler_jobs WHERE next_run_time IS NOT NULL ORDER BY next_run_time")
    times = dict(cur.fetchall())
    cur.execute("""
        SELECT s.job_id, COALESCE(w.name, t.name, s.script_name), s.target,
               CASE WHEN s.workflow_id IS NOT NULL THEN 'workflow' ELSE COALESCE(s.job_type, 'python') END
        FROM schedule_jobs s
        LEFT JOIN playbook_templates t ON t.template_id = s.template_id
        LEFT JOIN workflows w ON w.workflow_id = s.workflow_id
        WHERE s.is_active = 1
    """)
    now = datetime.now()
    schedules = []
    for job_id, name, target, kind in cur.fetchall():
        if str(job_id) in times:
            start = datetime.fromtimestamp(float(times[str(job_id)]))
            schedules.append({"name": name, "target": target or "", "kind": kind, "start": start,
                              "wait": in_words((start - now).total_seconds())})
    return sorted(schedules, key=lambda schedule: schedule["start"])[:limit]


def load_overview(cur):
    """Returns the figures and lists of the new dashboard."""

    cur.execute("SELECT status, COUNT(*) FROM history_jobs WHERE status IN ('running', 'planned') GROUP BY status")
    active = dict(cur.fetchall())

    days = [(date.today() - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
    per_day = {day: {"completed": 0, "failed": 0} for day in days}
    cur.execute("""
        SELECT DATE(started_at), status, COUNT(*) FROM history_jobs
        WHERE started_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) AND status IN ('completed', 'failed', 'timeout')
        GROUP BY DATE(started_at), status
    """)
    for day, status, count in cur.fetchall():
        if str(day) in per_day:
            per_day[str(day)]["completed" if status == "completed" else "failed"] += count
    completed = sum(day["completed"] for day in per_day.values())
    finished = completed + sum(day["failed"] for day in per_day.values())

    cur.execute("""
        SELECT job_id, script_name, target, status, started_at, duration, COALESCE(job_type, 'python'), user_id
        FROM history_jobs ORDER BY job_id DESC LIMIT 10
    """)
    keys = ("job_id", "name", "target", "status", "started_at", "duration", "type", "user")
    jobs = [dict(zip(keys, row)) for row in cur.fetchall()]

    cur.execute("""
        SELECT r.run_id, r.name, n.name, n.approval_since FROM workflow_run_nodes n
        JOIN workflow_runs r ON r.run_id = n.run_id
        WHERE n.status = 'approval' AND r.status = 'running' ORDER BY n.approval_since
    """)
    approvals = [dict(zip(("run_id", "workflow", "step", "since"), row)) for row in cur.fetchall()]

    cur.execute("SELECT is_active, COUNT(*) FROM hosts GROUP BY is_active")
    hosts = {bool(is_active): count for is_active, count in cur.fetchall()}

    return {"running": active.get("running", 0), "queued": active.get("planned", 0),
            "failed_today": per_day[days[-1]]["failed"], "success_rate": round(100 * completed / finished) if finished else None,
            "finished": finished, "days": days, "per_day": per_day, "jobs": jobs, "approvals": approvals,
            "schedules": load_next_schedules(cur), "hosts": sum(hosts.values()), "hosts_inactive": hosts.get(False, 0)}
