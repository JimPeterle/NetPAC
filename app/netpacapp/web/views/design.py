"""The design switch: the new design is the default, /design/old switches this browser back to the old one
and /design/new returns to the new one.

No page links to the switch. The new design consists of this file, static/design-new.css, static/design-login.svg,
the templates _design*.html and *_new.html, and tests/test_design.py. The other files use it through
new_design() in Python and {% if new_design %} in templates, "design" in web/factory.py and the tests named
test_new_design_… in test_pages.py. Once the old design is no longer needed, the {% else %} parts and the
templates only the old design uses can be removed.
"""

from datetime import date, datetime, timedelta

from flask import Blueprint, abort, redirect, url_for
from flask_login import login_required

from netpacapp.web.templating import DESIGN_COOKIE

bp = Blueprint("design", __name__)

DESIGN_COOKIE_SECONDS = 180 * 24 * 3600


@bp.route("/design/<name>")
@login_required
def switch(name):
    """Switches this browser to the old design or back to the new one and opens the dashboard."""

    if name not in ("new", "old"):
        abort(404)
    response = redirect(url_for("dashboard.index"))
    if name == "old":
        response.set_cookie(DESIGN_COOKIE, "old", max_age=DESIGN_COOKIE_SECONDS, secure=True, httponly=True, samesite="Lax")
    else:
        response.delete_cookie(DESIGN_COOKIE, secure=True, httponly=True, samesite="Lax")
    return response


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
