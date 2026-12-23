"""Dashboard: overview of hosts, jobs and schedules."""

import os
import re
from datetime import date, timedelta

import markdown
from flask import Blueprint, abort, redirect, render_template, url_for
from flask_login import login_required

from netpacapp.core.config import APP_DIR
from netpacapp.core.db import get_db
from netpacapp.web.templating import new_design
from netpacapp.web.views.design import load_overview

bp = Blueprint("dashboard", __name__)


DOCS_DIR = os.path.join(os.path.dirname(APP_DIR), "docs")

# the pages of the help in the new design: (group, [(file name without .md, title)])
HELP_PAGES = [
    ("Guides", [("python-scripts", "Python scripts"), ("ansible-playbooks", "Ansible playbooks")]),
    ("Documentation", [("configuration", "Configuration and usage"), ("api", "REST API"), ("operation", "Operation"),
                       ("troubleshooting", "Troubleshooting"), ("install-setup", "Installation with setup.sh"),
                       ("install-docker", "Installation with Docker"), ("uninstall", "Remove NetPAC"),
                       ("development", "Development")]),
]
# the files of the help pages; a page is only opened through this list, never from the address itself
HELP_FILES = {name: os.path.join(DOCS_DIR, f"{name}.md") for _, pages in HELP_PAGES for name, _ in pages}
DOC_LINK = re.compile(r'href="([a-z-]+)\.md(#[^"]*)?"')


def load_md(name, keep_title=True):
    """Loads the help page <name> from docs/ as HTML ("" if unknown or missing); the old dashboard leaves out the first heading."""

    path = HELP_FILES.get(name)
    if path is None:
        return ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return ""
    if not keep_title and text.startswith("# "):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    return markdown.markdown(text, extensions=['fenced_code', 'tables', 'toc'])


def link_help_pages(html):
    """Points links to other docs to their help page; links to files outside the help stay as they are."""

    def replace(match):
        name, anchor = match.group(1), match.group(2) or ""
        if name not in HELP_FILES:
            return match.group(0)
        return f'href="{url_for("dashboard.help", name=name)}{anchor}"'

    return DOC_LINK.sub(replace, html)


@bp.route("/help", endpoint="help", defaults={"name": "python-scripts"})
@bp.route("/help/<name>", endpoint="help")
@login_required
def help_page(name):
    """The guides and the documentation; the new design shows them here instead of on the dashboard and GitHub."""

    if not new_design():
        return redirect(url_for("dashboard.index"))
    if name not in HELP_FILES:
        abort(404)
    return render_template("help_new.html", pages=HELP_PAGES, active=name, content=link_help_pages(load_md(name)))


@bp.route("/dashboard")
@login_required
def index():
    """Dashboard with job statistics and charts."""

    md_python = load_md("python-scripts", keep_title=False)
    md_ansible = load_md("ansible-playbooks", keep_title=False)

    conn = get_db()
    cur = conn.cursor()

    if new_design():
        try:
            overview = load_overview(cur)
        finally:
            cur.close()
            conn.close()
        return render_template("dashboard_new.html", overview=overview)

    cur.execute("SELECT COUNT(*) FROM hosts")
    all_hosts = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM host_groups")
    all_groups = cur.fetchone()[0]

    cur.execute("""
        SELECT DATE(started_at) as day, job_type, COUNT(*) as count
        FROM history_jobs
        WHERE started_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY DATE(started_at), job_type
        ORDER BY day ASC
    """)
    jobs_per_day_raw = cur.fetchall()

    cur.execute("""
        SELECT status, job_type, COUNT(*) as count
        FROM history_jobs
        GROUP BY status, job_type
    """)
    status_raw = cur.fetchall()

    cur.execute("""
        SELECT script_name, COUNT(*) as count
        FROM history_jobs
        WHERE job_type = 'python' OR job_type IS NULL
        GROUP BY script_name
        ORDER BY count DESC
        LIMIT 5
    """)
    top_scripts = cur.fetchall()

    cur.execute("""
        SELECT script_name, COUNT(*) as count
        FROM history_jobs
        WHERE job_type = 'ansible'
        GROUP BY script_name
        ORDER BY count DESC
        LIMIT 5
    """)
    top_playbooks = cur.fetchall()

    cur.execute("""
        SELECT job_id, script_name, started_at, job_type
        FROM history_jobs
        WHERE status = 'failed' AND (job_type IS NULL OR job_type NOT IN ('git', 'system'))
        ORDER BY started_at DESC
        LIMIT 5
    """)
    last_failed = cur.fetchall()

    cur.close()
    conn.close()

    days = [(date.today() - timedelta(days=i)).strftime('%Y-%m-%d') for i in range(6, -1, -1)]
    jobs_per_day = {d: {'python': 0, 'ansible': 0} for d in days}
    for row in jobs_per_day_raw:
        day = str(row[0])
        jtype = row[1] or 'python'
        if day in jobs_per_day:
            jobs_per_day[day][jtype] = row[2]

    stats = {
        'python': {'completed': 0, 'failed': 0, 'timeout': 0},
        'ansible': {'completed': 0, 'failed': 0, 'timeout': 0}
    }
    for row in status_raw:
        jtype = row[1] or 'python'
        if jtype in stats and row[0] in stats[jtype]:
            stats[jtype][row[0]] = row[2]

    return render_template("dashboard.html",
        md_python=md_python,
        md_ansible=md_ansible,
        all_hosts=all_hosts,
        all_groups=all_groups,
        days=days,
        jobs_per_day=jobs_per_day,
        stats=stats,
        top_scripts=top_scripts,
        top_playbooks=top_playbooks,
        last_failed=last_failed
    )
