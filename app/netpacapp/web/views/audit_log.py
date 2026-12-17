"""Audit log page and CSV export (admin only)."""

import csv
import io
from datetime import datetime, timedelta

from flask import Blueprint, make_response, render_template, request
from flask_login import login_required

from netpacapp.core.audit import AUDIT_RETENTION_DAYS
from netpacapp.core.db import get_db
from netpacapp.core.redaction import csv_safe
from netpacapp.web.auth import audit, role_required

bp = Blueprint("audit_log", __name__)


AUDIT_PAGE_SIZE = 100

AUDIT_EXPORT_LIMIT = 50000


def audit_filters(args):
    """Returns (where clause, params, filter values) for the audit log filters."""

    values = {key: args.get(key, "").strip() for key in ("user", "action", "search", "date_from", "date_to")}
    where, params = [], []
    if values["user"]:
        where.append("username = %s")
        params.append(values["user"])
    if values["action"]:
        where.append("action LIKE %s")
        params.append(values["action"] + "%")
    if values["search"]:
        where.append("(target LIKE %s OR details LIKE %s OR ip LIKE %s)")
        params += [f"%{values['search']}%"] * 3
    for key, op in (("date_from", ">="), ("date_to", "<")):
        if values[key]:
            try:
                day = datetime.strptime(values[key], "%Y-%m-%d")
            except ValueError:
                values[key] = ""
                continue
            where.append(f"created_at {op} %s")
            params.append(day + timedelta(days=1) if key == "date_to" else day)
    return ("WHERE " + " AND ".join(where)) if where else "", params, values


@bp.route("/audit")
@login_required
@role_required("admin")
def index():
    """Audit log with filters and pagination."""

    page = max(1, request.args.get("page", 1, type=int))
    where, params, filters = audit_filters(request.args)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT COUNT(*) FROM audit_log {where}", params)
        total = cur.fetchone()[0]
        cur.execute(f"""
            SELECT created_at, username, ip, action, target, details FROM audit_log {where}
            ORDER BY id DESC LIMIT %s OFFSET %s
        """, params + [AUDIT_PAGE_SIZE, (page - 1) * AUDIT_PAGE_SIZE])
        entries = [dict(zip(["created_at", "username", "ip", "action", "target", "details"], row)) for row in cur.fetchall()]
        cur.execute("SELECT DISTINCT username FROM audit_log ORDER BY username")
        users = [row[0] for row in cur.fetchall()]
        cur.execute("SELECT DISTINCT SUBSTRING_INDEX(action, '.', 1) FROM audit_log ORDER BY 1")
        action_groups = [row[0] for row in cur.fetchall()]
    finally:
        cur.close()
        conn.close()

    return render_template("audit.html", entries=entries, total=total, page=page,
                           total_pages=max(1, (total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE),
                           filters=filters, users=users, action_groups=action_groups,
                           retention_days=AUDIT_RETENTION_DAYS)


@bp.route("/audit/export")
@login_required
@role_required("admin")
def export():
    """Downloads the filtered audit log as CSV."""

    where, params, _ = audit_filters(request.args)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"""
            SELECT created_at, username, ip, action, target, details FROM audit_log {where}
            ORDER BY id DESC LIMIT %s
        """, params + [AUDIT_EXPORT_LIMIT])
        rows = cur.fetchall()
    finally:
        cur.close()
        conn.close()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["time", "user", "ip", "action", "target", "details"])
    for row in rows:
        writer.writerow([row[0].strftime("%Y-%m-%d %H:%M:%S")] + [csv_safe(value) for value in row[1:]])

    audit("audit.export", None, f"{len(rows)} entries")
    response = make_response(buffer.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=netpac_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return response
