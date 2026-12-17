"""Host groups: list, add, edit (with group variables) and delete."""

import re

import pymysql
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.web.auth import audit, role_required

bp = Blueprint("groups", __name__)


@bp.route("/groups")
@login_required
def index():
    """Lists all host groups."""

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT g.group_id, g.name, COUNT(m.host_id) as host_count, g.ansible_vars
        FROM host_groups g
        LEFT JOIN host_group_membership m ON g.group_id = m.group_id
        GROUP BY g.group_id, g.name, g.ansible_vars
        ORDER BY g.name
    """)
    groups = cur.fetchall()

    cur.close()
    conn.close()

    return render_template("groups.html", groups=groups)


def normalize_group_vars(raw):
    """Normalises group variables to one 'key=value' per line."""

    return "\n".join(line.strip() for line in raw.splitlines() if "=" in line and line.strip())


@bp.route("/groups", methods=["POST"])
@login_required
@role_required("operator")
def add():
    """Creates a host group."""

    name = request.form.get("name", "").strip()
    ansible_vars = normalize_group_vars(request.form.get("ansible_vars", ""))

    if not name:
        flash("Group name is required", "danger")
        return redirect(url_for("groups.index"))

    if not re.match(r'^[a-zA-Z0-9_]+$', name):
        flash("Group name can only contain letters, numbers, and underscores (no spaces or special characters)", "danger")
        return redirect(url_for("groups.index"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (name, ansible_vars))
        conn.commit()
        logger.info(f"Group '{sanitize_log(name)}' created by {current_user.id}")
        audit("group.create", name)
        flash(f"Group '{name}' created", "success")
    except pymysql.IntegrityError:
        flash(f"Group '{name}' already exists", "danger")
    except Exception as e:
        logger.error(f"Error creating group: {e}")
        flash("Error creating group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups.index"))


@bp.route("/groups/edit/<int:group_id>", methods=["POST"])
@login_required
@role_required("operator")
def edit(group_id):
    """Updates the Ansible variables of a group."""

    ansible_vars = normalize_group_vars(request.form.get("ansible_vars", ""))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        row = cur.fetchone()
        if not row:
            flash("Group not found", "danger")
            return redirect(url_for("groups.index"))

        cur.execute(
            "UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s",
            (ansible_vars, group_id)
        )
        conn.commit()
        logger.info(f"Group '{sanitize_log(row[0])}' updated by {current_user.id}")
        audit("group.update", row[0])
        flash(f"Group '{row[0]}' updated", "success")
    except Exception as e:
        logger.error(f"Error updating group: {e}")
        conn.rollback()
        flash("Error updating group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups.index"))


@bp.route("/groups/delete", methods=["POST"])
@login_required
@role_required("operator")
def delete():
    """Deletes a host group."""

    group_id = request.form.get("group_id", "").strip()

    if not group_id:
        return redirect(url_for("groups.index"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        row = cur.fetchone()
        if not row:
            flash("Group not found", "warning")
            return redirect(url_for("groups.index"))

        cur.execute("DELETE FROM host_groups WHERE group_id = %s", (group_id,))
        conn.commit()
        logger.info(f"Group '{sanitize_log(row[0])}' deleted by {current_user.id}")
        audit("group.delete", row[0])
        flash(f"Group '{row[0]}' deleted", "success")
    except Exception as e:
        logger.error(f"Error deleting group: {e}")
        conn.rollback()
        flash("Error deleting group", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("groups.index"))
