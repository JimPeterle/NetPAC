"""Host groups: list, add, edit (with group variables) and delete."""

import re

import pymysql
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.targets import load_target_usage, name_clash
from netpacapp.web.auth import audit, role_required
from netpacapp.web.templating import new_design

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
    usage = load_target_usage(cur, [group[1] for group in groups])

    cur.close()
    conn.close()

    return render_template("groups.html", groups=groups, usage=usage)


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
        clash = name_clash(cur, name, "group")
        if clash:
            flash(clash, "danger")
            return redirect(url_for("groups.index"))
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


# --------------------
#   Group page of the new design: variables, hosts and what runs on the group
# --------------------
GROUP_NAME_RE = re.compile(r'^[a-zA-Z0-9_]+$')


def load_group_page(group_id=None):
    """Returns the data of the group page (group_id None: a new group), or None if the group doesn't exist."""

    conn = get_db()
    cur = conn.cursor()
    try:
        group, members, used_by = None, set(), []
        if group_id is not None:
            cur.execute("SELECT group_id, name, ansible_vars FROM host_groups WHERE group_id = %s", (group_id,))
            row = cur.fetchone()
            if not row:
                return None
            group = {"id": row[0], "name": row[1], "vars": row[2] or ""}
            cur.execute("SELECT host_id FROM host_group_membership WHERE group_id = %s", (group_id,))
            members = {r[0] for r in cur.fetchall()}
            usage = load_target_usage(cur, [group["name"]])[group["name"]]
            used_by = [{"kind": label, "name": name, "via": "this group"}
                       for kind, label in (("templates", "Template"), ("schedules", "Schedule"), ("workflows", "Workflow"))
                       for name in usage[kind]]
        cur.execute("SELECT host_id, hostname, type, is_active FROM hosts ORDER BY hostname")
        hosts = [{"id": r[0], "hostname": r[1], "type": r[2], "is_active": bool(r[3])} for r in cur.fetchall()]
    finally:
        cur.close()
        conn.close()
    return {"group": group, "members": members, "hosts": hosts, "used_by": used_by}


def render_group_page(data, form=None):
    """Shows the group page with the saved values or, after an error, the values that were entered."""

    if form is None:
        group = data["group"] or {"name": "", "vars": ""}
        form = {"name": group["name"], "vars": group["vars"], "host_ids": data["members"]}
    return render_template("group_form_new.html", form=form, **data)


def read_group_form(form):
    """Reads name, variables and hosts of the group page."""

    host_ids = set()
    for value in form.getlist("host_ids"):
        if value.isdigit():
            host_ids.add(int(value))
    return {"name": form.get("name", "").strip(), "vars": normalize_group_vars(form.get("ansible_vars", "")),
            "host_ids": host_ids}


def save_group_page(group_id, form):
    """Writes the group page in one transaction (group_id None: a new group); returns (group_id, error)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        if group_id is None:
            if not form["name"]:
                return None, "Group name is required"
            if not GROUP_NAME_RE.match(form["name"]):
                return None, "Group name can only contain letters, numbers, and underscores (no spaces or special characters)"
            cur.execute("SELECT COUNT(*) FROM host_groups WHERE name = %s", (form["name"],))
            if cur.fetchone()[0]:
                return None, f"Group '{form['name']}' already exists"
            clash = name_clash(cur, form["name"], "group")
            if clash:
                return None, clash
            cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (form["name"], form["vars"]))
            group_id = cur.lastrowid
        else:
            cur.execute("UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s", (form["vars"], group_id))
        cur.execute("SELECT host_id FROM hosts")
        host_ids = form["host_ids"] & {row[0] for row in cur.fetchall()}
        cur.execute("DELETE FROM host_group_membership WHERE group_id = %s", (group_id,))
        for host_id in sorted(host_ids):
            cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, group_id))
        conn.commit()
        return group_id, None
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving group '{sanitize_log(form['name'])}': {type(e).__name__}: {sanitize_log(e)}")
        return None, "Error saving the group"
    finally:
        cur.close()
        conn.close()


@bp.route("/group/<int:group_id>")
@login_required
def page(group_id):
    """Group page of the new design; viewers and the old design see the hosts of the group."""

    if not (new_design() and current_user.has_role("operator")):
        return redirect(url_for("hosts.by_group", group_id=group_id))
    data = load_group_page(group_id)
    if data is None:
        abort(404)
    return render_group_page(data)


@bp.route("/group/<int:group_id>", methods=["POST"])
@login_required
@role_required("operator")
def save(group_id):
    """Saves the variables and the hosts of a group (group page of the new design)."""

    data = load_group_page(group_id)
    if data is None:
        abort(404)
    form = read_group_form(request.form)
    form["name"] = data["group"]["name"]
    _, error = save_group_page(group_id, form)
    if error:
        flash(error, "danger")
        return render_group_page(data, form)
    logger.info(f"Group '{sanitize_log(form['name'])}' saved with {len(form['host_ids'])} host(s) by {current_user.id}")
    audit("group.update", form["name"], f"{len(form['host_ids'])} host(s), variables")
    flash(f"Group '{form['name']}' saved", "success")
    return redirect(url_for("groups.page", group_id=group_id))


@bp.route("/groups/new", methods=["GET", "POST"])
@login_required
@role_required("operator")
def new():
    """Page to add a group with its variables and hosts (new design); the old design adds groups in a dialog."""

    if not new_design():
        return redirect(url_for("groups.index"))
    data = load_group_page()
    if request.method == "GET":
        return render_group_page(data)
    form = read_group_form(request.form)
    group_id, error = save_group_page(None, form)
    if error:
        flash(error, "danger")
        return render_group_page(data, form)
    logger.info(f"Group '{sanitize_log(form['name'])}' created with {len(form['host_ids'])} host(s) by {current_user.id}")
    audit("group.create", form["name"], f"{len(form['host_ids'])} host(s)")
    flash(f"Group '{form['name']}' created", "success")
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
