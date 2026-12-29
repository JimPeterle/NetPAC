"""Hosts: list, hosts of a group, host page with variables, add, edit, bulk edit, enable/disable, delete, NetBox sync."""

import base64
import binascii
import io
from datetime import date

import pymysql
from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.exceptions import HTTPException

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.validation import validate_hostname
from netpacapp.services.host_vars import (dump_inventory, export_inventory, group_vars, host_vars_text, load_host_vars,
                                         merge_vars, parse_host_vars, show_value)
from netpacapp.services.inventory_import import import_inventory
from netpacapp.services.inventory_parse import MAX_UPLOAD_BYTES, InventoryError, read_inventory
from netpacapp.services.netbox import NETBOX_SYNC_LOCK, NetBoxSaveError, load_inventory_vars, load_netbox_settings, sync_netbox
from netpacapp.services.netbox_sync import NetBoxError, load_data, netbox_vars, parse_platform_map
from netpacapp.services.scheduling import register_schedules_again
from netpacapp.services.targets import load_target_usage, name_clash, rename_in_targets
from netpacapp.web.auth import audit, role_required, safe_back_url
from netpacapp.web.templating import new_design

bp = Blueprint("hosts", __name__)


def load_host_group_names(cur, group_id=None):
    """Returns {hostname: 'group1,group2'}, optionally for one group only."""

    sql = """
        SELECT h.hostname, COALESCE(GROUP_CONCAT(g.name ORDER BY g.name SEPARATOR ','), '')
        FROM hosts h
        LEFT JOIN host_group_membership m ON h.host_id = m.host_id
        LEFT JOIN host_groups g ON m.group_id = g.group_id
    """
    params = ()
    if group_id is not None:
        sql += " WHERE h.host_id IN (SELECT host_id FROM host_group_membership WHERE group_id = %s)"
        params = (group_id,)
    sql += " GROUP BY h.host_id, h.hostname"
    cur.execute(sql, params)
    return {row[0]: row[1] for row in cur.fetchall()}


# Columns of the host list: 0 id, 1 hostname, 2 description, 3 active, 4 type, 5 host vars, 6 NetBox data, 7 missing in NetBox
HOST_LIST_COLUMNS = "h.host_id, h.hostname, h.description, h.is_active, h.type, h.host_vars, h.netbox_data, h.netbox_missing"


def host_page_netbox(hosts):
    """Returns the NetBox details of the listed hosts and whether a sync is possible, for the host page."""

    config = load_netbox_settings()
    return {"netbox_info": {row[0]: load_data(row[6]) for row in hosts if row[4] == "netbox"},
            "netbox_enabled": config["enabled"], "netbox_last_sync": config["last_sync_at"],
            "netbox_last_result": config["last_sync_result"]}


@bp.route("/hosts/<int:group_id>")
@login_required
def by_group(group_id):
    """Lists the hosts of one group."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT name FROM host_groups WHERE group_id = %s", (group_id,))
        group_row = cur.fetchone()
        if not group_row:
            abort(404)
        group_name = group_row[0]

        cur.execute(f"""
            SELECT {HOST_LIST_COLUMNS}
            FROM hosts h
            JOIN host_group_membership m ON h.host_id = m.host_id
            WHERE m.group_id = %s
            ORDER BY h.hostname
        """, (group_id,))
        all_hosts = cur.fetchall()

        host_groups = load_host_group_names(cur, group_id)

        cur.execute("SELECT group_id, name, ansible_vars FROM host_groups ORDER BY name")
        available_groups = cur.fetchall()
        usage = load_target_usage(cur, [row[1] for row in all_hosts])

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Exception on hosts_by_group: {type(e).__name__}: {e}")
        all_hosts = []
        host_groups = {}
        group_name = ""
        available_groups = []
        usage = {}
    finally:
        cur.close()
        conn.close()

    return render_template("hosts.html", hosts=all_hosts, host_groups=host_groups, filtered_group=group_name,
                           available_groups=available_groups, usage=usage, **host_page_netbox(all_hosts))


def load_used_by(cur, hostname, group_names):
    """Returns the templates, schedules and workflows that run on a host, by its name or one of its groups."""

    usage = load_target_usage(cur, [hostname] + group_names)
    used_by = []
    for kind, label in (("templates", "Template"), ("schedules", "Schedule"), ("workflows", "Workflow")):
        for name in [hostname] + group_names:
            via = "this host" if name == hostname else f"group {name}"
            used_by += [{"kind": label, "name": item, "via": via} for item in usage[name][kind]]
    return used_by


def load_host_page(hostname):
    """Returns the data of the host page, or None if the host doesn't exist."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT {HOST_LIST_COLUMNS} FROM hosts h WHERE h.hostname = %s", (hostname,))
        row = cur.fetchone()
        if not row:
            return None
        cur.execute("""
            SELECT g.group_id, g.name, g.ansible_vars FROM host_groups g
            JOIN host_group_membership m ON g.group_id = m.group_id
            WHERE m.host_id = %s ORDER BY g.name
        """, (row[0],))
        groups = cur.fetchall()
        used_by = load_used_by(cur, row[1], [name for _, name, _ in groups])
    finally:
        cur.close()
        conn.close()

    netbox = load_data(row[6]) if row[4] == "netbox" else None
    platform_map = parse_platform_map(load_netbox_settings()["platform_map"])[0] or {}
    layers = [(f"group {name}", group_vars(variables)) for _, name, variables in groups]
    if netbox:
        layers.append(("NetBox", netbox_vars(netbox, platform_map)))
    layers.append(("host", load_host_vars(row[5])))
    effective = [{"name": name, "value": show_value(item["value"]), "source": item["source"],
                  "overridden": item["overridden"]} for name, item in merge_vars(layers).items()]
    return {"host": {"id": row[0], "hostname": row[1], "description": row[2] or "", "is_active": bool(row[3]),
                     "type": row[4], "missing": bool(row[7])},
            "netbox": netbox, "groups": [(group_id, name) for group_id, name, _ in groups],
            "vars_text": host_vars_text(row[5]), "effective": effective, "used_by": used_by}


@bp.route("/host/<hostname>")
@login_required
def detail(hostname):
    """Shows a host with its variables and the variables Ansible gets for it."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    if new_design() and current_user.has_role("operator"):
        # the new design edits everything of a host on this page
        return render_host_form(data)
    return render_template("host.html", **data)


# --------------------
#   Host page of the new design: name, description, active, groups and variables in one form
# --------------------
def load_group_choices():
    """Returns all groups as (id, name, has variables)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT group_id, name, ansible_vars FROM host_groups ORDER BY name")
        return [(group_id, name, bool(variables)) for group_id, name, variables in cur.fetchall()]
    finally:
        cur.close()
        conn.close()


def read_host_form(form):
    """Returns the values of the host form."""

    return {"hostname": form.get("hostname", "").strip(), "description": form.get("description", "").strip(),
            "is_active": form.get("is_active") == "on", "group_ids": {int(g) for g in form.getlist("group_ids") if g.isdigit()},
            "vars_text": form.get("host_vars", "").replace("\r\n", "\n").strip()}


def render_host_form(data=None, form=None):
    """Shows the host form: data of an existing host (or None for a new one), form values after an error."""

    if form is None:
        form = {"hostname": "", "description": "", "is_active": True, "group_ids": set(), "vars_text": ""}
        if data:
            form = {"hostname": data["host"]["hostname"], "description": data["host"]["description"],
                    "is_active": data["host"]["is_active"], "group_ids": {group_id for group_id, _ in data["groups"]},
                    "vars_text": data["vars_text"]}
    return render_template("host_form_new.html", **(data or {"host": None, "netbox": None, "effective": []}),
                           form=form, group_choices=load_group_choices())


def save_host(cur, host_id, form, from_netbox=False):
    """Writes the host form (host_id None: a new host); returns an error message or None."""

    _, error = parse_host_vars(form["vars_text"])
    if error:
        return error
    old_name = None
    if host_id is not None:
        cur.execute("SELECT hostname FROM hosts WHERE host_id = %s", (host_id,))
        old_name = cur.fetchone()[0]
    if not from_netbox:
        error = validate_hostname(form["hostname"])
        if error:
            return error
        cur.execute("SELECT COUNT(*) FROM hosts WHERE hostname = %s AND host_id <> %s", (form["hostname"], host_id or 0))
        if cur.fetchone()[0]:
            return f"Host '{form['hostname']}' already exists"
        if old_name is None or old_name.lower() != form["hostname"].lower():
            error = name_clash(cur, form["hostname"], "host")
            if error:
                return error
    cur.execute("SELECT group_id FROM host_groups")
    group_ids = form["group_ids"] & {row[0] for row in cur.fetchall()}

    if host_id is None:
        cur.execute("INSERT INTO hosts (hostname, type, description, is_active, host_vars) VALUES (%s, 'netpac', %s, %s, %s)",
                    (form["hostname"], form["description"], form["is_active"], form["vars_text"] or None))
        host_id = cur.lastrowid
    elif from_netbox:
        cur.execute("UPDATE hosts SET is_active = %s, host_vars = %s WHERE host_id = %s",
                    (form["is_active"], form["vars_text"] or None, host_id))
    else:
        cur.execute("UPDATE hosts SET hostname = %s, description = %s, is_active = %s, host_vars = %s WHERE host_id = %s",
                    (form["hostname"], form["description"], form["is_active"], form["vars_text"] or None, host_id))
        form["renamed"] = rename_in_targets(cur, old_name, form["hostname"])
    cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
    for group_id in sorted(group_ids):
        cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, group_id))
    return None


def register_renamed_schedules(cur, renamed):
    """Registers the schedules again whose target got the new name of a host (renamed: from rename_in_targets)."""

    if renamed and renamed[1]:
        register_schedules_again(cur, renamed[1])


def renamed_note(renamed):
    """Returns the part of the message that says in how many targets the host was renamed ("" if none)."""

    if not renamed or not (renamed[0] or renamed[1]):
        return ""
    parts = [f"{count} {label}{'s' if count != 1 else ''}" for count, label in ((renamed[0], "template"), (len(renamed[1]), "schedule")) if count]
    return f" — the new name is also in the target of {' and '.join(parts)}"


def write_host_form(host_id, form, from_netbox=False):
    """Saves the host form in one transaction; returns an error message or None."""

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        error = save_host(cur, host_id, form, from_netbox)
        if error:
            conn.rollback()
            return error
        conn.commit()
        register_renamed_schedules(cur, form.get("renamed"))
        return None
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving host '{sanitize_log(form['hostname'])}': {type(e).__name__}: {sanitize_log(e)}")
        return "Error saving the host"
    finally:
        cur.close()
        conn.close()


@bp.route("/host/<hostname>", methods=["POST"])
@login_required
@role_required("operator")
def save(hostname):
    """Saves name, description, active, groups and variables of a host (host page of the new design)."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    form = read_host_form(request.form)
    from_netbox = data["host"]["type"] == "netbox"
    if from_netbox:
        # NetBox hosts keep the name and description from NetBox
        form.update(hostname=data["host"]["hostname"], description=data["host"]["description"])
    error = write_host_form(data["host"]["id"], form, from_netbox)
    if error:
        flash(error, "danger")
        return render_host_form(data, form)

    logger.info(f"Host '{sanitize_log(hostname)}' saved (now '{sanitize_log(form['hostname'])}', groups {sanitize_log(sorted(form['group_ids']))}) by {current_user.id}")
    audit("host.update", hostname, f"now: {form['hostname']}, active: {form['is_active']}, groups: {sorted(form['group_ids'])}, variables")
    flash(f"Host '{form['hostname']}' saved{renamed_note(form.get('renamed'))}", "success")
    return redirect(url_for("hosts.detail", hostname=form["hostname"]))


@bp.route("/hosts/new", methods=["GET", "POST"])
@login_required
@role_required("operator")
def new():
    """Page to add a host (new design); the old design adds hosts in a dialog."""

    if request.method == "GET":
        return render_host_form()
    form = read_host_form(request.form)
    error = write_host_form(None, form)
    if error:
        flash(error, "danger")
        return render_host_form(None, form)

    logger.info(f"Host '{sanitize_log(form['hostname'])}' added with groups {sanitize_log(sorted(form['group_ids']))} by {current_user.id}")
    audit("host.create", form["hostname"], f"groups: {sorted(form['group_ids'])}")
    flash(f"Host '{form['hostname']}' added", "success")
    return redirect(url_for("hosts.index"))


@bp.route("/host/<hostname>/vars", methods=["POST"])
@login_required
@role_required("operator")
def save_vars(hostname):
    """Saves the variables of a host (YAML); on an error the text stays in the editor."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    text = request.form.get("host_vars", "").replace("\r\n", "\n").strip()
    _, error = parse_host_vars(text)
    if error:
        flash(error, "danger")
        return render_template("host.html", **{**data, "vars_text": text})

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (text or None, data["host"]["id"]))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    logger.info(f"Variables of host '{sanitize_log(hostname)}' saved by {current_user.id}")
    audit("host.vars", hostname)
    flash("Variables saved", "success")
    return redirect(url_for("hosts.detail", hostname=data["host"]["hostname"]))


@bp.route("/hosts")
@login_required
def index():
    """Lists all hosts."""

    conn = get_db()
    cur = conn.cursor()

    cur.execute(f"SELECT {HOST_LIST_COLUMNS} FROM hosts h ORDER BY h.hostname")
    all_hosts = cur.fetchall()

    host_groups = load_host_group_names(cur)

    cur.execute("SELECT group_id, name, ansible_vars FROM host_groups ORDER BY name")
    available_groups = cur.fetchall()
    usage = load_target_usage(cur, [row[1] for row in all_hosts])

    cur.close()
    conn.close()

    return render_template("hosts.html", hosts=all_hosts, host_groups=host_groups, available_groups=available_groups,
                           usage=usage, **host_page_netbox(all_hosts))


@bp.route("/settings/inventory/export")
@login_required
@role_required("operator")
def export_hosts():
    """Downloads all hosts and groups with their variables as a YAML inventory that the import reads again."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT hostname FROM hosts ORDER BY hostname")
        names = [row[0] for row in cur.fetchall()]
        # the variables a job gets: from NetBox first, the host's own ones win
        host_variables = {name: {} for name in names}
        host_variables.update(load_inventory_vars(cur, names))
        cur.execute("SELECT name, ansible_vars FROM host_groups ORDER BY name")
        groups = {name: (group_vars(text or ""), set()) for name, text in cur.fetchall()}
        cur.execute("""
            SELECT g.name, h.hostname FROM host_group_membership m
            JOIN host_groups g ON g.group_id = m.group_id JOIN hosts h ON h.host_id = m.host_id
        """)
        for group, host in cur.fetchall():
            groups[group][1].add(host)
    finally:
        cur.close()
        conn.close()

    filename = f"netpac-inventory-{date.today().isoformat()}.yml"
    stream = io.StringIO()
    stream.write(f"# NetPAC inventory, {date.today().isoformat()}: {len(names)} host(s), {len(groups)} group(s)\n")
    stream.write("# Import it again under Settings → Inventory. It holds the variables in plain text, keep it safe.\n")
    dump_inventory(export_inventory(host_variables, groups), stream)
    audit("hosts.export", filename, f"{len(names)} host(s), {len(groups)} group(s)")
    logger.info(f"Inventory exported by {current_user.id}: {len(names)} host(s), {len(groups)} group(s)")
    return Response(stream.getvalue(), mimetype="application/x-yaml",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@bp.route("/settings/inventory", methods=["GET", "POST"])
@login_required
@role_required("operator")
def import_hosts():
    """Imports an Ansible inventory (INI, YAML or ZIP with group_vars/host_vars): first a preview, then the import."""

    if request.method == "GET":
        return render_template("hosts_import.html", max_mb=MAX_UPLOAD_BYTES // 1024 // 1024)

    upload = request.files.get("inventory")
    if upload and upload.filename:
        filename = upload.filename
        data = upload.read(MAX_UPLOAD_BYTES + 1)
    else:
        # the preview page sends the file back for the import
        filename = request.form.get("filename", "")
        try:
            data = base64.b64decode(request.form.get("data", ""), validate=True)
        except (binascii.Error, ValueError):
            data = b""
    update_existing = request.form.get("update_existing") == "on"
    do_import = request.form.get("action") == "import"
    if not data:
        flash("Choose an inventory file", "warning")
        return redirect(url_for("hosts.import_hosts"))

    try:
        inventory = read_inventory(data, filename)
    except InventoryError as e:
        flash(f"The inventory can't be imported: {e}", "danger")
        return redirect(url_for("hosts.import_hosts"))

    conn = get_db()
    cur = conn.cursor()
    try:
        # the connection commits every statement on its own; the preview must be able to roll back
        conn.begin()
        report = import_inventory(cur, inventory, update_existing)
        if do_import and not report["errors"]:
            conn.commit()
        else:
            conn.rollback()
    except Exception as e:
        conn.rollback()
        logger.error(f"Inventory import failed: {e}")
        flash("The inventory could not be imported (details in netpac.log)", "danger")
        return redirect(url_for("hosts.import_hosts"))
    finally:
        cur.close()
        conn.close()

    if do_import and not report["errors"]:
        audit("hosts.import", filename, f"{len(report['hosts_new'])} new and {len(report['hosts_updated'])} updated host(s), "
              f"{len(report['groups_new'])} new group(s), {report['memberships']} membership(s)")
        logger.info(f"Inventory '{sanitize_log(filename)}' imported by {current_user.id}")
    return render_template("hosts_import.html", max_mb=MAX_UPLOAD_BYTES // 1024 // 1024, report=report,
                           imported=do_import and not report["errors"], filename=filename,
                           data=base64.b64encode(data).decode(), update_existing=update_existing)


@bp.route("/hosts", methods=["POST"])
@login_required
@role_required("operator")
def add():
    """Creates a host with its groups."""

    hostname = request.form.get("Hostname", "").strip()
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    error = validate_hostname(hostname)
    if error:
        flash(error, "danger")
        return redirect(url_for("hosts.index"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT COUNT(*) FROM hosts WHERE hostname = %s", (hostname,))
        if cur.fetchone()[0] > 0:
            flash(f"Host '{hostname}' already exists", "danger")
            return redirect(url_for("hosts.index"))
        error = name_clash(cur, hostname, "host")
        if error:
            flash(error, "danger")
            return redirect(url_for("hosts.index"))

        conn.begin()
        cur.execute("INSERT INTO hosts (hostname, type, description) VALUES (%s, 'netpac', %s)", (hostname, description))
        host_id = cur.lastrowid

        for gid in group_ids:
            if gid:
                cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Host '{sanitize_log(hostname)}' added with groups {sanitize_log(group_ids)} by {current_user.id}")
        audit("host.create", hostname, f"groups: {group_ids}")
        flash(f"Host '{hostname}' added", "success")

    except pymysql.IntegrityError as e:
        logger.error(f"IntegrityError on /hosts [POST]: {e}")
        conn.rollback()
        flash("Error adding host", "danger")
    except Exception as e:
        logger.error(f"Exception on /hosts [POST]: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error adding host", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts.index"))


@bp.route("/update_host", methods=["POST"])
@login_required
@role_required("operator")
def update():
    """Updates name, description and groups of a host; name and description of NetBox hosts stay as NetBox has them."""

    original_hostname = request.form.get("OriginalHostname", "").strip()
    hostname = request.form.get("Hostname", "").strip()
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT host_id, hostname, type, description FROM hosts WHERE hostname = %s", (original_hostname,))
        row = cur.fetchone()
        if not row:
            flash("Host not found", "danger")
            return redirect(url_for("hosts.index"))
        host_id = row[0]
        if row[2] == "netbox":
            hostname, description = row[1], row[3] or ""
        error = validate_hostname(hostname)
        if not error and hostname.lower() != row[1].lower():
            cur.execute("SELECT COUNT(*) FROM hosts WHERE hostname = %s AND host_id <> %s", (hostname, host_id))
            error = f"Host '{hostname}' already exists" if cur.fetchone()[0] else name_clash(cur, hostname, "host")
        if error:
            flash(error, "danger")
            return redirect(url_for("hosts.index"))

        conn.begin()
        cur.execute("UPDATE hosts SET hostname = %s, description = %s WHERE host_id = %s", (hostname, description, host_id))
        renamed = rename_in_targets(cur, row[1], hostname)

        cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
        for gid in group_ids:
            if gid:
                cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        register_renamed_schedules(cur, renamed)
        logger.info(f"Host '{sanitize_log(original_hostname)}' updated (now '{sanitize_log(hostname)}', groups {sanitize_log(group_ids)}) by {current_user.id}")
        audit("host.update", original_hostname, f"now: {hostname}, groups: {group_ids}")
        flash(f"Host '{hostname}' updated{renamed_note(renamed)}", "success")

    except Exception as e:
        logger.error(f"Exception on update_host: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error updating host", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts.index"))


@bp.route("/hosts/edit/bulk", methods=["POST"])
@login_required
@role_required("operator")
def bulk_update():
    """Adds groups and/or sets the description for several hosts."""

    host_ids = request.form.getlist("host_ids")
    description = request.form.get("Description", "").strip()
    group_ids = request.form.getlist("group_ids")

    if not host_ids:
        flash("No hosts selected for bulk edit", "danger")
        return redirect(url_for("hosts.index"))

    conn = get_db()
    cur = conn.cursor()

    try:
        conn.begin()
        for host_id in host_ids:
            
            if description:
                cur.execute("UPDATE hosts SET description = %s WHERE host_id = %s AND type = 'netpac'", (description, host_id))
 
            for gid in group_ids:
                if gid:
                    cur.execute("INSERT IGNORE INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Bulk updated hosts {sanitize_log(host_ids)} with description '{sanitize_log(description)}' and groups {sanitize_log(group_ids)} by {current_user.id}")
        audit("host.bulk_update", f"{len(host_ids)} hosts", f"description: {description!r}, groups: {group_ids}")
        flash(f"Bulk updated {len(host_ids)} hosts", "success")

    except Exception as e:
        logger.error(f"Exception on bulk_update_hosts: {type(e).__name__}: {e}")
        conn.rollback()
        flash("Error updating hosts in bulk", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts.index"))


@bp.route("/hosts/toggle/<int:host_id>", methods=["POST"])
@login_required
@role_required("operator")
def toggle(host_id):
    """Activates or deactivates a host."""

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT is_active FROM hosts WHERE host_id = %s", (host_id,))
        row = cur.fetchone()

        if not row:
            abort(404)

        cur.execute("UPDATE hosts SET is_active = NOT is_active WHERE host_id = %s", (host_id,))
        conn.commit()

        logger.info(f"Host {sanitize_log(host_id)} {'deactivated' if row[0] else 'activated'} by {current_user.id}")
        audit("host.toggle", str(host_id), "deactivated" if row[0] else "activated")
        flash("Host updated", "success")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error toggling host {sanitize_log(host_id)}: {sanitize_log(e)}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(safe_back_url("hosts.index"))


@bp.route("/hosts/delete", methods=["POST"])
@login_required
@role_required("operator")
def delete():
    """Deletes a host."""

    hostname = request.form.get("hostname", "").strip()

    if not hostname:
        return redirect(url_for("hosts.index"))

    conn = get_db()
    cur = conn.cursor()

    try:
        cur.execute("SELECT host_id, type, netbox_missing FROM hosts WHERE hostname = %s", (hostname,))
        row = cur.fetchone()
        if not row:
            return redirect(url_for("hosts.index"))
        if row[1] == "netbox" and not row[2]:
            flash(f"'{hostname}' is managed by NetBox — it can be deleted once a sync marks it 'Not in NetBox', or with all others under Settings → NetBox → Disconnect NetBox", "warning")
            return redirect(url_for("hosts.index"))

        cur.execute("DELETE FROM hosts WHERE host_id = %s", (row[0],))
        conn.commit()
        logger.info(f"Host '{sanitize_log(hostname)}' deleted by {current_user.id}")
        audit("host.delete", hostname)

    except Exception as e:
        logger.error(f"Error deleting host '{sanitize_log(hostname)}': {e}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("hosts.index"))


@bp.route("/hosts/netbox_sync", methods=["POST"])
@login_required
@role_required("operator")
def netbox_sync():
    """Reads the hosts from NetBox and updates the NetBox hosts in NetPAC."""

    config = load_netbox_settings(with_token=True)
    if not config["enabled"]:
        flash("NetBox is not set up yet — enter URL and API token under Settings → NetBox", "warning")
        return redirect(url_for("hosts.index"))
    if not config.get("token"):
        flash("The NetBox API token can't be decrypted — enter it again under Settings → NetBox", "danger")
        return redirect(url_for("hosts.index"))

    lock_conn = get_db()
    lock_cur = lock_conn.cursor()
    try:
        lock_cur.execute("SELECT GET_LOCK(%s, 0)", (NETBOX_SYNC_LOCK,))
        if lock_cur.fetchone()[0] != 1:
            flash("A NetBox sync is already running — try again in a moment", "warning")
            return redirect(url_for("hosts.index"))
        try:
            return run_netbox_sync(config)
        finally:
            lock_cur.execute("SELECT RELEASE_LOCK(%s)", (NETBOX_SYNC_LOCK,))
    finally:
        lock_cur.close()
        lock_conn.close()


def run_netbox_sync(config):
    """Runs the NetBox sync and returns the redirect to the host page with the result as message."""

    try:
        summary, conflicts = sync_netbox(config, register_schedules_again)
    except NetBoxError as e:
        logger.warning(f"NetBox sync by {current_user.id} failed: {sanitize_log(e)}")
        audit("netbox.sync", config["url"], f"failed: {e}")
        flash(f"NetBox sync failed: {e}", "danger")
        return redirect(url_for("hosts.index"))
    except NetBoxSaveError as e:
        logger.error(f"NetBox sync by {current_user.id} could not be saved: {sanitize_log(e)}")
        flash("NetBox sync failed: the hosts could not be saved", "danger")
        return redirect(url_for("hosts.index"))

    logger.info(f"NetBox sync by {current_user.id}: {summary}")
    audit("netbox.sync", config["url"], summary + ("; skipped: " + "; ".join(f"{n} ({r})" for n, r in conflicts[:20]) if conflicts else ""))
    flash(f"NetBox sync: {summary}", "success")
    if conflicts:
        shown = "; ".join(f"{name} ({reason})" for name, reason in conflicts[:10])
        flash(f"Skipped: {shown}" + (" …" if len(conflicts) > 10 else ""), "warning")
    return redirect(url_for("hosts.index"))
