"""Hosts: list, hosts of a group, host page with variables, add, edit, bulk edit, enable/disable, delete, NetBox sync."""

import pymysql
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.exceptions import HTTPException

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.validation import validate_hostname
from netpacapp.services.host_vars import group_vars, host_vars_text, load_host_vars, merge_vars, parse_host_vars, show_value
from netpacapp.services.netbox import NETBOX_SYNC_LOCK, NetBoxSaveError, load_netbox_settings, sync_netbox
from netpacapp.services.netbox_sync import NetBoxError, load_data, netbox_vars, parse_platform_map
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


def host_list_template():
    """Returns the template of the host list: in the new design with the details of a host at the right."""

    return "hosts_new.html" if new_design() else "hosts.html"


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

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Exception on hosts_by_group: {type(e).__name__}: {e}")
        all_hosts = []
        host_groups = {}
        group_name = ""
        available_groups = []
    finally:
        cur.close()
        conn.close()

    return render_template(host_list_template(), hosts=all_hosts, host_groups=host_groups, filtered_group=group_name,
                           available_groups=available_groups, **host_page_netbox(all_hosts))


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
            "vars_text": host_vars_text(row[5]), "effective": effective}


def load_host_jobs(hostname, limit=8):
    """Returns the latest jobs that ran on a host; jobs keep their hosts as one name per line."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT job_id, script_name, status, started_at FROM history_jobs
            WHERE FIND_IN_SET(%s, REPLACE(resolved_hosts, %s, ',')) ORDER BY job_id DESC LIMIT %s
        """, (hostname, "\n", limit))
        return [dict(zip(("job_id", "name", "status", "started_at"), row)) for row in cur.fetchall()]
    finally:
        cur.close()
        conn.close()


@bp.route("/host/<hostname>")
@login_required
def detail(hostname):
    """Shows a host with its variables and the variables Ansible gets for it."""

    data = load_host_page(hostname)
    if data is None:
        abort(404)
    if new_design() and request.args.get("part") == "panel":
        return render_template("_design_host_panel.html", **data, jobs=load_host_jobs(data["host"]["hostname"]))
    return render_template("host.html", **data)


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

    cur.close()
    conn.close()

    return render_template(host_list_template(), hosts=all_hosts, host_groups=host_groups, available_groups=available_groups,
                           **host_page_netbox(all_hosts))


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
        if error:
            flash(error, "danger")
            return redirect(url_for("hosts.index"))

        conn.begin()
        cur.execute("UPDATE hosts SET hostname = %s, description = %s WHERE host_id = %s", (hostname, description, host_id))

        cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
        for gid in group_ids:
            if gid:
                cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, gid))

        conn.commit()
        logger.info(f"Host '{sanitize_log(original_hostname)}' updated (now '{sanitize_log(hostname)}', groups {sanitize_log(group_ids)}) by {current_user.id}")
        audit("host.update", original_hostname, f"now: {hostname}, groups: {group_ids}")
        flash(f"Host '{hostname}' updated", "success")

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
        summary, conflicts = sync_netbox(config)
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
