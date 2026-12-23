"""REST API v1 for hosts and groups (jobs: api_jobs.py); API tokens instead of the session, no CSRF check."""

import functools

import pymysql
from flask import Blueprint, g, jsonify, request, url_for

from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.host_vars import dump_vars, group_vars, load_host_vars
from netpacapp.services.netbox_sync import load_data
from netpacapp.services.scheduling import register_schedules_again
from netpacapp.services.targets import name_clash, rename_in_targets
from netpacapp.web.api_rules import (bearer_token, clean_group, clean_host, hash_token, may_use_api, variables_problem,
                                     vars_to_dict)
from netpacapp.web.auth import audit
from netpacapp.web.extensions import csrf, get_real_ip, limiter

bp = Blueprint("api", __name__)


API_RATE_LIMIT = "120 per minute"


def api_error(status, message):
    """Returns a JSON error response."""

    return jsonify({"error": message}), status


def api_audit(action, target, details=None):
    """Writes an audit log entry for a change made with an API token."""

    note = f"API token '{g.api_token}'"
    audit(action, target, f"{note}, {details}" if details else note, user=g.api_user)


def api_token_required(view):
    """Allows an API route only with a valid, unexpired token of a user who may use the API right now."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        """Checks the Bearer token before running the view."""

        token = bearer_token(request.headers.get("Authorization"))
        if not token:
            return api_error(401, "Missing API token — send 'Authorization: Bearer nppat-…'")

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("SELECT token_id, name, username, expires_at > NOW(), allow_jobs FROM api_tokens WHERE token_hash = %s",
                        (hash_token(token),))
            row = cur.fetchone()
            role = None
            if row:
                # a locked user's tokens stop working like those of a deleted user
                cur.execute("SELECT role FROM user WHERE name = %s AND locked_at IS NULL", (row[2],))
                user_row = cur.fetchone()
                role = user_row[0] if user_row else None
                if row[3] and may_use_api(row[2], role):
                    cur.execute("UPDATE api_tokens SET last_used_at = NOW(), last_used_ip = %s WHERE token_id = %s",
                                (get_real_ip(), row[0]))
        finally:
            cur.close()
            conn.close()

        if not row:
            logger.warning(f"API request with an unknown token from {get_real_ip()}")
            return api_error(401, "Invalid API token")
        if not row[3]:
            return api_error(401, "API token has expired")
        if not may_use_api(row[2], role):
            audit("access.denied", request.endpoint, f"API token '{row[1]}', role {role or 'deleted or locked'}", user=row[2])
            return api_error(403, "Only operators and admins may use the API, not the local user admin")

        g.api_token, g.api_user, g.api_allow_jobs = row[1], row[2], bool(row[4])
        return view(*args, **kwargs)
    return wrapper


def api_json_body():
    """Returns the JSON body of the request, or None if it isn't valid JSON."""

    return request.get_json(silent=True)


# GROUP_CONCAT stops at 1024 bytes by default, which cuts the host list of large groups
API_GROUP_CONCAT_MAX_LEN = 16 * 1024 * 1024


def api_load_hosts(cur, where="", params=()):
    """Returns hosts as API dicts; 'where' is a fixed SQL condition with placeholders."""

    cur.execute("SET SESSION group_concat_max_len = %s", (API_GROUP_CONCAT_MAX_LEN,))
    cur.execute(f"""
        SELECT h.host_id, h.hostname, h.description, h.is_active,
               COALESCE(GROUP_CONCAT(g.name ORDER BY g.name SEPARATOR ','), ''),
               h.type, h.host_vars, h.netbox_data, h.netbox_missing
        FROM hosts h
        LEFT JOIN host_group_membership m ON h.host_id = m.host_id
        LEFT JOIN host_groups g ON m.group_id = g.group_id
        {where}
        GROUP BY h.host_id, h.hostname, h.description, h.is_active, h.type, h.host_vars, h.netbox_data, h.netbox_missing
        ORDER BY h.hostname
    """, params)
    return [{"id": r[0], "hostname": r[1], "description": r[2] or "", "is_active": bool(r[3]),
             "groups": [name for name in r[4].split(",") if name], "type": r[5], "vars": load_host_vars(r[6]),
             "netbox": {**load_data(r[7]), "missing": bool(r[8])} if r[5] == "netbox" else None}
            for r in cur.fetchall()]


def api_load_host(cur, hostname):
    """Returns one host as API dict, or None."""

    hosts = api_load_hosts(cur, "WHERE h.hostname = %s", (hostname,))
    return hosts[0] if hosts else None


def api_load_groups(cur, where="", params=()):
    """Returns groups as API dicts; 'where' is a fixed SQL condition with placeholders."""

    cur.execute("SET SESSION group_concat_max_len = %s", (API_GROUP_CONCAT_MAX_LEN,))
    cur.execute(f"""
        SELECT g.group_id, g.name, g.ansible_vars,
               COALESCE(GROUP_CONCAT(h.hostname ORDER BY h.hostname SEPARATOR ','), '')
        FROM host_groups g
        LEFT JOIN host_group_membership m ON g.group_id = m.group_id
        LEFT JOIN hosts h ON m.host_id = h.host_id
        {where}
        GROUP BY g.group_id, g.name, g.ansible_vars
        ORDER BY g.name
    """, params)
    return [{"id": r[0], "name": r[1], "ansible_vars": vars_to_dict(r[2]),
             "hosts": [name for name in r[3].split(",") if name]} for r in cur.fetchall()]


def api_load_group(cur, name):
    """Returns one group as API dict, or None."""

    groups = api_load_groups(cur, "WHERE g.name = %s", (name,))
    return groups[0] if groups else None


def api_group_ids(cur, names):
    """Returns (group ids, unknown names) for a list of group names."""

    if not names:
        return [], []
    placeholders = ", ".join(["%s"] * len(names))
    cur.execute(f"SELECT name, group_id FROM host_groups WHERE name IN ({placeholders})", names)
    found = {name.lower(): group_id for name, group_id in cur.fetchall()}
    return list(found.values()), [name for name in names if name.lower() not in found]


def api_set_host_groups(cur, host_id, group_ids):
    """Replaces the groups of a host."""

    cur.execute("DELETE FROM host_group_membership WHERE host_id = %s", (host_id,))
    for group_id in group_ids:
        cur.execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host_id, group_id))


@bp.route("/api/v1/hosts", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def list_hosts():
    """API: lists all hosts, optionally of one group (?group=name)."""

    group = request.args.get("group", "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        if not group:
            return jsonify(api_load_hosts(cur))
        if not api_load_group(cur, group):
            return api_error(404, f"Group '{group}' not found")
        return jsonify(api_load_hosts(cur, """
            WHERE h.host_id IN (SELECT m2.host_id FROM host_group_membership m2
                                JOIN host_groups g2 ON m2.group_id = g2.group_id WHERE g2.name = %s)
        """, (group,)))
    finally:
        cur.close()
        conn.close()


@bp.route("/api/v1/hosts", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def create_host():
    """API: creates a host."""

    values, error = clean_host(api_json_body())
    if not error:
        error = variables_problem(load_host_vars(dump_vars(values["vars"])), {})
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        if api_load_host(cur, values["hostname"]):
            return api_error(409, f"Host '{values['hostname']}' already exists")
        clash = name_clash(cur, values["hostname"], "host")
        if clash:
            return api_error(409, clash)
        group_ids, unknown = api_group_ids(cur, values["groups"])
        if unknown:
            return api_error(400, f"Unknown group(s): {', '.join(unknown)}")

        conn.begin()
        cur.execute("INSERT INTO hosts (hostname, type, description, host_vars, is_active) VALUES (%s, 'netpac', %s, %s, %s)",
                    (values["hostname"], values["description"], dump_vars(values["vars"]) or None, values["is_active"]))
        api_set_host_groups(cur, cur.lastrowid, group_ids)
        conn.commit()
        host = api_load_host(cur, values["hostname"])
    except pymysql.IntegrityError:
        conn.rollback()
        return api_error(409, f"Host '{values['hostname']}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Host '{sanitize_log(host['hostname'])}' added via API by {g.api_user}")
    api_audit("host.create", host["hostname"], f"groups: {host['groups']}")
    response = jsonify(host)
    response.status_code = 201
    response.headers["Location"] = url_for("api.get_host", hostname=host["hostname"])
    return response


@bp.route("/api/v1/hosts/<hostname>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def get_host(hostname):
    """API: returns one host."""

    conn = get_db()
    cur = conn.cursor()
    try:
        host = api_load_host(cur, hostname)
    finally:
        cur.close()
        conn.close()
    return jsonify(host) if host else api_error(404, f"Host '{hostname}' not found")


@bp.route("/api/v1/hosts/<hostname>", methods=["PATCH"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def update_host(hostname):
    """API: changes hostname, description, groups or status of a host (only the fields sent)."""

    values, error = clean_host(api_json_body(), partial=True)
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        host = api_load_host(cur, hostname)
        if not host:
            return api_error(404, f"Host '{hostname}' not found")
        if host["type"] == "netbox":
            locked = [field for field in ("hostname", "description") if field in values and values[field] != host[field]]
            if locked:
                return api_error(409, f"{' and '.join(locked)} of '{host['hostname']}' come from NetBox and can't be changed here")
        if "vars" in values:
            error = variables_problem(load_host_vars(dump_vars(values["vars"])), host["vars"])
            if error:
                return api_error(400, error)
        new_name = values.get("hostname", host["hostname"])
        existing = api_load_host(cur, new_name)
        if existing and existing["id"] != host["id"]:
            return api_error(409, f"Host '{new_name}' already exists")
        clash = name_clash(cur, new_name, "host") if new_name.lower() != host["hostname"].lower() else None
        if clash:
            return api_error(409, clash)
        group_ids, unknown = api_group_ids(cur, values.get("groups", []))
        if unknown:
            return api_error(400, f"Unknown group(s): {', '.join(unknown)}")

        conn.begin()
        cur.execute("UPDATE hosts SET hostname = %s, description = %s, is_active = %s WHERE host_id = %s",
                    (new_name, values.get("description", host["description"]),
                     values.get("is_active", host["is_active"]), host["id"]))
        if "groups" in values:
            api_set_host_groups(cur, host["id"], group_ids)
        if "vars" in values:
            cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (dump_vars(values["vars"]) or None, host["id"]))
        renamed = rename_in_targets(cur, host["hostname"], new_name)
        conn.commit()
        if renamed[1]:
            register_schedules_again(cur, renamed[1])
        updated = api_load_host(cur, new_name)
    except pymysql.IntegrityError:
        conn.rollback()
        return api_error(409, f"Host '{values.get('hostname')}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Host '{sanitize_log(hostname)}' updated via API by {g.api_user}")
    api_audit("host.update", hostname, f"changed: {', '.join(sorted(values))}")
    return jsonify(updated)


@bp.route("/api/v1/hosts/<hostname>", methods=["DELETE"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def delete_host(hostname):
    """API: deletes a host."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT type, netbox_missing FROM hosts WHERE hostname = %s", (hostname,))
        row = cur.fetchone()
        if row and row[0] == "netbox" and not row[1]:
            return api_error(409, f"'{hostname}' is managed by NetBox and can only be deleted once it is no longer in NetBox")
        cur.execute("DELETE FROM hosts WHERE hostname = %s", (hostname,))
        deleted = cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if not deleted:
        return api_error(404, f"Host '{hostname}' not found")
    logger.info(f"Host '{sanitize_log(hostname)}' deleted via API by {g.api_user}")
    api_audit("host.delete", hostname)
    return "", 204


@bp.route("/api/v1/groups", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def list_groups():
    """API: lists all groups with their variables and hosts."""

    conn = get_db()
    cur = conn.cursor()
    try:
        return jsonify(api_load_groups(cur))
    finally:
        cur.close()
        conn.close()


@bp.route("/api/v1/groups", methods=["POST"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def create_group():
    """API: creates a group."""

    values, error = clean_group(api_json_body())
    if not error:
        error = variables_problem(group_vars(values["ansible_vars"]), {})
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        clash = name_clash(cur, values["name"], "group")
        if clash:
            return api_error(409, clash)
        cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (values["name"], values["ansible_vars"]))
        conn.commit()
        group = api_load_group(cur, values["name"])
    except pymysql.IntegrityError:
        return api_error(409, f"Group '{values['name']}' already exists")
    finally:
        cur.close()
        conn.close()

    logger.info(f"Group '{sanitize_log(group['name'])}' created via API by {g.api_user}")
    api_audit("group.create", group["name"])
    response = jsonify(group)
    response.status_code = 201
    response.headers["Location"] = url_for("api.get_group", name=group["name"])
    return response


@bp.route("/api/v1/groups/<name>", methods=["GET"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def get_group(name):
    """API: returns one group."""

    conn = get_db()
    cur = conn.cursor()
    try:
        group = api_load_group(cur, name)
    finally:
        cur.close()
        conn.close()
    return jsonify(group) if group else api_error(404, f"Group '{name}' not found")


@bp.route("/api/v1/groups/<name>", methods=["PATCH"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def update_group(name):
    """API: replaces the Ansible variables of a group."""

    values, error = clean_group(api_json_body(), partial=True)
    if error:
        return api_error(400, error)

    conn = get_db()
    cur = conn.cursor()
    try:
        group = api_load_group(cur, name)
        if not group:
            return api_error(404, f"Group '{name}' not found")
        cur.execute("SELECT ansible_vars FROM host_groups WHERE group_id = %s", (group["id"],))
        error = variables_problem(group_vars(values["ansible_vars"]), group_vars(cur.fetchone()[0]))
        if error:
            return api_error(400, error)
        cur.execute("UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s", (values["ansible_vars"], group["id"]))
        conn.commit()
        updated = api_load_group(cur, group["name"])
    finally:
        cur.close()
        conn.close()

    logger.info(f"Group '{sanitize_log(name)}' updated via API by {g.api_user}")
    api_audit("group.update", group["name"])
    return jsonify(updated)


@bp.route("/api/v1/groups/<name>", methods=["DELETE"])
@csrf.exempt
@limiter.limit(API_RATE_LIMIT)
@api_token_required
def delete_group(name):
    """API: deletes a group (its hosts stay, they only leave the group)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM host_groups WHERE name = %s", (name,))
        deleted = cur.rowcount
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if not deleted:
        return api_error(404, f"Group '{name}' not found")
    logger.info(f"Group '{sanitize_log(name)}' deleted via API by {g.api_user}")
    api_audit("group.delete", name)
    return "", 204
