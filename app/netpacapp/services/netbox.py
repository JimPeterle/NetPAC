"""NetBox settings, sync and the inventory variables NetBox provides."""

import json

from netpacapp.services.host_vars import add_missing_vars, load_host_vars
from netpacapp.services.targets import rename_in_targets
from netpacapp.services.netbox_sync import (FILTER_KEYS, NetBoxError, fetch_objects, load_data, netbox_vars, parse_filter,
                         parse_platform_map, plan_sync, to_host)

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log


def load_inventory_vars(cur, hostnames):
    """Returns {hostname: {variable: value}}: variables from NetBox first, a host's own variables override them."""

    names = [name for name in hostnames if name != "localhost"]
    if not names:
        return {}
    platform_map = parse_platform_map(load_netbox_settings()["platform_map"])[0] or {}
    placeholders = ", ".join(["%s"] * len(names))
    cur.execute(f"SELECT hostname, host_vars, netbox_data FROM hosts WHERE hostname IN ({placeholders})", names)
    return {hostname: {**netbox_vars(load_data(data), platform_map), **load_host_vars(stored)}
            for hostname, stored, data in cur.fetchall()}


def record_netbox_sync(result):
    """Stores time and result of the last NetBox sync."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE netbox_settings SET last_sync_at = NOW(), last_sync_result = %s WHERE id = 1", (result[:255],))
        conn.commit()
    finally:
        cur.close()
        conn.close()


def fetch_netbox_hosts(config):
    """Returns (hosts, objects without a name) from NetBox with the configured filters."""

    filters = {key: parse_filter(config[f"filter_{key}"])[0] or [] for key in FILTER_KEYS}
    kinds = [kind for kind, enabled in (("device", config["include_devices"]), ("vm", config["include_vms"])) if enabled]
    hosts, unnamed = [], 0
    for kind in kinds:
        for item in fetch_objects(config["url"], config["token"], kind, filters, config["verify_tls"]):
            host = to_host(item, kind, config["url"])
            if host:
                hosts.append(host)
            else:
                unnamed += 1
    return hosts, unnamed


def apply_netbox_plan(cur, plan, old_names=None):
    """Writes the changes of a sync plan to the database; returns the ids of schedules whose target was renamed.

    A host renamed in NetBox keeps its place in the targets of templates and schedules (old_names: host_id -> name).
    """

    renamed_schedules = []
    for host in plan["create"]:
        cur.execute("""
            INSERT INTO hosts (hostname, type, description, netbox_id, netbox_data, netbox_synced_at)
            VALUES (%s, 'netbox', %s, %s, %s, NOW())
        """, (host["name"], host["description"], host["netbox_id"], json.dumps(host["data"])))
    for host_id, host in plan["update"]:
        cur.execute("""
            UPDATE hosts SET hostname = %s, type = 'netbox', description = %s, netbox_id = %s, netbox_data = %s,
                             netbox_missing = 0, netbox_synced_at = NOW()
            WHERE host_id = %s
        """, (host["name"], host["description"], host["netbox_id"], json.dumps(host["data"]), host_id))
        old_name = (old_names or {}).get(host_id)
        if old_name and old_name != host["name"]:
            renamed_schedules += rename_in_targets(cur, old_name, host["name"])[1]
    for host_id in plan["missing"]:
        cur.execute("UPDATE hosts SET netbox_missing = 1 WHERE host_id = %s", (host_id,))
    return renamed_schedules


def keep_group_names_free(cur, plan):
    """Moves NetBox hosts named like a group from the plan to the skipped hosts (a host and a group never share a name)."""

    cur.execute("SELECT LOWER(name) FROM host_groups")
    groups = {row[0] for row in cur.fetchall()}
    reason = "a group has this name — rename the group or the device"
    plan["conflicts"] += [(host["name"], reason) for host in plan["create"] if host["name"].lower() in groups]
    plan["conflicts"] += [(host["name"], reason) for _, host in plan["update"] if host["name"].lower() in groups]
    plan["create"] = [host for host in plan["create"] if host["name"].lower() not in groups]
    plan["update"] = [(host_id, host) for host_id, host in plan["update"] if host["name"].lower() not in groups]


NETBOX_SYNC_LOCK = "netpac_netbox_sync"

NETBOX_DEFAULTS = (None, None, 1, 1, 0, "active", None, None, None, None, None, None)


def load_netbox_settings(with_token=False):
    """Loads the NetBox settings, optionally with the decrypted API token."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT url, encrypted_token, verify_tls, include_devices, include_vms, filter_status, filter_site,
                   filter_role, filter_tag, platform_map, last_sync_at, last_sync_result
            FROM netbox_settings WHERE id = 1
        """)
        row = cur.fetchone() or NETBOX_DEFAULTS
    except Exception as e:
        logger.error(f"Could not load NetBox settings: {sanitize_log(e)}")
        row = NETBOX_DEFAULTS
    finally:
        cur.close()
        conn.close()

    config = {"url": row[0] or "", "token_set": bool(row[1]), "verify_tls": bool(row[2]),
              "include_devices": bool(row[3]), "include_vms": bool(row[4]), "filter_status": row[5] or "",
              "filter_site": row[6] or "", "filter_role": row[7] or "", "filter_tag": row[8] or "",
              "platform_map": row[9] or "", "last_sync_at": row[10], "last_sync_result": row[11] or ""}
    config["enabled"] = bool(config["url"] and config["token_set"])
    if with_token and row[1]:
        try:
            config["token"] = encryption.decrypt(row[1])
        except Exception:
            config["token"] = None
    return config


class NetBoxSaveError(Exception):
    """The hosts read from NetBox could not be saved in NetPAC."""


def sync_netbox(config, schedules_changed=None):
    """Reads the hosts from NetBox and applies the changes in NetPAC; returns (summary, skipped hosts).

    schedules_changed(cur, schedule ids) is called after the commit with the schedules whose target got a renamed host,
    so the caller can register them again (this module doesn't import the scheduler).

    Raises NetBoxError if NetBox can't be read (stored as result of the sync) and NetBoxSaveError if the
    hosts can't be saved.
    """

    try:
        fetched, unnamed = fetch_netbox_hosts(config)
    except NetBoxError as e:
        record_netbox_sync(f"Failed: {e}")
        raise

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT host_id, hostname, type, netbox_id, netbox_missing FROM hosts")
        existing = [dict(zip(("host_id", "hostname", "type", "netbox_id", "netbox_missing"), row)) for row in cur.fetchall()]
        plan = plan_sync(existing, fetched)
        keep_group_names_free(cur, plan)
        conn.begin()
        renamed_schedules = apply_netbox_plan(cur, plan, {host["host_id"]: host["hostname"] for host in existing})
        conn.commit()
        if renamed_schedules and schedules_changed:
            schedules_changed(cur, renamed_schedules)
    except Exception as e:
        conn.rollback()
        raise NetBoxSaveError(str(e)) from e
    finally:
        cur.close()
        conn.close()

    conflicts = plan["conflicts"] + ([("…", f"{unnamed} object(s) without a name in NetBox")] if unnamed else [])
    summary = (f"{len(plan['create'])} new, {len(plan['update'])} updated, {len(plan['missing'])} no longer in NetBox, "
               f"{len(conflicts)} skipped")
    record_netbox_sync(summary)
    return summary, conflicts


def count_netbox_hosts():
    """Returns how many hosts come from NetBox."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT COUNT(*) FROM hosts WHERE type = 'netbox'")
        return cur.fetchone()[0]
    finally:
        cur.close()
        conn.close()


def disconnect_netbox(keep_hosts):
    """Removes the connection to NetBox for good; returns the number of its hosts, or None while a sync is running.

    keep_hosts: the hosts become normal NetPAC hosts and keep the variables NetBox gave them; hosts that are no
    longer in NetBox become inactive, so jobs still skip them. Otherwise all NetBox hosts are deleted.
    Filters and platform mapping stay saved. NetBox itself is not contacted.
    """

    platform_map = parse_platform_map(load_netbox_settings()["platform_map"])[0] or {}
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT GET_LOCK(%s, 0)", (NETBOX_SYNC_LOCK,))
        if cur.fetchone()[0] != 1:
            return None
        try:
            conn.begin()
            cur.execute("SELECT host_id, host_vars, netbox_data FROM hosts WHERE type = 'netbox' FOR UPDATE")
            hosts = cur.fetchall()
            if keep_hosts:
                for host_id, stored, data in hosts:
                    variables = add_missing_vars(stored, netbox_vars(load_data(data), platform_map))
                    cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (variables or None, host_id))
                cur.execute("UPDATE hosts SET is_active = 0 WHERE type = 'netbox' AND netbox_missing = 1")
                cur.execute("""
                    UPDATE hosts SET type = 'netpac', netbox_id = NULL, netbox_data = NULL, netbox_missing = 0,
                                     netbox_synced_at = NULL
                    WHERE type = 'netbox'
                """)
            else:
                cur.execute("DELETE FROM hosts WHERE type = 'netbox'")
            cur.execute("""
                UPDATE netbox_settings SET url = NULL, encrypted_token = NULL, last_sync_at = NULL, last_sync_result = NULL
                WHERE id = 1
            """)
            conn.commit()
            return len(hosts)
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.execute("SELECT RELEASE_LOCK(%s)", (NETBOX_SYNC_LOCK,))
    finally:
        cur.close()
        conn.close()
