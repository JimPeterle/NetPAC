"""Writes an Ansible inventory read by inventory_parse into NetPAC's hosts and groups."""

from netpacapp.services.host_vars import dump_vars, group_vars, load_host_vars
from netpacapp.services.inventory_parse import group_vars_text


def import_inventory(cur, inventory, update_existing):
    """Adds the hosts and groups; returns a report. The caller commits (import) or rolls back (preview).

    update_existing: variables of existing hosts and groups are merged with the imported ones (imported win);
    without it existing hosts and groups keep their variables. Group memberships are always added, never removed.
    """

    report = {"hosts_new": [], "hosts_updated": [], "hosts_kept": [], "groups_new": [], "groups_updated": [],
              "groups_kept": [], "memberships": 0, "warnings": list(inventory.warnings), "errors": []}

    cur.execute("SELECT host_id, hostname, type, host_vars FROM hosts")
    hosts = {row[1].casefold(): row for row in cur.fetchall()}
    cur.execute("SELECT group_id, name, ansible_vars FROM host_groups")
    groups = {row[1].casefold(): row for row in cur.fetchall()}

    # hosts and groups need different names, also across the import and what exists
    group_names = {name.casefold() for name in inventory.groups} | set(groups)
    for name in sorted(inventory.hosts):
        if name.casefold() in group_names:
            report["errors"].append(f"'{name}' is the name of a host and of a group — hosts and groups need different names")
    for name in sorted(inventory.groups):
        if name.casefold() in hosts:
            report["errors"].append(f"'{name}' is the name of a group and of an existing host — hosts and groups need different names")
    if report["errors"]:
        return report

    group_ids = {}
    for name in sorted(inventory.groups):
        variables = inventory.groups[name]
        existing = groups.get(name.casefold())
        if existing:
            group_ids[name] = existing[0]
            if update_existing and variables:
                text, warnings = group_vars_text({**group_vars(existing[2] or ""), **variables}, existing[1])
                cur.execute("UPDATE host_groups SET ansible_vars = %s WHERE group_id = %s", (text or None, existing[0]))
                report["groups_updated"].append(existing[1])
                report["warnings"] += warnings
            else:
                report["groups_kept"].append(existing[1])
            continue
        text, warnings = group_vars_text(variables, name)
        cur.execute("INSERT INTO host_groups (name, ansible_vars) VALUES (%s, %s)", (name, text or None))
        group_ids[name] = cur.lastrowid
        report["groups_new"].append(name)
        report["warnings"] += warnings

    host_ids = {}
    for name in sorted(inventory.hosts):
        variables = inventory.hosts[name]
        existing = hosts.get(name.casefold())
        if not existing:
            cur.execute("INSERT INTO hosts (hostname, type, description, host_vars) VALUES (%s, 'netpac', '', %s)",
                        (name, dump_vars(variables) or None))
            host_ids[name] = cur.lastrowid
            report["hosts_new"].append(name)
            continue
        host_ids[name] = existing[0]
        if update_existing and variables:
            if existing[2] == "netbox":
                report["warnings"].append(f"'{existing[1]}' comes from NetBox, its variables were not changed")
                report["hosts_kept"].append(existing[1])
                continue
            merged = {**load_host_vars(existing[3]), **variables}
            cur.execute("UPDATE hosts SET host_vars = %s WHERE host_id = %s", (dump_vars(merged) or None, existing[0]))
            report["hosts_updated"].append(existing[1])
        else:
            report["hosts_kept"].append(existing[1])

    for group, members in sorted(inventory.members.items()):
        for host in sorted(members):
            cur.execute("INSERT IGNORE INTO host_group_membership (host_id, group_id) VALUES (%s, %s)",
                        (host_ids[host], group_ids[group]))
            report["memberships"] += cur.rowcount
    return report
