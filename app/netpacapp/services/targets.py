"""Job targets: which templates, schedules and workflows name a host or group, renaming a host in them, and the
rule that a host and a group never share a name (a target names either; jobs look for the group first)."""

KINDS = ("templates", "schedules", "workflows")


def target_names(target):
    """Returns the lower-case names of a comma-separated job target (names match without case, like the database)."""

    return {item.strip().lower() for item in (target or "").split(",") if item.strip()}


def load_target_usage(cur, names):
    """Returns per name (host or group) the templates, schedules and workflows whose target names it."""

    usage = {name: {kind: [] for kind in KINDS} for name in names}
    by_lower = {name.lower(): name for name in names}

    def add(target, kind, label):
        """Adds a label to every known name in the target."""

        for item in target_names(target):
            if item in by_lower and label not in usage[by_lower[item]][kind]:
                usage[by_lower[item]][kind].append(label)

    cur.execute("SELECT name, target FROM playbook_templates ORDER BY name")
    for name, target in cur.fetchall():
        add(target, "templates", name)
    # a schedule of a template runs on the target of the template, as the scheduler does it
    cur.execute("""
        SELECT s.job_id, s.schedule_expression, COALESCE(t.target, s.target)
        FROM schedule_jobs s LEFT JOIN playbook_templates t ON t.template_id = s.template_id
        WHERE s.workflow_id IS NULL ORDER BY s.job_id
    """)
    for job_id, expression, target in cur.fetchall():
        add(target, "schedules", f"#{job_id} ({expression})")
    cur.execute("""
        SELECT w.name, t.target FROM workflow_nodes n
        JOIN workflows w ON w.workflow_id = n.workflow_id
        JOIN playbook_templates t ON t.template_id = n.template_id ORDER BY w.name
    """)
    for name, target in cur.fetchall():
        add(target, "workflows", name)
    return usage


def replace_target_name(target, old, new):
    """Returns the target with the name old replaced by new (without case), or None if old is not in it."""

    items = [item.strip() for item in (target or "").split(",") if item.strip()]
    if old.lower() not in (item.lower() for item in items):
        return None
    return ",".join(new if item.lower() == old.lower() else item for item in items)


def rename_in_targets(cur, old, new):
    """Renames a host in the targets of templates and schedules; returns (templates changed, schedule ids changed).

    The changed schedules must be registered again after the commit, since the scheduler keeps their target.
    """

    if old.lower() == new.lower():
        return 0, []
    templates, schedules = 0, []
    for table, key in (("playbook_templates", "template_id"), ("schedule_jobs", "job_id")):
        cur.execute(f"SELECT {key}, target FROM {table} WHERE target LIKE %s", (f"%{old}%",))
        for row_id, target in cur.fetchall():
            renamed = replace_target_name(target, old, new)
            if renamed is None:
                continue
            cur.execute(f"UPDATE {table} SET target = %s WHERE {key} = %s", (renamed, row_id))
            if table == "schedule_jobs":
                schedules.append(row_id)
            else:
                templates += 1
    return templates, schedules


def name_clash(cur, name, kind):
    """Returns an error message if a new host (kind "host") or group (kind "group") would share its name; else None."""

    if kind == "host":
        cur.execute("SELECT name FROM host_groups WHERE name = %s", (name,))
        row = cur.fetchone()
        return f"'{name}' is already the name of a group ('{row[0]}') — hosts and groups need different names" if row else None
    cur.execute("SELECT hostname FROM hosts WHERE hostname = %s", (name,))
    row = cur.fetchone()
    return f"'{name}' is already the name of a host ('{row[0]}') — hosts and groups need different names" if row else None
