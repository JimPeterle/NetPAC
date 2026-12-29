"""Host variables in YAML, the variables Ansible gets for a host, and the inventory file for a job."""

import ast
import json
import re

import yaml

from netpacapp.core.validation import parse_extra_vars


MAX_HOST_VARS_BYTES = 64 * 1024

VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}\Z")


def parse_host_vars(text):
    """Returns (variables, error) for host variables written as YAML ('name: value', lists, nested values)."""

    text = text or ""
    if not text.strip():
        return {}, None
    if len(text.encode("utf-8")) > MAX_HOST_VARS_BYTES:
        return None, f"Variables are too long (max. {MAX_HOST_VARS_BYTES // 1024} KB)"
    try:
        # Aliases (*name) can make a small text expand to a huge structure
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                return None, "YAML anchors and aliases (&name, *name) are not supported"
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        problem = getattr(e, "problem", None) or "invalid YAML"
        return None, f"Invalid YAML{f' in line {mark.line + 1}' if mark else ''}: {problem}"
    except RecursionError:
        return None, "Variables are nested too deeply"
    if data is None:
        return {}, None
    if not isinstance(data, dict):
        return None, "Variables must be written as 'name: value', one per line"
    for key in data:
        if not isinstance(key, str) or not VAR_NAME_RE.match(key):
            return None, f"Invalid variable name '{key}' (letters, digits and _, not starting with a digit)"
    # Only JSON types remain (dates become text), so the API and the inventory get the same values
    return json.loads(json.dumps(data, default=str)), None


def ini_value(value):
    """Converts a 'name=value' value like Ansible's INI inventory did (22 → number, True → boolean, else text)."""

    try:
        parsed = ast.literal_eval(value)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return value
    if parsed is None or isinstance(parsed, (bool, int, float)):
        return parsed
    if isinstance(parsed, (list, tuple, dict)):
        return json.loads(json.dumps(parsed, default=str))
    return value


def load_host_vars(text):
    """Returns stored host variables as dict; old 'name=value' lines are still read, with the same types as before."""

    if not text or not text.strip():
        return {}
    data, error = parse_host_vars(text)
    if error is None:
        return data
    return {name: ini_value(value) for name, value in parse_extra_vars(text).items()}


def host_vars_text(stored):
    """Returns the text for the editor: YAML as written, old 'name=value' lines converted to YAML."""

    if not stored or not stored.strip():
        return ""
    if parse_host_vars(stored)[1] is None:
        return stored
    return dump_vars(load_host_vars(stored))


def dump_vars(variables):
    """Returns variables as YAML text."""

    if not variables:
        return ""
    return yaml.safe_dump(variables, default_flow_style=False, sort_keys=False, allow_unicode=True)


def add_missing_vars(stored, extra):
    """Returns the stored host variables with those of 'extra' that the host doesn't set itself; its own text stays as written."""

    own = load_host_vars(stored)
    missing = {name: value for name, value in extra.items() if name not in own}
    if not missing:
        return stored
    wanted = {**missing, **own}
    text = dump_vars(missing) + (stored or "")
    # e.g. old 'name=value' lines or {a: 1} can't simply follow other lines
    return text if parse_host_vars(text) == (wanted, None) else dump_vars(wanted)


def group_vars(text):
    """Returns the variables of a group ('name=value' lines) with the types Ansible's INI inventory gave them."""

    return {name: ini_value(value) for name, value in parse_extra_vars(text).items()}


def merge_vars(layers):
    """Merges variables in the order Ansible applies them (later layers win).

    layers: list of (source label, variables). Returns {name: {"value", "source", "overridden"}} sorted by name.
    """

    merged = {}
    for source, variables in layers:
        for name, value in variables.items():
            overridden = []
            if name in merged:
                overridden = merged[name]["overridden"] + [merged[name]["source"]]
            merged[name] = {"value": value, "source": source, "overridden": overridden}
    return dict(sorted(merged.items()))


def show_value(value):
    """Returns a value as short text for the variables table."""

    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return str(value)
    return yaml.safe_dump(value, default_flow_style=True, allow_unicode=True, width=10**6).strip()


def build_inventory(hostnames, group_hosts, host_variables, group_variables):
    """Returns the YAML inventory of a job.

    All target hosts are in 'targets' with their own variables, every group lists its hosts and carries its
    variables. Local runs use 'localhost' with a local connection.
    """

    targets = {}
    for name in hostnames:
        if name == "localhost":
            targets[name] = {"ansible_connection": "local"}
        else:
            targets[name] = host_variables.get(name) or None
    children = {"targets": {"hosts": targets}}
    for group, members in sorted(group_hosts.items()):
        entry = {"hosts": {name: None for name in sorted(members)}}
        if group_variables.get(group):
            entry["vars"] = group_variables[group]
        if group in children:
            for name in entry["hosts"]:
                children[group]["hosts"].setdefault(name, None)
            if entry.get("vars"):
                children[group].setdefault("vars", {}).update(entry["vars"])
        else:
            children[group] = entry
    return {"all": {"children": children}}


def export_inventory(host_variables, groups):
    """Returns the YAML inventory of all hosts and groups, as the import reads it again.

    host_variables: {host: variables}; groups: {group: (variables, member hosts)}. Every host is listed once with its
    variables under 'all', the groups only name their hosts, so variables are not repeated per group.
    """

    hosts = {name: host_variables[name] or None for name in sorted(host_variables)}
    children = {}
    for name in sorted(groups):
        variables, members = groups[name]
        entry = {}
        if variables:
            entry["vars"] = variables
        if members:
            entry["hosts"] = {host: None for host in sorted(members)}
        children[name] = entry or None
    inventory = {"hosts": hosts}
    if children:
        inventory["children"] = children
    return {"all": inventory}


def dump_inventory(inventory, stream):
    """Writes an inventory as YAML."""

    yaml.safe_dump(inventory, stream, default_flow_style=False, sort_keys=False, allow_unicode=True)
