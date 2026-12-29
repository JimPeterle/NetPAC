"""Reads Ansible inventories (INI or YAML, alone or as ZIP with group_vars/ and host_vars/) for the host import.

NetPAC has flat groups: a child group stays a group of its own, and its hosts are also added to every parent group,
so a job for the parent still reaches them. Variables of 'all' go to a group named ALL_VARS_GROUP.
"""

import io
import json
import posixpath
import re
import shlex
import zipfile

import yaml

from netpacapp.core.validation import validate_hostname
from netpacapp.services.host_vars import MAX_HOST_VARS_BYTES, VAR_NAME_RE, ini_value

ALL_VARS_GROUP = "all_vars"

MAX_HOSTS = 10000
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_ZIP_FILES = 2000
MAX_ZIP_BYTES = 20 * 1024 * 1024
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # the preview sends the file back once more, nginx allows 16 MB
MAX_RANGE = 4096

GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9_]+\Z")
RANGE_RE = re.compile(r"\[([0-9a-zA-Z]+):([0-9a-zA-Z]+)(?::([0-9]+))?\]")
INVENTORY_NAMES = ("hosts", "hosts.ini", "hosts.yml", "hosts.yaml", "inventory", "inventory.ini", "inventory.yml",
                   "inventory.yaml")
VARS_EXTENSIONS = ("", ".yml", ".yaml", ".json")  # host_vars/sw1.example.com has none


class Vaulted:
    """A value encrypted with '!vault'; it is left out of the import."""


class InventoryLoader(yaml.SafeLoader):
    pass


InventoryLoader.add_constructor("!vault", lambda loader, node: Vaulted())
InventoryLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))


class InventoryError(Exception):
    """The file can't be read as an inventory."""


class Inventory:
    """What was read: hosts {name: vars}, groups {name: vars}, members {group: set of hosts}, warnings."""

    def __init__(self):
        self.hosts = {}
        self.groups = {}
        self.members = {}
        self.children = {}
        self.warnings = []

    def host(self, name, variables=None):
        if name not in self.hosts:
            if len(self.hosts) >= MAX_HOSTS:
                raise InventoryError(f"More than {MAX_HOSTS} hosts")
            self.hosts[name] = {}
        self.hosts[name].update(variables or {})

    def group(self, name):
        self.groups.setdefault(name, {})
        self.members.setdefault(name, set())
        self.children.setdefault(name, set())

    def warn(self, text):
        if text not in self.warnings:
            self.warnings.append(text)


# --------------------
#   Reading
# --------------------
def read_inventory(data, filename):
    """Reads an uploaded file (bytes); returns a checked Inventory or raises InventoryError."""

    if len(data) > MAX_UPLOAD_BYTES:
        raise InventoryError(f"The file is larger than {MAX_UPLOAD_BYTES // 1024 // 1024} MB")
    if filename.lower().endswith(".zip") or data[:4] == b"PK\x03\x04":
        inventory = read_zip(data)
    else:
        inventory = Inventory()
        read_inventory_text(inventory, decode(data, filename), filename)
    return finish(inventory)


def decode(data, name):
    if len(data) > MAX_FILE_BYTES:
        raise InventoryError(f"{name} is larger than {MAX_FILE_BYTES // 1024 // 1024} MB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InventoryError(f"{name} is not a text file (UTF-8)")


def looks_like_yaml(text, filename):
    if filename.lower().endswith((".yml", ".yaml", ".json")):
        return True
    if filename.lower().endswith((".ini", ".cfg")):
        return False
    first = next((line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith(("#", ";"))), "")
    return not first.startswith("[") and (first.endswith(":") or first.startswith("{") or first == "---")


def read_inventory_text(inventory, text, filename):
    if looks_like_yaml(text, filename):
        read_yaml(inventory, text, filename)
    else:
        read_ini(inventory, text, filename)


def read_zip(data):
    """An inventory folder as ZIP: one inventory file plus group_vars/ and host_vars/ (files or folders)."""

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise InventoryError("The ZIP file is damaged")
    entries = [info for info in archive.infolist() if not info.is_dir()]
    if len(entries) > MAX_ZIP_FILES:
        raise InventoryError(f"The ZIP file has more than {MAX_ZIP_FILES} files")
    if sum(info.file_size for info in entries) > MAX_ZIP_BYTES:
        raise InventoryError(f"The ZIP file unpacks to more than {MAX_ZIP_BYTES // 1024 // 1024} MB")

    files = {}
    for info in entries:
        path = posixpath.normpath(info.filename.replace("\\", "/")).lstrip("/")
        parts = path.split("/")
        if path.startswith("..") or any(part.startswith(".") for part in parts) or "__MACOSX" in parts:
            continue
        files[path] = info

    # all paths may sit in one top folder (the folder that was zipped)
    tops = {path.split("/")[0] for path in files}
    prefix = tops.pop() + "/" if len(tops) == 1 and all("/" in path for path in files) else ""
    files = {path[len(prefix):]: info for path, info in files.items()}

    inventory_files = [path for path in files if "/" not in path and path.lower() in INVENTORY_NAMES]
    if not inventory_files:
        inventory_files = [path for path in files if "/" not in path and path.lower().endswith((".ini", ".yml", ".yaml"))]
    if len(inventory_files) != 1:
        raise InventoryError("The ZIP file needs exactly one inventory file at the top (e.g. hosts.ini or inventory.yml), "
                             f"found {len(inventory_files)}")
    inventory = Inventory()
    name = inventory_files[0]
    read_inventory_text(inventory, decode(archive.read(files[name]), name), name)

    for kind in ("group_vars", "host_vars"):
        for path in sorted(path for path in files if path.startswith(kind + "/")):
            rest = path[len(kind) + 1:]
            owner = rest.split("/")[0]
            if "/" in rest or rest.endswith(VARS_EXTENSIONS[1:]):
                if not rest.endswith(VARS_EXTENSIONS[1:]):
                    continue
                if "/" not in rest:
                    owner = posixpath.splitext(rest)[0]
            target = (ALL_VARS_GROUP if owner == "all" else owner) if kind == "group_vars" else owner
            if target not in (inventory.groups if kind == "group_vars" else inventory.hosts) and owner != "all":
                # like Ansible: variables of a group or host the inventory doesn't have are not used
                inventory.warn(f"{path} belongs to no {'group' if kind == 'group_vars' else 'host'} of the inventory and was skipped")
                continue
            raw = archive.read(files[path])
            if raw.lstrip().startswith(b"$ANSIBLE_VAULT"):
                inventory.warn(f"{path} is encrypted with Ansible Vault and was skipped — enter these values as secrets")
                continue
            variables = clean_vars(inventory, load_yaml(decode(raw, path), path), target)
            if kind == "group_vars":
                inventory.group(target)
                inventory.groups[target].update(variables)
            else:
                inventory.hosts[target].update(variables)
    return inventory


def load_yaml(text, name):
    """Loads YAML safely; '!vault' values become Vaulted, anchors and aliases are refused."""

    try:
        for event in yaml.parse(text, Loader=InventoryLoader):
            if isinstance(event, yaml.AliasEvent):
                raise InventoryError(f"{name}: YAML anchors and aliases (&name, *name) are not supported")
        # what yaml.load does, with the SafeLoader that only knows the two extra tags above
        loader = InventoryLoader(text)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        raise InventoryError(f"{name}: invalid YAML{f' in line {mark.line + 1}' if mark else ''}")
    except RecursionError:
        raise InventoryError(f"{name}: nested too deeply")


def clean_vars(inventory, variables, owner):
    """Drops values encrypted with '!vault' (with a warning) and keeps only JSON types."""

    if variables is None:
        return {}
    if not isinstance(variables, dict):
        raise InventoryError(f"The variables of '{owner}' must be 'name: value' pairs")

    def has_vault(value):
        if isinstance(value, Vaulted):
            return True
        if isinstance(value, dict):
            return any(has_vault(v) for v in value.values())
        if isinstance(value, list):
            return any(has_vault(v) for v in value)
        return False

    kept = {}
    for name, value in variables.items():
        if has_vault(value):
            inventory.warn(f"'{name}' of '{owner}' is encrypted with Ansible Vault and was skipped — enter it as a secret")
        else:
            kept[str(name)] = value
    kept = json.loads(json.dumps(kept, default=str))
    if len(json.dumps(kept)) > MAX_HOST_VARS_BYTES:
        raise InventoryError(f"The variables of '{owner}' are larger than {MAX_HOST_VARS_BYTES // 1024} KB")
    return kept


# --------------------
#   INI
# --------------------
def expand_range(pattern):
    """'sw[01:03]' → ['sw01', 'sw02', 'sw03']; letters ('[a:c]') and steps ('[1:9:2]') like Ansible."""

    match = RANGE_RE.search(pattern)
    if not match:
        return [pattern]
    start, end, step = match.group(1), match.group(2), int(match.group(3) or 1)
    head, tail = pattern[:match.start()], pattern[match.end():]
    if start.isdigit() and end.isdigit():
        width = len(start) if start.startswith("0") and len(start) > 1 else 0
        values = [str(n).zfill(width) for n in range(int(start), int(end) + 1, max(step, 1))]
    elif len(start) == len(end) == 1 and start.isalpha() and end.isalpha():
        values = [chr(n) for n in range(ord(start), ord(end) + 1, max(step, 1))]
    else:
        raise InventoryError(f"Invalid host range '{pattern}'")
    if len(values) > MAX_RANGE:
        raise InventoryError(f"The host range '{pattern}' has more than {MAX_RANGE} hosts")
    return [name for value in values for name in expand_range(head + value + tail)]


def key_values(text, where):
    """'a=1 b="x y"' → {'a': 1, 'b': 'x y'} with the types of Ansible's INI inventory."""

    try:
        words = shlex.split(text, comments=True)
    except ValueError as e:
        raise InventoryError(f"{where}: {e}")
    variables = {}
    for word in words:
        if "=" not in word:
            raise InventoryError(f"{where}: '{word}' is not 'name=value'")
        name, value = word.split("=", 1)
        variables[name] = ini_value(value)
    return variables


def read_ini(inventory, text, filename):
    section, kind = "ungrouped", "hosts"
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        where = f"{filename}, line {number}"
        if line.startswith("["):
            if not line.endswith("]"):
                raise InventoryError(f"{where}: a section must end with ']'")
            name, _, kind = line[1:-1].strip().partition(":")
            kind = kind or "hosts"
            if kind not in ("hosts", "vars", "children"):
                raise InventoryError(f"{where}: unknown section type ':{kind}'")
            section = ALL_VARS_GROUP if name == "all" else name
            inventory.group(section)
            continue
        if kind == "vars":
            name, sep, value = line.partition("=")
            if not sep:
                raise InventoryError(f"{where}: '{line}' is not 'name=value'")
            inventory.groups[section][name.strip()] = ini_value(value.strip())
        elif kind == "children":
            child = line.split()[0]
            inventory.group(child)
            inventory.children[section].add(child)
        else:
            pattern, _, rest = line.replace("\t", " ").partition(" ")
            variables = key_values(rest, where) if rest.strip() else {}
            for host in expand_range(pattern):
                inventory.host(host, variables)
                if section != "ungrouped":
                    inventory.group(section)
                    inventory.members[section].add(host)


# --------------------
#   YAML
# --------------------
def read_yaml(inventory, text, filename):
    if text.lstrip().startswith("$ANSIBLE_VAULT"):
        raise InventoryError(f"{filename} is encrypted with Ansible Vault — decrypt it first")
    data = load_yaml(text, filename)
    if not isinstance(data, dict):
        raise InventoryError(f"{filename}: an inventory starts with groups, e.g. 'all:'")
    for name, body in data.items():
        read_yaml_group(inventory, str(name), body, filename, 0)


def read_yaml_group(inventory, name, body, filename, depth):
    if depth > 20:
        raise InventoryError(f"{filename}: groups are nested too deeply")
    group = ALL_VARS_GROUP if name == "all" else name
    inventory.group(group)
    if body is None:
        return
    if not isinstance(body, dict):
        raise InventoryError(f"{filename}: group '{name}' must contain hosts, vars or children")
    hosts = body.get("hosts") or {}
    if not isinstance(hosts, dict):
        raise InventoryError(f"{filename}: 'hosts' of group '{name}' must be a mapping ('name:' per host)")
    for pattern, variables in hosts.items():
        if variables is not None and not isinstance(variables, dict):
            raise InventoryError(f"{filename}: variables of host '{pattern}' must be a mapping")
        for host in expand_range(str(pattern)):
            inventory.host(host, clean_vars(inventory, variables, host))
            if group != ALL_VARS_GROUP:
                inventory.members[group].add(host)
    inventory.groups[group].update(clean_vars(inventory, body.get("vars"), name))
    children = body.get("children") or {}
    if not isinstance(children, dict):
        raise InventoryError(f"{filename}: 'children' of group '{name}' must be a mapping")
    for child, child_body in children.items():
        read_yaml_group(inventory, str(child), child_body, filename, depth + 1)
        if group != ALL_VARS_GROUP:
            inventory.children[group].add(str(child))


# --------------------
#   Checking and flattening
# --------------------
def finish(inventory):
    """Checks names, adds the hosts of child groups to their parents and drops empty helper groups."""

    renamed = {}
    for name in list(inventory.groups):
        if name == "ungrouped":
            continue
        clean = name if GROUP_NAME_RE.match(name) else re.sub(r"[^A-Za-z0-9_]", "_", name)
        if clean != name:
            renamed[name] = clean
            inventory.warn(f"Group '{name}' is imported as '{clean}' (NetPAC group names: letters, digits and _)")
    for old, new in renamed.items():
        if new in inventory.groups:
            raise InventoryError(f"The groups '{old}' and '{new}' would get the same name")
        inventory.groups[new] = inventory.groups.pop(old)
        inventory.members[new] = inventory.members.pop(old)
        inventory.children[new] = {renamed.get(c, c) for c in inventory.children.pop(old)}
    for name in inventory.children:
        inventory.children[name] = {renamed.get(c, c) for c in inventory.children[name]}

    for kind, names in (("host", inventory.hosts), ("group", inventory.groups)):
        seen = {}
        for name in names:
            if name.casefold() in seen:
                raise InventoryError(f"The {kind}s '{seen[name.casefold()]}' and '{name}' differ only in upper and lower case")
            seen[name.casefold()] = name
    for name in inventory.hosts:
        error = validate_hostname(name)
        if error:
            raise InventoryError(f"Host '{name}': {error}")
    for owner, variables in [*inventory.hosts.items(), *inventory.groups.items()]:
        for key in variables:
            if not VAR_NAME_RE.match(str(key)):
                raise InventoryError(f"Invalid variable name '{key}' at '{owner}'")

    # flat groups: every parent also gets the hosts of its children (and grandchildren)
    nested = [name for name, children in inventory.children.items() if children]
    for name in nested:
        seen, todo = set(), list(inventory.children[name])
        while todo:
            child = todo.pop()
            if child in seen or child == name:
                continue
            seen.add(child)
            inventory.members[name] |= inventory.members.get(child, set())
            todo.extend(inventory.children.get(child, ()))
    if nested:
        inventory.warn("NetPAC has no nested groups: the hosts of child groups were also added to their parent groups "
                       f"({', '.join(sorted(nested))}). Where a child and a parent set the same variable, check the result.")

    inventory.groups.pop("ungrouped", None)
    inventory.members.pop("ungrouped", None)
    if inventory.groups.get(ALL_VARS_GROUP):
        inventory.members[ALL_VARS_GROUP] = set(inventory.hosts)
        inventory.warn(f"The variables of 'all' are in the group '{ALL_VARS_GROUP}' with every imported host. NetPAC "
                       "gives it the same priority as other groups, so group variables don't always win over it.")
    else:
        inventory.groups.pop(ALL_VARS_GROUP, None)
        inventory.members.pop(ALL_VARS_GROUP, None)
    for name in [name for name in inventory.groups if not inventory.groups[name] and not inventory.members[name]]:
        inventory.groups.pop(name)
        inventory.members.pop(name)
    if not inventory.hosts:
        raise InventoryError("The inventory contains no hosts")
    return inventory


def group_vars_text(variables, group):
    """Group variables as NetPAC's 'name=value' lines; returns (text, warnings).

    Lists, mappings, numbers and booleans are written as literals and come back the same. Text that looks like a
    number or boolean can't stay text in this format, text with line breaks can't be written at all.
    """

    lines, warnings = [], []
    for name, value in variables.items():
        if not isinstance(value, str):
            lines.append(f"{name}={value!r}")
        elif "\n" in value:
            warnings.append(f"'{name}' of group '{group}' has line breaks and was skipped — set it as host variable")
        else:
            if ini_value(value.strip()) != value:
                warnings.append(f"'{name}' of group '{group}' ('{value}') is read as {type(ini_value(value.strip())).__name__} "
                                "by NetPAC's group variables")
            lines.append(f"{name}={value}")
    return "\n".join(lines), warnings
