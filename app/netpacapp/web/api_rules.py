import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta

from netpacapp.core.roles import PROTECTED_ADMIN, effective_role, role_at_least
from netpacapp.core.validation import parse_extra_vars, validate_hostname
from netpacapp.services.netbox_sync import RESERVED_NAMES, is_loopback


TOKEN_PREFIX = "nppat-"

TOKEN_DAYS = (30, 90, 365)

MAX_TOKEN_NAME_LENGTH = 100

MAX_GROUP_NAME_LENGTH = 255

MAX_DESCRIPTION_LENGTH = 2000

GROUP_NAME_RE = re.compile(r"^[a-zA-Z0-9_]+\Z")

VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")

HOST_FIELDS = {"hostname", "description", "groups", "is_active", "vars"}

GROUP_FIELDS = {"name", "ansible_vars"}


def new_token():
    """Returns (token, token_hash, prefix) for a new API token; only the hash and prefix are stored."""

    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_token(token), token[:len(TOKEN_PREFIX) + 6]


def hash_token(token):
    """Returns the SHA-256 hash under which a token is stored."""

    return hashlib.sha256(token.encode()).hexdigest()


def bearer_token(header):
    """Returns the token from an 'Authorization: Bearer nppat-…' header, else None."""

    scheme, _, token = (header or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token.startswith(TOKEN_PREFIX) or len(token) > 200:
        return None
    return token


def token_expiry(days, now=None):
    """Returns the expiry date for a validity in days, or None if that validity is not offered."""

    try:
        days = int(days)
    except (TypeError, ValueError):
        return None
    if days not in TOKEN_DAYS:
        return None
    return (now or datetime.now()) + timedelta(days=days)


def may_use_api(username, role):
    """True if the user may use API tokens: operators and admins, but not viewers and not the local user 'admin'."""

    return role is not None and username != PROTECTED_ADMIN and role_at_least(effective_role(username, role), "operator")


def may_create_token(creator, creator_role, owner, owner_role):
    """Admins create tokens for everyone who may use the API, operators only for themselves."""

    if not may_use_api(owner, owner_role):
        return False
    return effective_role(creator, creator_role) == "admin" or creator == owner


def validate_token_name(name):
    """Returns an error message if the token name is invalid, else None."""

    if not name:
        return "Token name is required"
    if len(name) > MAX_TOKEN_NAME_LENGTH:
        return f"Token name is too long (max. {MAX_TOKEN_NAME_LENGTH} characters)"
    return None


def vars_to_dict(text):
    """Returns the stored group variables ('key=value' lines) as a dict."""

    return parse_extra_vars(text)


def clean_vars(value):
    """Returns (text, error) for group variables sent as a JSON object."""

    if not isinstance(value, dict):
        return None, "ansible_vars must be an object, e.g. {\"ntp_server\": \"10.0.0.1\"}"
    lines = []
    for key, val in value.items():
        if not VAR_NAME_RE.match(key):
            return None, f"Invalid variable name '{key}' (letters, digits and _ only, not starting with a digit)"
        if isinstance(val, bool):
            val = "true" if val else "false"
        elif isinstance(val, (int, float)):
            val = str(val)
        elif not isinstance(val, str):
            return None, f"Value of '{key}' must be a string, number or boolean"
        # splitlines() as when reading: it also splits at characters like U+2028
        if len(val.splitlines()) > 1:
            return None, f"Value of '{key}' must be a single line"
        lines.append(f"{key}={val.strip()}")
    return "\n".join(lines), None


MAX_HOST_VARS_BYTES = 64 * 1024


def clean_host_vars(value):
    """Returns (variables, error) for the variables of a host: any JSON values, including lists and objects."""

    if not isinstance(value, dict):
        return None, "vars must be an object, e.g. {\"ansible_host\": \"10.0.0.1\", \"vlans\": [10, 20]}"
    for key in value:
        if not VAR_NAME_RE.match(key) or len(key) > 100:
            return None, f"Invalid variable name '{key}' (letters, digits and _, not starting with a digit)"
    if len(json.dumps(value)) > MAX_HOST_VARS_BYTES:
        return None, f"vars are too large (max. {MAX_HOST_VARS_BYTES // 1024} KB)"
    return value, None


CONNECTION_TYPES = {"ssh", "paramiko", "paramiko_ssh", "network_cli", "netconf", "httpapi", "winrm", "psrp"}

TEMPLATE_MARKS = ("{{", "{%", "{#")


def is_remote_address(value):
    """True for a hostname or IP address that isn't the NetPAC server itself."""

    text = str(value)
    if text.lower() in RESERVED_NAMES or is_loopback(text):
        return False
    return validate_hostname(text) is None or bool(re.match(r"^::?[0-9A-Fa-f:.]+\Z", text))


# The 'ansible_…' variables the API accepts, each with the check of its value. All others are refused:
# many of them make Ansible run a program on the NetPAC server (e.g. ansible_ssh_common_args)
ANSIBLE_VAR_CHECKS = {
    "ansible_host": is_remote_address,
    "ansible_port": lambda value: bool(re.match(r"^[0-9]{1,5}\Z", str(value))),
    "ansible_user": lambda value: bool(re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.@\\$-]*\Z", str(value))),
    "ansible_password": lambda value: isinstance(value, (str, int, float)),
    "ansible_network_os": lambda value: bool(re.match(r"^[A-Za-z0-9_.]+\Z", str(value))),
    "ansible_connection": lambda value: str(value).removeprefix("ansible.netcommon.") in CONNECTION_TYPES,
    "ansible_become": lambda value: str(value).lower() in ("true", "false", "yes", "no", "1", "0"),
    "ansible_become_method": lambda value: value in ("enable", "ansible.netcommon.enable", "sudo"),
    "ansible_become_password": lambda value: isinstance(value, (str, int, float)),
}


def has_template(value):
    """True if a value contains a Jinja template anywhere, also in lists, objects and their keys."""

    if isinstance(value, str):
        return any(mark in value for mark in TEMPLATE_MARKS)
    if isinstance(value, dict):
        return any(has_template(key) or has_template(item) for key, item in value.items())
    if isinstance(value, list):
        return any(has_template(item) for item in value)
    return False


def variables_problem(variables, stored):
    """Returns why variables sent to the API are refused, or None.

    A token must not be able to run commands on the NetPAC server. Both arguments are the variables as Ansible
    gets them (not as they were sent); variables that are already stored with the same value stay allowed.
    """

    for name, value in variables.items():
        if name in stored and stored[name] == value:
            continue
        if has_template(value):
            return f"'{name}' contains a template ({{{{ … }}}}) — templates can only be set in the web interface"
        if name.startswith("ansible_"):
            check = ANSIBLE_VAR_CHECKS.get(name)
            if check is None:
                return f"'{name}' can only be set in the web interface"
            if not check(value):
                return f"Invalid value for '{name}'"
    return None


def unknown_fields(data, allowed):
    """Returns an error message for fields the API doesn't know, else None."""

    unknown = sorted(set(data) - allowed)
    return f"Unknown field(s): {', '.join(unknown)}" if unknown else None


def clean_host(data, partial=False):
    """Returns (values, error) for a host sent to the API; with partial (PATCH) only the given fields are checked."""

    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"
    error = unknown_fields(data, HOST_FIELDS)
    if error:
        return None, error

    values = {}
    if "hostname" in data or not partial:
        hostname = data.get("hostname")
        if not isinstance(hostname, str):
            return None, "hostname is required and must be a string"
        hostname = hostname.strip()
        error = validate_hostname(hostname)
        if error:
            return None, error
        if hostname.lower() in RESERVED_NAMES:
            return None, f"'{hostname}' is the NetPAC server itself and can only be added in the web interface"
        values["hostname"] = hostname

    if "description" in data:
        description = data["description"] if data["description"] is not None else ""
        if not isinstance(description, str):
            return None, "description must be a string"
        if len(description) > MAX_DESCRIPTION_LENGTH:
            return None, f"description is too long (max. {MAX_DESCRIPTION_LENGTH} characters)"
        values["description"] = description.strip()
    elif not partial:
        values["description"] = ""

    if "groups" in data:
        groups = data["groups"]
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            return None, "groups must be a list of group names"
        values["groups"] = list(dict.fromkeys(g.strip() for g in groups if g.strip()))
    elif not partial:
        values["groups"] = []

    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            return None, "is_active must be true or false"
        values["is_active"] = data["is_active"]
    elif not partial:
        values["is_active"] = True

    if "vars" in data:
        variables, error = clean_host_vars(data["vars"] if data["vars"] is not None else {})
        if error:
            return None, error
        values["vars"] = variables
    elif not partial:
        values["vars"] = {}

    if partial and not values:
        return None, "Nothing to change"
    return values, None


def clean_group(data, partial=False):
    """Returns (values, error) for a group sent to the API; groups can't be renamed (PATCH only changes ansible_vars)."""

    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"
    error = unknown_fields(data, GROUP_FIELDS)
    if error:
        return None, error

    values = {}
    if partial:
        if "name" in data:
            return None, "Groups can't be renamed"
    else:
        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            return None, "name is required and must be a string"
        name = name.strip()
        if len(name) > MAX_GROUP_NAME_LENGTH or not GROUP_NAME_RE.match(name):
            return None, "Group name can only contain letters, numbers, and underscores"
        values["name"] = name

    if "ansible_vars" in data:
        text, error = clean_vars(data["ansible_vars"] if data["ansible_vars"] is not None else {})
        if error:
            return None, error
        values["ansible_vars"] = text
    elif not partial:
        values["ansible_vars"] = ""

    if partial and not values:
        return None, "Nothing to change"
    return values, None


LAUNCH_FIELDS = {"vars", "dry_run"}

# Names of the API for statuses that are only clear inside NetPAC
PUBLIC_STATUSES = {"planned": "queued", "approval": "waiting_for_approval"}


def public_status(status):
    """Returns the status of a job, step or workflow run as the API names it."""

    return PUBLIC_STATUSES.get(status, status)


def clean_launch(data, allowed=LAUNCH_FIELDS):
    """Returns (values, error) for the body of a launch request: survey values (vars) and dry_run, both optional."""

    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"
    error = unknown_fields(data, set(allowed))
    if error:
        return None, error
    values = {"vars": data.get("vars", {}), "dry_run": data.get("dry_run", False)}
    if not isinstance(values["vars"], dict):
        return None, "vars must be an object, e.g. {\"version\": \"17.9\"}"
    if not isinstance(values["dry_run"], bool):
        return None, "dry_run must be true or false"
    return values, None


def api_time(value):
    """Formats a date of the database (server time, no time zone) as ISO 8601."""

    return value.isoformat(timespec="seconds") if value else None


def template_to_dict(row, fields):
    """Builds the API form of a template from (id, name, description, type, file, target) and its survey fields."""

    return {"id": row[0], "name": row[1], "description": row[2] or "", "type": row[3], "file": row[4], "target": row[5] or "",
            "fields": [{"name": f["var_name"], "label": f["label"], "type": f["field_type"], "required": f["required"],
                        "default": f["default_value"], "options": f["options"]} for f in fields]}


def job_to_dict(row):
    """Builds the API form of a job from (id, type, file, target, user, status, dry run, started, finished, duration, variables)."""

    try:
        variables = json.loads(row[10] or "{}")
    except ValueError:
        variables = {}
    if not isinstance(variables, dict):
        variables = {}
    # started_at of a queued job is the time it was added to the queue
    return {"id": row[0], "type": row[1] or "python", "file": row[2], "target": row[3] or "", "user": row[4],
            "status": public_status(row[5]), "dry_run": bool(row[6]),
            "started_at": None if row[5] == "planned" else api_time(row[7]), "finished_at": api_time(row[8]), "duration": row[9],
            "template": variables.get("template"), "workflow_run": variables.get("workflow_run")}


def run_to_dict(run):
    """Builds the API form of a workflow run from load_run() of the workflow service."""

    waiting = run["status"] == "running" and any(node["status"] == "approval" for node in run["nodes"].values())
    return {"id": run["run_id"], "workflow_id": run["workflow_id"], "name": run["name"], "user": run["user_id"],
            "status": public_status("approval" if waiting else run["status"]),
            "started_at": api_time(run["started_at"]), "finished_at": api_time(run["finished_at"]),
            "steps": [{"key": key, "name": node["name"], "kind": node["kind"], "status": public_status(node["status"]),
                       "job_id": node["job_id"], "message": node["message"], "values": node["values"]}
                      for key, node in run["nodes"].items()]}
