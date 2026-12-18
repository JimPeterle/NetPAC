"""Values workflow steps pass on: reading them from a finished job and giving them to the next one."""

import json
import re

import yaml

MAX_OUTPUT_BYTES = 64 * 1024

VALUE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}\Z")


def parse_outputs(raw):
    """Returns (values, error) for the JSON object (bytes) a job wrote to NETPAC_OUTPUT_FILE."""

    if not raw.strip():
        return {}, None
    if len(raw) > MAX_OUTPUT_BYTES:
        return None, f"more than {MAX_OUTPUT_BYTES // 1024} KB"
    try:
        values = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, "the file is not valid JSON"
    if not isinstance(values, dict):
        return None, "the file must contain a JSON object like {\"version\": \"17.9\"}"
    for name in values:
        if not VALUE_NAME_RE.match(name):
            return None, f"invalid name '{name[:100]}' (letters, digits and _ only, not starting with a digit)"
    return values, None


def read_output_file(path):
    """Returns (values, error) of a job's output file."""

    try:
        with open(path, "rb") as f:
            return parse_outputs(f.read(MAX_OUTPUT_BYTES + 1))
    except FileNotFoundError:
        return {}, None
    except OSError as e:
        return None, f"the file could not be read ({type(e).__name__})"


def value_env(values):
    """Returns the environment variables (NETPAC_VAR_<NAME>) a script gets; nested values are JSON."""

    env = {}
    for name, value in values.items():
        if isinstance(value, list) and all(isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
            text = ",".join(str(v) for v in value)
        elif isinstance(value, str):
            text = value
        else:
            text = json.dumps(value)
        env[f"NETPAC_VAR_{name.upper()}"] = text
    return env


class UnsafeText(str):
    """Text Ansible must not read as a Jinja template."""


class UnsafeDumper(yaml.SafeDumper):
    """YAML writer that marks UnsafeText as !unsafe."""

    def ignore_aliases(self, data):
        """Writes repeated values in full."""

        return True


UnsafeDumper.add_representer(UnsafeText, lambda dumper, data: dumper.represent_scalar("!unsafe", str(data), style='"'))


def mark_unsafe(value):
    """Marks all texts in a value as UnsafeText."""

    if isinstance(value, str):
        return UnsafeText(value)
    if isinstance(value, list):
        return [mark_unsafe(v) for v in value]
    if isinstance(value, dict):
        return {k: mark_unsafe(v) for k, v in value.items()}
    return value


def extra_vars_yaml(extra_vars, untrusted):
    """Returns extra vars for Ansible in which only the variables named in 'untrusted' are marked !unsafe."""

    values = {name: mark_unsafe(value) if name in untrusted else value for name, value in extra_vars.items()}
    return yaml.dump(values, Dumper=UnsafeDumper, default_flow_style=False, sort_keys=False, allow_unicode=True)


def values_yaml(values):
    """Returns the extra vars file for Ansible.

    The values can come from devices; !unsafe keeps Ansible from running '{{ … }}' in them.
    """

    return yaml.dump(mark_unsafe(values), Dumper=UnsafeDumper, default_flow_style=False, sort_keys=False, allow_unicode=True)
