import io

import pytest
import yaml

from netpacapp.services.host_vars import (MAX_HOST_VARS_BYTES, add_missing_vars, build_inventory, dump_inventory, dump_vars, group_vars, host_vars_text,
                       load_host_vars, merge_vars, parse_host_vars, show_value)

CONFIG = """# Interfaces for the config template
ansible_port: 2222
ntp_servers:
  - 10.0.0.1
  - 10.0.0.2
vlans:
  - id: 10
    name: mgmt
  - id: 20
    name: voice
interfaces:
  Gi1/0/1: {description: Uplink, vlan: 10}
snmp_enabled: true
"""


def test_yaml_with_lists_and_nested_values():
    variables, error = parse_host_vars(CONFIG)
    assert error is None
    assert variables["ansible_port"] == 2222
    assert variables["ntp_servers"] == ["10.0.0.1", "10.0.0.2"]
    assert variables["vlans"][1] == {"id": 20, "name": "voice"}
    assert variables["interfaces"]["Gi1/0/1"]["vlan"] == 10
    assert variables["snmp_enabled"] is True


@pytest.mark.parametrize("text", ["", "   \n", "# only a comment\n"])
def test_empty_variables(text):
    assert parse_host_vars(text) == ({}, None)


@pytest.mark.parametrize("text, message", [
    ("just text", "name: value"),
    ("- a\n- b\n", "name: value"),
    ("1abc: x\n", "Invalid variable name"),
    ("bad-name: x\n", "Invalid variable name"),
    ("a: [1, 2\n", "Invalid YAML"),
    ("base: &b {x: 1}\ncopy: *b\n", "aliases"),
    ("x: !!python/object/apply:os.system ['id']\n", "Invalid YAML"),
])
def test_invalid_variables(text, message):
    variables, error = parse_host_vars(text)
    assert variables is None and message in error


def test_too_large():
    assert "too long" in parse_host_vars("a: '" + "x" * MAX_HOST_VARS_BYTES + "'\n")[1]


def test_dates_become_text():
    assert parse_host_vars("since: 2026-01-31\n")[0] == {"since": "2026-01-31"}


def test_old_name_value_lines_keep_their_types():
    # Before YAML, host variables were 'name=value' lines read like Ansible's INI inventory
    old = "ansible_port=2222\nmotd=Hello: world\nflag=True\nurl=http://x:8080/a=b\n"
    assert load_host_vars(old) == {"ansible_port": 2222, "motd": "Hello: world", "flag": True, "url": "http://x:8080/a=b"}
    assert yaml.safe_load(host_vars_text(old)) == load_host_vars(old)


def test_yaml_text_is_kept_as_written():
    assert host_vars_text(CONFIG) == CONFIG
    assert host_vars_text(None) == ""


def test_group_vars_keep_ini_types():
    assert group_vars("port=22\nname=core\nenabled=True\n") == {"port": 22, "name": "core", "enabled": True}


def test_merge_follows_ansible_order():
    merged = merge_vars([("group core", {"ntp": "1.1.1.1", "port": 22}), ("group edge", {"port": 23}),
                         ("NetBox", {"ansible_host": "10.0.0.1"}), ("host", {"port": 2222})])
    assert list(merged) == ["ansible_host", "ntp", "port"]
    assert merged["port"] == {"value": 2222, "source": "host", "overridden": ["group core", "group edge"]}
    assert merged["ntp"]["source"] == "group core" and merged["ntp"]["overridden"] == []


def test_values_are_shown_as_short_text():
    assert show_value("text") == "text"
    assert show_value(22) == "22"
    assert show_value(True) == "true" and show_value(None) == "null"
    assert show_value([10, 20]) == "[10, 20]"
    assert show_value({"a": 1}) == "{a: 1}"


def test_inventory_for_ansible():
    inventory = build_inventory(
        ["r1", "r2", "localhost"], {"core": {"r1", "r2"}},
        {"r1": {"ansible_host": "10.0.0.1", "vlans": [10, 20]}}, {"core": {"ntp": "1.1.1.1"}})
    assert inventory == {"all": {"children": {
        "targets": {"hosts": {"r1": {"ansible_host": "10.0.0.1", "vlans": [10, 20]}, "r2": None,
                              "localhost": {"ansible_connection": "local"}}},
        "core": {"hosts": {"r1": None, "r2": None}, "vars": {"ntp": "1.1.1.1"}},
    }}}
    stream = io.StringIO()
    dump_inventory(inventory, stream)
    assert yaml.safe_load(stream.getvalue()) == inventory


def test_group_named_targets_keeps_hosts_and_variables():
    inventory = build_inventory(["r1"], {"targets": {"r1"}}, {"r1": {"a": 1}}, {"targets": {"ntp": "1.1.1.1"}})
    assert inventory["all"]["children"]["targets"] == {"hosts": {"r1": {"a": 1}}, "vars": {"ntp": "1.1.1.1"}}


def test_dump_vars():
    assert dump_vars({}) == ""
    assert yaml.safe_load(dump_vars({"vlans": [10, 20], "name": "core"})) == {"vlans": [10, 20], "name": "core"}


def test_add_missing_vars():
    extra = {"ansible_host": "10.0.0.1", "ansible_network_os": "cisco.ios.ios"}
    assert load_host_vars(add_missing_vars(None, extra)) == extra
    # The host's own values win, its text and comments stay
    text = "# my router\nansible_host: 10.9.9.9\nvlans: [10, 20]\n"
    result = add_missing_vars(text, extra)
    assert result.endswith(text) and load_host_vars(result) == {
        "ansible_network_os": "cisco.ios.ios", "ansible_host": "10.9.9.9", "vlans": [10, 20]}
    assert add_missing_vars(text, {"ansible_host": "10.0.0.1"}) == text and add_missing_vars(None, {}) is None
    # Text that can't follow other lines is written again
    for stored in ("{port: 22}", "port=22", "---\nport: 22\n", "  port: 22"):
        assert load_host_vars(add_missing_vars(stored, extra)) == {**extra, "port": 22}, stored
