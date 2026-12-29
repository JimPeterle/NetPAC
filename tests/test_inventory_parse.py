"""Reading Ansible inventories for the host import: INI, YAML, ZIP with group_vars/host_vars, and the limits."""

import io
import zipfile

import pytest

from netpacapp.services.host_vars import dump_inventory, export_inventory, group_vars
from netpacapp.services.inventory_parse import ALL_VARS_GROUP, InventoryError, expand_range, group_vars_text, read_inventory

INI = b"""
edge01 ansible_host=10.0.0.1

[ios]
sw[01:03].lab ansible_host=10.1.0.1 ansible_port=2222  # comment
; another comment

[nxos]
core-1 ansible_network_os=cisco.nxos description="core switch"

[switches:children]
ios
nxos

[switches:vars]
ansible_connection=network_cli
ntp=['10.0.0.1', '10.0.0.2']

[all:vars]
ansible_user=netpac
"""

YAML = b"""
all:
  vars:
    ansible_user: netpac
  hosts:
    edge01:
  children:
    routers:
      hosts:
        r1:
          ansible_host: 10.0.0.9
          token: !vault |
            $ANSIBLE_VAULT;1.1;AES256
            6162
        r[2:3]:
      vars:
        interfaces: {Gi1: {vlan: 10}}
      children:
        core:
          hosts:
            c1:
"""


def zipped(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def members(inventory):
    return {group: sorted(hosts) for group, hosts in inventory.members.items()}


def test_ini_inventory():
    inventory = read_inventory(INI, "hosts.ini")
    assert sorted(inventory.hosts) == ["core-1", "edge01", "sw01.lab", "sw02.lab", "sw03.lab"]
    assert inventory.hosts["sw02.lab"] == {"ansible_host": "10.1.0.1", "ansible_port": 2222}
    assert inventory.hosts["core-1"]["description"] == "core switch"
    assert inventory.groups["switches"] == {"ansible_connection": "network_cli", "ntp": ["10.0.0.1", "10.0.0.2"]}
    assert inventory.groups[ALL_VARS_GROUP] == {"ansible_user": "netpac"}
    assert members(inventory)["switches"] == ["core-1", "sw01.lab", "sw02.lab", "sw03.lab"]
    assert members(inventory)[ALL_VARS_GROUP] == sorted(inventory.hosts)
    assert any("no nested groups" in warning for warning in inventory.warnings)


def test_yaml_inventory():
    inventory = read_inventory(YAML, "inventory.yml")
    assert sorted(inventory.hosts) == ["c1", "edge01", "r1", "r2", "r3"]
    assert inventory.hosts["r1"] == {"ansible_host": "10.0.0.9"}
    assert any("'token' of 'r1' is encrypted" in warning for warning in inventory.warnings)
    assert members(inventory)["routers"] == ["c1", "r1", "r2", "r3"]
    assert members(inventory)["core"] == ["c1"]
    assert inventory.groups["routers"] == {"interfaces": {"Gi1": {"vlan": 10}}}


def test_the_format_is_found_without_extension():
    assert sorted(read_inventory(INI, "hosts").hosts)[0] == "core-1"
    assert "r1" in read_inventory(YAML, "inventory").hosts


def test_zip_with_group_vars_and_host_vars():
    data = zipped({
        "inv/hosts.ini": "[ios]\nsw1.example.com\n",
        "inv/group_vars/ios.yml": "ansible_network_os: cisco.ios\n",
        "inv/group_vars/all/main.yml": "ntp: 1.1.1.1\n",
        "inv/group_vars/ios/vault.yml": "$ANSIBLE_VAULT;1.1;AES256\n3131\n",
        "inv/host_vars/sw1.example.com": "ansible_host: 10.9.9.9\n",
        "inv/host_vars/ghost.yml": "a: 1\n",
        "inv/.git/config": "x",
        "__MACOSX/inv/._hosts.ini": "x",
    })
    inventory = read_inventory(data, "inventory.zip")
    assert inventory.hosts == {"sw1.example.com": {"ansible_host": "10.9.9.9"}}
    assert inventory.groups == {"ios": {"ansible_network_os": "cisco.ios"}, ALL_VARS_GROUP: {"ntp": "1.1.1.1"}}
    assert any("vault.yml is encrypted" in warning for warning in inventory.warnings)
    assert any("ghost.yml belongs to no host" in warning for warning in inventory.warnings)


def test_zip_needs_one_inventory_file():
    with pytest.raises(InventoryError, match="exactly one inventory file"):
        read_inventory(zipped({"a.ini": "h1\n", "b.ini": "h2\n"}), "x.zip")
    with pytest.raises(InventoryError, match="damaged"):
        read_inventory(b"PK\x03\x04broken", "x.zip")


@pytest.mark.parametrize("pattern, hosts", [
    ("sw[1:3]", ["sw1", "sw2", "sw3"]),
    ("sw[08:10].lab", ["sw08.lab", "sw09.lab", "sw10.lab"]),
    ("r[a:c]", ["ra", "rb", "rc"]),
    ("n[0:6:3]", ["n0", "n3", "n6"]),
    ("x[1:2]-[a:b]", ["x1-a", "x1-b", "x2-a", "x2-b"]),
])
def test_host_ranges(pattern, hosts):
    assert expand_range(pattern) == hosts


@pytest.mark.parametrize("data, name, message", [
    (b"", "hosts.ini", "no hosts"),
    (b"[ios\nsw1", "hosts.ini", "must end with"),
    (b"sw1 port", "hosts.ini", "not 'name=value'"),
    (b"[ios:weird]\nsw1", "hosts.ini", "unknown section"),
    (b"sw[1:9999]", "hosts.ini", "more than"),
    (b"bad/host", "hosts.ini", "Hostname"),
    (b"SW1\nsw1", "hosts.ini", "upper and lower case"),
    (b"all:\n  hosts: [a]", "inv.yml", "must be a mapping"),
    (b"a: &x {hosts: {h: }}\nb: *x", "inv.yml", "anchors"),
    (b"$ANSIBLE_VAULT;1.1;AES256\n31", "inv.yml", "Vault"),
    (b"\xff\xfe", "hosts.ini", "UTF-8"),
    (b"sw1 1bad=x", "hosts.ini", "Invalid variable name"),
])
def test_broken_inventories(data, name, message):
    with pytest.raises(InventoryError, match=message):
        read_inventory(data, name)


def test_group_names_are_made_valid():
    inventory = read_inventory(b"[core-switches]\nsw1\n", "hosts.ini")
    assert list(inventory.groups) == ["core_switches"] and members(inventory) == {"core_switches": ["sw1"]}
    assert any("imported as 'core_switches'" in warning for warning in inventory.warnings)


def test_group_variables_come_back_the_same():
    variables = {"interfaces": {"Gi1": {"vlan": 10}}, "enabled": True, "n": None, "l": ["a", "b"], "s": "x y", "f": 1.5}
    text, warnings = group_vars_text(variables, "g")
    assert group_vars(text) == variables and warnings == []


def test_group_variables_that_change_are_reported():
    text, warnings = group_vars_text({"port": "22", "motd": "a\nb"}, "g")
    assert text == "port=22"
    assert "read as int" in warnings[0] and "line breaks" in warnings[1]


def test_yaml_can_not_create_python_objects():
    for text in ("all:\n  hosts:\n    sw1:\n      x: !!python/object/apply:os.system ['id']\n",
                 "all:\n  vars:\n    x: !!python/name:os.system\n"):
        with pytest.raises(InventoryError):
            read_inventory(text.encode(), "hosts.yml")


def test_the_export_is_read_again_by_the_import():
    hosts = {"sw1": {"ansible_host": "10.0.0.1", "ports": [1, 2]}, "sw2": {}, "lonely": {"x": "a b"}}
    groups = {"ios": ({"ansible_network_os": "cisco.ios", "retries": 3}, {"sw1", "sw2"}),
              "core": ({}, {"sw1"}), "empty": ({"a": 1}, set())}
    exported = export_inventory(hosts, groups)
    assert exported["all"]["hosts"]["sw2"] is None
    assert exported["all"]["children"]["core"] == {"hosts": {"sw1": None}}

    stream = io.StringIO()
    dump_inventory(exported, stream)
    inventory = read_inventory(stream.getvalue().encode(), "netpac-inventory.yml")
    assert inventory.hosts == {"sw1": {"ansible_host": "10.0.0.1", "ports": [1, 2]}, "sw2": {}, "lonely": {"x": "a b"}}
    assert inventory.members["ios"] == {"sw1", "sw2"} and inventory.members["core"] == {"sw1"}
    assert inventory.groups["ios"] == {"ansible_network_os": "cisco.ios", "retries": 3}
