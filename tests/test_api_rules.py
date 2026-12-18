from datetime import datetime

import pytest

from netpacapp.web.api_rules import (TOKEN_PREFIX, bearer_token, clean_group, clean_host, clean_launch, clean_vars, hash_token,
                       job_to_dict, may_create_token, may_use_api, new_token, token_expiry, validate_token_name, variables_problem, vars_to_dict)
from netpacapp.services.host_vars import dump_vars, group_vars, load_host_vars


def test_new_token_is_random_and_only_hash_is_stored():
    token, token_hash, prefix = new_token()
    other, _, _ = new_token()
    assert token.startswith(TOKEN_PREFIX) and len(token) > 40
    assert token != other
    assert token_hash == hash_token(token) and token not in token_hash and len(token_hash) == 64
    assert token.startswith(prefix) and len(prefix) == len(TOKEN_PREFIX) + 6


@pytest.mark.parametrize("header, token", [
    ("Bearer nppat-abc", "nppat-abc"), ("bearer nppat-abc", "nppat-abc"), ("Bearer  nppat-abc ", "nppat-abc"),
    (None, None), ("", None), ("nppat-abc", None), ("Basic nppat-abc", None), ("Bearer abc", None),
    ("Bearer nppat-" + "x" * 300, None),
])
def test_bearer_token(header, token):
    assert bearer_token(header) == token


def test_token_expiry():
    now = datetime(2026, 1, 1)
    assert token_expiry("90", now) == datetime(2026, 4, 1)
    assert token_expiry(365, now) == datetime(2027, 1, 1)
    for days in ("0", "7", "366", "abc", None, "-30"):
        assert token_expiry(days, now) is None


@pytest.mark.parametrize("username, role, allowed", [
    ("anna", "operator", True), ("anna", "admin", True), ("anna", "viewer", False), ("anna", "root", False),
    ("admin", "admin", False),     # the local user 'admin' never gets a token
    ("admin", "operator", False),
    ("anna", None, False),         # deleted user
])
def test_who_may_use_the_api(username, role, allowed):
    assert may_use_api(username, role) is allowed


@pytest.mark.parametrize("creator, creator_role, owner, owner_role, allowed", [
    ("admin", "admin", "anna", "operator", True),   # admins for every operator and admin
    ("admin", "admin", "boss", "admin", True),
    ("boss", "admin", "anna", "operator", True),
    ("boss", "admin", "boss", "admin", True),
    ("boss", "admin", "carla", "admin", True),
    ("anna", "operator", "anna", "operator", True),  # operator for themselves
    ("anna", "operator", "otto", "operator", False),  # not for others
    ("anna", "operator", "boss", "admin", False),
    ("admin", "admin", "admin", "admin", False),     # no tokens for the local user 'admin'
    ("boss", "admin", "admin", "admin", False),
    ("admin", "admin", "vera", "viewer", False),     # no tokens for viewers
    ("vera", "viewer", "vera", "viewer", False),
])
def test_who_may_create_tokens(creator, creator_role, owner, owner_role, allowed):
    assert may_create_token(creator, creator_role, owner, owner_role) is allowed


def test_token_name():
    assert validate_token_name("inventory sync") is None
    assert validate_token_name("")
    assert validate_token_name("x" * 101)


def test_host_create_defaults():
    assert clean_host({"hostname": " r1 "}) == (
        {"hostname": "r1", "description": "", "groups": [], "is_active": True, "vars": {}}, None)


def test_host_create_with_all_fields():
    values, error = clean_host({"hostname": "r1", "description": "Core", "groups": ["core", "core", "edge"],
                                "is_active": False, "vars": {"ansible_host": "10.0.0.1", "vlans": [10, 20]}})
    assert error is None
    assert values == {"hostname": "r1", "description": "Core", "groups": ["core", "edge"], "is_active": False,
                      "vars": {"ansible_host": "10.0.0.1", "vlans": [10, 20]}}


@pytest.mark.parametrize("data", [
    None, [], "r1", {}, {"hostname": ""}, {"hostname": "r1 r2"}, {"hostname": 5},
    {"hostname": "r1", "groups": "core"}, {"hostname": "r1", "groups": [1]},
    {"hostname": "r1", "is_active": "yes"}, {"hostname": "r1", "description": 5},
    {"hostname": "r1", "password": "x"}, {"hostname": "r1", "vars": "a=1"}, {"hostname": "r1", "vars": {"1a": "x"}},
])
def test_host_create_errors(data):
    assert clean_host(data)[1]


def test_host_patch_only_checks_given_fields():
    assert clean_host({"is_active": False}, partial=True) == ({"is_active": False}, None)
    assert clean_host({"groups": []}, partial=True) == ({"groups": []}, None)
    assert clean_host({}, partial=True)[1] == "Nothing to change"
    assert clean_host({"hostname": "bad name"}, partial=True)[1]


def test_group_create():
    assert clean_group({"name": "core", "ansible_vars": {"ntp_server": "10.0.0.1", "port": 22, "check": True}}) == (
        {"name": "core", "ansible_vars": "ntp_server=10.0.0.1\nport=22\ncheck=true"}, None)
    assert clean_group({"name": "edge"}) == ({"name": "edge", "ansible_vars": ""}, None)


@pytest.mark.parametrize("data", [
    {}, {"name": ""}, {"name": "core net"}, {"name": "core-net"}, {"name": 1},
    {"name": "core", "ansible_vars": "a=1"}, {"name": "core", "ansible_vars": {"1a": "x"}},
    {"name": "core", "ansible_vars": {"a": "x\ny=2"}}, {"name": "core", "ansible_vars": {"a": [1]}},
    {"name": "core", "hosts": []},
])
def test_group_create_errors(data):
    assert clean_group(data)[1]


def test_group_patch():
    assert clean_group({"ansible_vars": {"a": "1"}}, partial=True) == ({"ansible_vars": "a=1"}, None)
    assert clean_group({"ansible_vars": None}, partial=True) == ({"ansible_vars": ""}, None)
    assert clean_group({"name": "other"}, partial=True)[1] == "Groups can't be renamed"
    assert clean_group({}, partial=True)[1] == "Nothing to change"


def test_vars_round_trip():
    text, error = clean_vars({"ntp_server": "10.0.0.1", "url": "http://x/?a=b"})
    assert error is None
    assert vars_to_dict(text) == {"ntp_server": "10.0.0.1", "url": "http://x/?a=b"}


def test_clean_launch():
    assert clean_launch({}) == ({"vars": {}, "dry_run": False}, None)
    assert clean_launch({"vars": {"a": 1}, "dry_run": True}) == ({"vars": {"a": 1}, "dry_run": True}, None)
    for wrong in (None, [], {"vars": []}, {"dry_run": "yes"}, {"target": "all"}):
        assert clean_launch(wrong)[1], wrong
    assert "Unknown field" in clean_launch({"vars": {}}, allowed=())[1]


def test_job_to_dict():
    queued = datetime(2026, 12, 18, 14, 3, 11)
    row = (5, "ansible", "update.yml", None, "olga", "planned", 0, queued, None, None, '{"template": "Update", "password": "***"}')
    job = job_to_dict(row)
    assert job["status"] == "queued" and job["started_at"] is None and job["template"] == "Update" and "password" not in job
    assert job_to_dict((*row[:5], "running", *row[6:]))["started_at"] == "2026-12-18T14:03:11"
    assert job_to_dict((*row[:10], "broken"))["template"] is None


@pytest.mark.parametrize("variables", [
    {"ntp_server": "10.0.0.1", "vlans": [{"id": 10, "name": "mgmt"}], "note": "100 % {ok}"},
    {"ansible_host": "10.0.0.1", "ansible_port": 2222, "ansible_user": "DOM\\netops", "ansible_password": "x y"},
    {"ansible_host": "2001:db8::1", "ansible_connection": "ansible.netcommon.network_cli", "ansible_network_os": "cisco.ios.ios"},
    {"ansible_host": "::ffff:10.0.0.1", "ansible_become": True, "ansible_become_method": "enable"},
])
def test_usual_variables_are_accepted(variables):
    assert variables_problem(load_host_vars(dump_vars(variables)), {}) is None


@pytest.mark.parametrize("variables", [
    {"ansible_ssh_common_args": "-o ProxyCommand=id"}, {"ansible_ssh_executable": "/tmp/x"}, {"ansible_python_interpreter": "/tmp/x"},
    {"ansible_connection": "local"}, {"ansible_host": "localhost"}, {"ansible_host": "127.0.0.1"}, {"ansible_host": "::1"},
    {"ansible_host": "-oProxyCommand=id"}, {"ansible_user": "-x"}, {"ansible_port": "22 -x"}, {"ansible_host": ["r1"]},
    {"note": "{{ lookup('pipe', 'id') }}"}, {"a": [{"b": "{% if 1 %}"}]}, {"a": {"{{ x }}": 1}},
])
def test_variables_that_could_run_commands_are_refused(variables):
    assert variables_problem(load_host_vars(dump_vars(variables)), {})


@pytest.mark.parametrize("value", ["['{' '{ lookup() }}']", "['\\x7b\\x7b x }}']"])
def test_group_variables_are_checked_as_ansible_gets_them(value):
    # lists are read as Python literals, so the template only appears after reading
    text, error = clean_vars({"a": value})
    assert error is None and "{{" not in text
    assert variables_problem(group_vars(text), {})


@pytest.mark.parametrize("separator", ["\n", "\r", "\u2028", "\x0b", "\x85"])
def test_group_variable_cannot_add_a_second_one(separator):
    assert clean_vars({"a": f"x{separator}ansible_ssh_common_args=y"})[1]


def test_stored_variables_can_be_sent_back():
    stored = {"ansible_connection": "local", "name": "{{ inventory_hostname }}"}
    assert variables_problem({**stored, "a": "b"}, stored) is None
    assert variables_problem({**stored, "name": "{{ other }}"}, stored)


def test_netpac_server_is_no_host():
    assert clean_host({"hostname": "LocalHost"})[1] and clean_host({"hostname": "127.0.0.1"}, partial=True)[1]
