import pytest

from netpacapp.core.ldap_rules import (LDAP_DEFAULT_FILTER, LOCK_REASONS, directory_state, dn_key, read_ldap_form, role_from_groups,
                                       user_filter_for)
from netpacapp.core.usernames import match_directory_name

ADMINS = "CN=NetPAC Admins,OU=Groups,DC=example,DC=com"
OPERATORS = "CN=NetPAC Operators,OU=Groups,DC=example,DC=com"
USERS = "CN=NetPAC Users,OU=Groups,DC=example,DC=com"

FORM = {"server_url": "ldaps://dc01.example.com", "base_dn": "DC=example,DC=com", "user_filter": "", "timeout": "5",
        "verify_cert": "on"}


def test_the_filter_gets_the_escaped_name_everywhere():
    config = {"user_filter": LDAP_DEFAULT_FILTER}
    assert user_filter_for(config, "j\\2a") == "(|(sAMAccountName=j\\2a)(userPrincipalName=j\\2a))"


def test_dns_are_compared_like_the_directory_does():
    assert dn_key("CN=NetPAC Admins, OU=Groups ,DC=Example,DC=com") == dn_key(ADMINS)
    assert dn_key("cn = netpac admins,ou=groups,dc=example,dc=com") == dn_key(ADMINS)
    assert dn_key(OPERATORS) != dn_key(ADMINS)


def test_without_groups_everyone_may_log_in_and_netpac_keeps_the_role():
    assert role_from_groups({}, []) == (True, None)
    assert role_from_groups({}, [ADMINS]) == (True, None)


def test_the_login_group_lets_only_its_members_in():
    config = {"login_group": USERS}
    assert role_from_groups(config, [USERS.upper()]) == (True, None)
    assert role_from_groups(config, [OPERATORS]) == (False, None)


@pytest.mark.parametrize("groups, expected", [
    ([ADMINS, OPERATORS], (True, "admin")),
    ([OPERATORS], (True, "operator")),
    ([USERS], (True, "viewer")),
    ([], (True, "viewer")),
])
def test_admin_and_operator_groups_give_the_role(groups, expected):
    assert role_from_groups({"admin_group": ADMINS, "operator_group": OPERATORS}, groups) == expected


def test_role_groups_count_as_login_groups():
    config = {"admin_group": ADMINS, "login_group": USERS}
    assert role_from_groups(config, [ADMINS]) == (True, "admin")
    assert role_from_groups(config, [USERS]) == (True, "viewer")
    assert role_from_groups(config, [OPERATORS]) == (False, None)


def test_the_form_is_read_with_the_default_filter():
    config, error = read_ldap_form({**FORM, "start_tls": "on", "admin_group": f"  {ADMINS} "})
    assert error is None
    assert config["user_filter"] == LDAP_DEFAULT_FILTER
    assert config["start_tls"] and config["verify_cert"] and config["admin_group"] == ADMINS
    assert config["timeout"] == 5
    assert "bind_password" not in config


@pytest.mark.parametrize("change, message", [
    ({"server_url": "https://dc01.example.com"}, "ldap://"),
    ({"base_dn": ""}, "base DN"),
    ({"user_filter": "(uid=jan)"}, "{username}"),
    ({"user_filter": "uid={username}"}, "parentheses"),
    ({"user_filter": "(uid={username}"}, "parentheses"),
    ({"timeout": "0"}, "timeout"),
    ({"timeout": "x"}, "number"),
    ({"bind_dn": "x" * 513}, "too long"),
    ({"ca_cert": "not a certificate"}, "PEM"),
])
def test_settings_that_cant_work_are_refused(change, message):
    _, error = read_ldap_form({**FORM, **change})
    assert error and message in error


def test_ldap_accounts_match_like_radius_accounts():
    accounts = {"jan": "ldap", "olga": "radius"}
    assert match_directory_name("JAN", accounts, "ldap") == ("jan", None)
    assert match_directory_name("EXAMPLE\\jan", accounts, "ldap") == ("EXAMPLE\\jan", "jan")
    # a RADIUS account with the same short name is a different login method
    assert match_directory_name("olga@example.com", accounts, "ldap") == ("olga@example.com", None)


@pytest.mark.parametrize("entries, expected", [
    ([], "missing"),
    ([{"groups": [], "uac": 512}], "active"),
    ([{"groups": [], "uac": 514}], "disabled"),
    ([{"groups": [], "uac": "514"}], "disabled"),
    ([{"groups": [], "uac": None}], "active"),
    ([{"groups": []}, {"groups": []}], "unclear"),
])
def test_directory_state_without_login_group(entries, expected):
    assert directory_state({}, entries) == expected


def test_directory_state_with_login_group():
    config = {"login_group": USERS}
    assert directory_state(config, [{"groups": [USERS], "uac": 512}]) == "active"
    assert directory_state(config, [{"groups": [OPERATORS], "uac": 512}]) == "not_in_group"
    # disabled wins over the group
    assert directory_state(config, [{"groups": [USERS], "uac": 2}]) == "disabled"


def test_lock_reasons_are_marked_as_coming_from_the_check():
    assert all(reason.startswith("LDAP: ") for reason in LOCK_REASONS.values())


def test_the_form_reads_the_user_check():
    assert read_ldap_form({**FORM, "lock_disabled_users": "on"})[0]["lock_disabled_users"] is True
    assert read_ldap_form(FORM)[0]["lock_disabled_users"] is False

