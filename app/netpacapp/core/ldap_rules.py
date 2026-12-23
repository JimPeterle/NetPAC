"""Rules of the LDAP login without a connection: settings check, search filter and the role from groups."""

# Active Directory: the short login name or the name@domain form
LDAP_DEFAULT_FILTER = "(|(sAMAccountName={username})(userPrincipalName={username}))"


def empty_ldap_config():
    """The settings before anything was saved."""

    return {"server_url": "", "start_tls": False, "verify_cert": True, "ca_cert": "", "bind_dn": "", "base_dn": "",
            "user_filter": LDAP_DEFAULT_FILTER, "admin_group": "", "operator_group": "", "login_group": "",
            "timeout": 5, "lock_disabled_users": True, "password_set": False}


def check_ldap_config(config):
    """Returns an error message for settings that can't work, or None."""

    url = config.get("server_url", "")
    if not url.lower().startswith(("ldap://", "ldaps://")):
        return "The server URL must start with ldap:// or ldaps://"
    if not config.get("base_dn"):
        return "The base DN is required"
    if "{username}" not in config.get("user_filter", ""):
        return "The user filter must contain {username}"
    if not config["user_filter"].startswith("(") or config["user_filter"].count("(") != config["user_filter"].count(")"):
        return "The user filter must be an LDAP filter in parentheses"
    if not 1 <= int(config.get("timeout") or 0) <= 60:
        return "The timeout must be between 1 and 60 seconds"
    return None


def user_filter_for(config, escaped_username):
    """The search filter for one user; the name must already be escaped for LDAP filters."""

    return config["user_filter"].replace("{username}", escaped_username)


def dn_key(dn):
    """Compares DNs without upper case and spaces around the separators ('CN=A, OU=B' is 'cn=a,ou=b')."""

    parts = [part.strip() for part in (dn or "").split(",")]
    return ",".join("=".join(side.strip() for side in part.split("=", 1)) for part in parts).casefold()


def role_from_groups(config, groups):
    """Returns (allowed, role) for the groups of a user; role None: the role is set in NetPAC, not by groups.

    With a login group only its members may log in. With an admin or operator group the role follows the groups
    on every login: admin group → admin, operator group → operator, otherwise viewer. Only direct memberships count.
    """

    keys = {dn_key(group) for group in groups}
    admin, operator, login = (dn_key(config.get(k, "")) for k in ("admin_group", "operator_group", "login_group"))

    mapped = admin or operator
    member = {name for name, key in (("admin", admin), ("operator", operator), ("login", login)) if key and key in keys}
    if login and not member:
        return False, None
    if not mapped:
        return True, None
    if "admin" in member:
        return True, "admin"
    if "operator" in member:
        return True, "operator"
    return True, "viewer"


LDAP_TEXT_FIELDS = ("server_url", "bind_dn", "base_dn", "user_filter", "admin_group", "operator_group", "login_group")

MAX_LDAP_FIELD = 512

MAX_CA_CERT = 64 * 1024


def read_ldap_form(form):
    """Reads the LDAP settings from a form; returns (config, error message or None). The password stays out."""

    config = empty_ldap_config()
    for key in LDAP_TEXT_FIELDS:
        config[key] = form.get(key, "").strip()
        if len(config[key]) > MAX_LDAP_FIELD:
            return config, f"{key.replace('_', ' ').capitalize()} is too long"
    config["user_filter"] = config["user_filter"] or LDAP_DEFAULT_FILTER
    config["start_tls"] = form.get("start_tls") == "on"
    config["verify_cert"] = form.get("verify_cert") == "on"
    config["lock_disabled_users"] = form.get("lock_disabled_users") == "on"
    config["ca_cert"] = form.get("ca_cert", "").strip()
    if len(config["ca_cert"]) > MAX_CA_CERT:
        return config, "The CA certificate is too long"
    if config["ca_cert"] and "-----BEGIN CERTIFICATE-----" not in config["ca_cert"]:
        return config, "The CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----)"
    try:
        config["timeout"] = int(form.get("timeout", "5") or 5)
    except ValueError:
        return config, "The timeout must be a number"
    return config, check_ldap_config(config)


# Active Directory: bit 2 of userAccountControl marks a disabled account
AD_ACCOUNT_DISABLED = 0x2

# Lock reasons start with this, so only locks of the directory check are lifted by it
LDAP_LOCK_PREFIX = "LDAP: "

LOCK_REASONS = {
    "missing": LDAP_LOCK_PREFIX + "no longer in the directory",
    "disabled": LDAP_LOCK_PREFIX + "disabled in the directory",
    "not_in_group": LDAP_LOCK_PREFIX + "not in the login group",
}


def directory_state(config, entries):
    """The state of a NetPAC user in the directory from its search results [{'groups', 'uac'}].

    'active', 'missing', 'disabled', 'not_in_group' or 'unclear' (more than one entry: nothing is changed).
    """

    if not entries:
        return "missing"
    if len(entries) > 1:
        return "unclear"
    entry = entries[0]
    try:
        uac = int(entry.get("uac") or 0)
    except (TypeError, ValueError):
        uac = 0  # not an AD account flag: OpenLDAP and others have no such attribute
    if uac & AD_ACCOUNT_DISABLED:
        return "disabled"
    allowed, _ = role_from_groups(config, entry.get("groups") or [])
    return "active" if allowed else "not_in_group"

