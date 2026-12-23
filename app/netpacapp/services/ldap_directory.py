"""LDAP / Active Directory login: settings, user search, password check and the role from directory groups."""

import ssl

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.ldap_rules import LDAP_DEFAULT_FILTER, empty_ldap_config, role_from_groups, user_filter_for
from netpacapp.core.logs import logger, sanitize_log

LDAP_COLUMNS = ("server_url", "start_tls", "verify_cert", "ca_cert", "bind_dn", "base_dn", "user_filter",
                "admin_group", "operator_group", "login_group", "timeout", "lock_disabled_users")

LDAP_MISSING_HINT = "The Python package ldap3 is missing — install it with: sudo apt install python3-ldap3"


LDAP_ERRORS = {
    "missing": LDAP_MISSING_HINT,
    "password": "The saved bind password can't be decrypted — enter it again",
    "starttls": "StartTLS failed — check the certificate settings (details in netpac.log)",
    "unreachable": "The LDAP server can't be reached — check the URL, the port and the certificate (details in netpac.log)",
    "refused": "The LDAP server refused the bind (details in netpac.log)",
    "bind": "The bind DN or its password is wrong",
    "search": "The user search failed — check the base DN and the user filter (details in netpac.log)",
}


class LdapError(Exception):
    """An LDAP problem; kind is a key of LDAP_ERRORS, the details are only in the log."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def ldap_error_text(error):
    """The fixed message for an LdapError that may be shown to an admin."""

    return LDAP_ERRORS.get(error.kind, "LDAP error (details in netpac.log)")


def load_ldap_config():
    """Loads the LDAP settings (without the bind password)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT {', '.join(LDAP_COLUMNS)}, encrypted_bind_password FROM ldap WHERE id = 1")
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    config = empty_ldap_config()
    if not row:
        return config
    for key, value in zip(LDAP_COLUMNS, row):
        if value is not None:
            config[key] = value
    config["start_tls"] = bool(config["start_tls"])
    config["verify_cert"] = bool(config["verify_cert"])
    config["lock_disabled_users"] = bool(config["lock_disabled_users"])
    config["timeout"] = int(config["timeout"] or 5)
    config["user_filter"] = config["user_filter"] or LDAP_DEFAULT_FILTER
    config["password_set"] = bool(row[-1])
    return config


def get_ldap_bind_password():
    """Returns the decrypted bind password, or '' (no password: anonymous search)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT encrypted_bind_password FROM ldap WHERE id = 1")
        row = cur.fetchone()
    finally:
        cur.close()
        conn.close()
    if not row or not row[0]:
        return ""
    try:
        return encryption.decrypt(row[0])
    except Exception as e:
        logger.error(f"Failed to decrypt the LDAP bind password: {e}")
        raise LdapError("password")


def ldap3_module():
    """Imports ldap3 when it is needed, so NetPAC also runs without it as long as LDAP is not used."""

    try:
        import ldap3
    except ImportError:
        raise LdapError("missing")
    return ldap3


def escape_for_filter(value):
    """Escapes a value for an LDAP filter (RFC 4515), so a user name can't change the filter."""

    try:
        from ldap3.utils.conv import escape_filter_chars
    except ImportError:
        raise LdapError("missing")
    return escape_filter_chars(value)


def ldap_server(config):
    """The ldap3 server object with certificate checks."""

    ldap3 = ldap3_module()
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if config["verify_cert"] else ssl.CERT_NONE,
                    ca_certs_data=config.get("ca_cert") or None)
    url = config["server_url"]
    return ldap3.Server(url, use_ssl=url.lower().startswith("ldaps://"), tls=tls, get_info=ldap3.NONE,
                        connect_timeout=config["timeout"])


def ldap_bind(server, config, user, password):
    """Opens a connection and binds; returns the connection or None for wrong credentials."""

    ldap3 = ldap3_module()
    conn = ldap3.Connection(server, user=user or None, password=password or None, read_only=True,
                            receive_timeout=config["timeout"], raise_exceptions=False)
    try:
        conn.open()
        if config["start_tls"] and not config["server_url"].lower().startswith("ldaps://"):
            if not conn.start_tls():
                logger.error(f"LDAP StartTLS failed: {sanitize_log(conn.result)}")
                raise LdapError("starttls")
        if conn.bind():
            return conn
    except LdapError:
        conn.unbind()
        raise
    except Exception as e:
        conn.unbind()
        logger.error(f"LDAP connection to {sanitize_log(config['server_url'])} failed: {type(e).__name__}: {sanitize_log(e)}")
        raise LdapError("unreachable")
    result = conn.result or {}
    conn.unbind()
    if result.get("description") == "invalidCredentials":
        return None
    logger.error(f"LDAP bind refused: {sanitize_log(result.get('description') or 'unknown error')}")
    raise LdapError("refused")


def ldap_authenticate(config, bind_password, username, password):
    """Checks a user's password in the directory; returns {'dn', 'groups', 'allowed', 'role'} or None.

    First the service account (or an anonymous bind) searches the user, then NetPAC binds with the user's own DN
    and password. None: unknown user, more than one match or wrong password.
    """

    if not username or not password:
        # an empty password would be an anonymous bind, which many servers accept
        return None

    server = ldap_server(config)
    search = ldap_bind(server, config, config.get("bind_dn"), bind_password)
    if search is None:
        raise LdapError("bind")
    try:
        # 'DOMAIN\\jan' is searched as 'jan'
        lookup = username.rsplit("\\", 1)[-1]
        search_filter = user_filter_for(config, escape_for_filter(lookup))
        search.search(config["base_dn"], search_filter, attributes=["memberOf"], size_limit=2)
        entries = [e for e in search.response or [] if e.get("type") == "searchResEntry"]
    except LdapError:
        raise
    except Exception as e:
        logger.error(f"LDAP user search failed: {type(e).__name__}: {sanitize_log(e)}")
        raise LdapError("search")
    finally:
        search.unbind()

    if len(entries) != 1:
        if len(entries) > 1:
            logger.warning("LDAP login: the user filter matches more than one entry, the login is refused")
        return None

    dn = entries[0]["dn"]
    groups = entries[0].get("attributes", {}).get("memberOf") or []
    if isinstance(groups, str):
        groups = [groups]

    user_conn = ldap_bind(server, config, dn, password)
    if user_conn is None:
        return None
    user_conn.unbind()

    allowed, role = role_from_groups(config, groups)
    return {"dn": dn, "groups": list(groups), "allowed": allowed, "role": role}


def ldap_user_entries(config, bind_password, names):
    """Searches NetPAC user names with the bind account; returns {name: [{'groups', 'uac'}]}.

    Raises LdapError when the bind account can't log in or a search fails, so a broken connection never looks
    like users that are gone.
    """

    server = ldap_server(config)
    search = ldap_bind(server, config, config.get("bind_dn"), bind_password)
    if search is None:
        raise LdapError("bind")
    found = {}
    try:
        for name in names:
            lookup = name.rsplit("\\", 1)[-1]
            search_filter = user_filter_for(config, escape_for_filter(lookup))
            if not search.search(config["base_dn"], search_filter, attributes=["memberOf", "userAccountControl"],
                                 size_limit=2) and (search.result or {}).get("description") not in (None, "success", "sizeLimitExceeded"):
                raise LdapError("search")
            entries = []
            for entry in search.response or []:
                if entry.get("type") != "searchResEntry":
                    continue
                attributes = entry.get("attributes", {})
                groups = attributes.get("memberOf") or []
                uac = attributes.get("userAccountControl")
                entries.append({"groups": [groups] if isinstance(groups, str) else list(groups),
                                "uac": uac[0] if isinstance(uac, list) and uac else uac})
            found[name] = entries
    except LdapError:
        raise
    except Exception as e:
        logger.error(f"LDAP user check failed: {type(e).__name__}: {sanitize_log(e)}")
        raise LdapError("search")
    finally:
        search.unbind()
    return found


def ldap_is_configured():
    """True if an LDAP server is saved (the login page then offers LDAP)."""

    try:
        conn = get_db()
    except Exception:
        return False
    cur = conn.cursor()
    try:
        cur.execute("SELECT server_url FROM ldap WHERE id = 1")
        row = cur.fetchone()
        return bool(row and row[0])
    except Exception:
        return False
    finally:
        cur.close()
        conn.close()
