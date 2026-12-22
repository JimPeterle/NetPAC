"""Compares user names the way directory servers do, so one person can't get a second account by another spelling."""

import unicodedata


def name_key(name):
    """Returns a name without upper case, accents and invisible characters ('JÁN' and 'jan' are the same for AD)."""

    text = unicodedata.normalize("NFKD", name.casefold())
    return "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf", "Cc")).strip()


def without_realm(name):
    """Returns the key of a name without its domain ('DOMAIN\\jan' and 'jan@example.com' → 'jan')."""

    return name_key(name).rsplit("\\", 1)[-1].split("@", 1)[0]


def match_radius_name(username, accounts):
    """Finds the account of a RADIUS login, see match_directory_name()."""

    return match_directory_name(username, accounts, "radius")


def match_directory_name(username, accounts, method):
    """Finds the account of a RADIUS or LDAP login; accounts: {name: method}. Returns (name to use, other account or None).

    The name is the stored one if only its spelling differs. If just the domain part differs, it may or may not
    be the same person: then the other account is returned and no new one must be created.
    """

    if username in accounts:
        return username, None
    same = sorted(name for name in accounts if name_key(name) == name_key(username))
    if same:
        return same[0], None
    other = sorted(name for name, other_method in accounts.items()
                   if other_method == method and without_realm(name) == without_realm(username))
    return username, other[0] if other else None
