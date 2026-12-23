"""Locks LDAP users that are disabled or removed in the directory, and unlocks them when the directory allows them again."""

import json
from datetime import datetime

from netpacapp.core.audit import audit
from netpacapp.core.db import get_app_setting, get_db, set_app_setting
from netpacapp.core.ldap_rules import LDAP_LOCK_PREFIX, LOCK_REASONS, directory_state
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.ldap_directory import (LdapError, get_ldap_bind_password, ldap_error_text, ldap_user_entries,
                                               load_ldap_config)

LDAP_CHECK_SECONDS = 15 * 60

LDAP_CHECK_SETTING = "ldap_user_check"

CHECK_USER = "ldap-check"


def record_check(result):
    """Stores the result of the last check for the LDAP settings page."""

    try:
        set_app_setting(LDAP_CHECK_SETTING, json.dumps({**result, "at": datetime.now().strftime("%Y-%m-%d %H:%M")}))
    except Exception as e:
        logger.error(f"LDAP user check result could not be stored: {e}")


def last_ldap_check():
    """The result of the last check, or None."""

    try:
        raw = get_app_setting(LDAP_CHECK_SETTING)
        return json.loads(raw) if raw else None
    except Exception:
        return None


def unlock_ldap_users(cur):
    """Lifts all locks of the directory check (when the check or LDAP is switched off); returns the names."""

    cur.execute("SELECT name FROM user WHERE locked_at IS NOT NULL AND locked_reason LIKE %s", (LDAP_LOCK_PREFIX + "%",))
    names = [row[0] for row in cur.fetchall()]
    if names:
        cur.execute("UPDATE user SET locked_at = NULL, locked_reason = NULL WHERE locked_reason LIKE %s",
                    (LDAP_LOCK_PREFIX + "%",))
    return names


def check_ldap_users():
    """Looks up every LDAP user in the directory and locks or unlocks them; returns the result or None if off.

    Nothing is changed when the bind account can't log in, a search fails or not a single user is found
    (e.g. a wrong base DN): an outage must not lock everyone out.
    """

    config = load_ldap_config()
    if not config["server_url"] or not config["lock_disabled_users"]:
        return None

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name, locked_reason FROM user WHERE method = 'ldap' ORDER BY name")
        users = dict(cur.fetchall())
    finally:
        cur.close()
        conn.close()
    if not users:
        result = {"checked": 0, "locked": [], "unlocked": []}
        record_check(result)
        return result

    try:
        entries = ldap_user_entries(config, get_ldap_bind_password(), list(users))
    except LdapError as e:
        result = {"checked": 0, "locked": [], "unlocked": [], "error": ldap_error_text(e)}
        logger.error(f"LDAP user check: {result['error']}")
        record_check(result)
        return result

    states = {name: directory_state(config, entries.get(name, [])) for name in users}
    if all(state == "missing" for state in states.values()):
        result = {"checked": len(users), "locked": [], "unlocked": [],
                  "error": "Not a single LDAP user was found — check the base DN and the user filter. Nobody was locked."}
        logger.warning(f"LDAP user check: {result['error']}")
        record_check(result)
        return result

    locked, unlocked = [], []
    conn = get_db()
    cur = conn.cursor()
    try:
        for name, state in states.items():
            reason = users[name]
            if state in LOCK_REASONS and LOCK_REASONS[state] != reason:
                cur.execute("UPDATE user SET locked_at = COALESCE(locked_at, NOW()), locked_reason = %s "
                            "WHERE name = %s AND method = 'ldap'", (LOCK_REASONS[state], name))
                locked.append(name)
                audit("user.locked", name, LOCK_REASONS[state], user=CHECK_USER)
                logger.warning(f"LDAP user '{sanitize_log(name)}' locked: {LOCK_REASONS[state]}")
            elif state == "active" and reason and reason.startswith(LDAP_LOCK_PREFIX):
                cur.execute("UPDATE user SET locked_at = NULL, locked_reason = NULL WHERE name = %s", (name,))
                unlocked.append(name)
                audit("user.unlocked", name, "active in the directory again", user=CHECK_USER)
                logger.info(f"LDAP user '{sanitize_log(name)}' unlocked: active in the directory again")
        conn.commit()
    finally:
        cur.close()
        conn.close()

    result = {"checked": len(users), "locked": locked, "unlocked": unlocked,
              "still_locked": sorted(name for name, state in states.items() if state in LOCK_REASONS and name not in locked)}
    record_check(result)
    return result


def run_ldap_check():
    """Called by the scheduler: runs the check and logs instead of failing."""

    try:
        check_ldap_users()
    except Exception as e:
        logger.error(f"LDAP user check failed: {e}")
