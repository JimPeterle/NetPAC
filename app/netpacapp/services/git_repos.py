"""The Git repositories: settings in the table git_repos, checkouts in /var/lib/netpac/git-<name>."""

import os
import shutil
import stat

from netpacapp.core.config import GIT_DIR, PLAYBOOKS_DIR, SCRIPTS_DIR
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core import paths
from netpacapp.core.paths import (LEGACY_ALIAS_FILE, REPO_NAME_RE, REPO_PREFIX, inside, legacy_repo_name, repo_dir,
                                  suggest_repo_name)
from netpacapp.services.git_sync import GIT_CONFIG_FILE, load_git_config

REPO_COLUMNS = ("repo_id", "name", "repo_url", "branch", "token_encrypted", "auto_sync_minutes", "install_requirements")

MIGRATION_LOCK = "netpac_git_layout"


def load_git_repos(cur=None):
    """All repositories as dicts, sorted by name; each with its checkout folder."""

    own = cur is None
    if own:
        conn = get_db()
        cur = conn.cursor()
    try:
        cur.execute(f"SELECT {', '.join(REPO_COLUMNS)} FROM git_repos ORDER BY name")
        repos = [dict(zip(REPO_COLUMNS, row)) for row in cur.fetchall()]
    finally:
        if own:
            cur.close()
            conn.close()
    for repo in repos:
        repo["install_requirements"] = bool(repo["install_requirements"])
        repo["folder"] = REPO_PREFIX + repo["name"]
        repo["synced"] = os.path.isdir(os.path.join(repo_dir(repo["name"]), ".git"))
    return repos


def get_git_repo(name):
    """One repository by name, or None."""

    return next((repo for repo in load_git_repos() if repo["name"] == name), None)


def check_repo_name(name, taken):
    """Returns an error message for a name that can't be used, or None."""

    if not REPO_NAME_RE.match(name or ""):
        return "The name may only contain lower case letters, digits and '-' (at most 40, not starting or ending with '-')"
    if name in taken:
        return f"There is already a repository named '{name}'"
    folder = REPO_PREFIX + name
    for local_dir in (SCRIPTS_DIR, PLAYBOOKS_DIR):
        if os.path.exists(inside(local_dir, folder)):
            return f"There is already a folder '{folder}' in {local_dir} — choose another name"
    if os.path.exists(repo_dir(name)):
        return f"The folder {repo_dir(name)} already exists — choose another name or remove the folder"
    return None


def repo_usage(cur, name):
    """How many templates and schedules use files of a repository."""

    pattern = REPO_PREFIX + name + "/%"
    cur.execute("SELECT COUNT(*) FROM playbook_templates WHERE playbook_path LIKE %s", (pattern,))
    templates = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM schedule_jobs WHERE script_name LIKE %s", (pattern,))
    return {"templates": templates, "schedules": cur.fetchone()[0]}


def remove_checkout(name):
    """Deletes the checkout and the installed requirements of a repository, and the alias of the old 'git/' paths if it points there."""

    if legacy_repo_name() == name:
        os.remove(os.path.join(paths.REPOS_ROOT, LEGACY_ALIAS_FILE))
    for folder in (repo_dir(name), paths.requirements_dir(REPO_PREFIX + name)):
        if os.path.isdir(folder) and not os.path.islink(folder):
            shutil.rmtree(folder)


def migrate_git_layout():
    """Moves the single repository of older versions to git-<name> and into the table; runs once at start.

    The content of the old folder 'git' moves to repos/git-<name>; paths stored as 'git/…' (history, anything
    missed) keep working through an alias. Paths in templates and schedules are changed to 'git-<name>/…'.
    """

    try:
        conn = get_db()
    except Exception as e:
        logger.error(f"Git repositories could not be migrated: {e}")
        return
    cur = conn.cursor()
    try:
        cur.execute("SELECT GET_LOCK(%s, 30)", (MIGRATION_LOCK,))
        if cur.fetchone()[0] != 1:
            return
        try:
            migrate_locked(conn, cur)
        finally:
            cur.execute("SELECT RELEASE_LOCK(%s)", (MIGRATION_LOCK,))
    except Exception as e:
        conn.rollback()
        logger.error(f"Git repositories could not be migrated: {sanitize_log(e)}")
    finally:
        cur.close()
        conn.close()


def migrate_locked(conn, cur):
    """The migration itself, with the lock held."""

    config = load_git_config()
    repo_url = config.get("repo_url", "")
    old_files = os.path.isdir(GIT_DIR) and bool(os.listdir(GIT_DIR))
    cur.execute("SELECT COUNT(*) FROM git_repos")
    if cur.fetchone()[0] or not (repo_url or old_files):
        return
    if not os.path.isdir(paths.REPOS_ROOT):
        logger.error(f"Git: the folder {paths.REPOS_ROOT} is missing — run 'netpac update' to create it")
        return

    name = suggest_repo_name(repo_url) if repo_url else "main"
    if old_files:
        target = repo_dir(name)
        if os.path.exists(target):
            logger.error(f"Git: {target} exists already, the old checkout {GIT_DIR} was not moved")
            return
        os.mkdir(target)
        # the same access as the old checkout had (the app user and the group of the script runner)
        os.chmod(target, stat.S_IMODE(os.stat(GIT_DIR).st_mode))
        # the folder git itself can't move (its parent belongs to root), its content can
        for entry in os.listdir(GIT_DIR):
            os.rename(os.path.join(GIT_DIR, entry), os.path.join(target, entry))
        with open(os.path.join(paths.REPOS_ROOT, LEGACY_ALIAS_FILE), "w") as f:
            f.write(name + "\n")
        logger.info(f"Git: moved the checkout {GIT_DIR} to {target}")

    conn.begin()
    if repo_url:
        cur.execute("""
            INSERT INTO git_repos (name, repo_url, branch, token_encrypted, auto_sync_minutes) VALUES (%s, %s, %s, %s, %s)
        """, (name, repo_url, config.get("branch") or "main", config.get("token_encrypted") or None,
              int(config.get("auto_sync_minutes") or 0)))
    prefix = REPO_PREFIX + name + "/"
    cur.execute("UPDATE playbook_templates SET playbook_path = CONCAT(%s, SUBSTRING(playbook_path, 5)) "
                "WHERE playbook_path LIKE 'git/%%'", (prefix,))
    templates = cur.rowcount
    cur.execute("UPDATE schedule_jobs SET script_name = CONCAT(%s, SUBSTRING(script_name, 5)) "
                "WHERE script_name LIKE 'git/%%'", (prefix,))
    schedules = cur.rowcount
    conn.commit()
    if os.path.exists(GIT_CONFIG_FILE):
        os.replace(GIT_CONFIG_FILE, GIT_CONFIG_FILE + ".migrated")
    logger.info(f"Git: repository '{name}' set up from git_config.json; {templates} template(s) and "
                f"{schedules} schedule(s) now use '{prefix}'")
