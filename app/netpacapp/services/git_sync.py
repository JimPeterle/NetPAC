"""Settings and environment for the Git repository with scripts and playbooks."""

import base64
import json
import os
import time
from urllib.parse import urlsplit

from netpacapp.core.config import STATE_DIR, config_path
from netpacapp.core.environment import tool_env
from netpacapp.core.logs import logger
from netpacapp.core.process import run_tool


GIT_CONFIG_FILE = config_path("git_config.json", STATE_DIR)


def load_git_config():
    """Loads the Git repository settings from git_config.json."""

    if os.path.exists(GIT_CONFIG_FILE):
        try:
            with open(GIT_CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {"repo_url": "", "branch": "main", "token_encrypted": ""}


def build_git_env(token: str) -> dict:
    """Environment for git with the access token as auth header."""

    env = tool_env(GIT_TERMINAL_PROMPT='0')
    if token:
        basic = base64.b64encode(f"oauth2:{token}".encode()).decode()
        env['GIT_CONFIG_COUNT'] = '1'
        env['GIT_CONFIG_KEY_0'] = 'http.extraHeader'
        env['GIT_CONFIG_VALUE_0'] = f"Authorization: Basic {basic}"
    return env


def build_galaxy_env(token, repo_url):
    """Environment for ansible-galaxy: the token only goes to the server of the repository.

    ansible-galaxy clones roles and collections from Git URLs with git; the header is limited to URLs that start with
    the repository's https://server/, so Galaxy, GitHub or any other server in requirements.yml never sees it.
    """

    # requirements.yml is written by whoever can push: git may only fetch over https and ssh, never from local paths
    # (file://, a checkout of another repository) or through helper programs (ext::)
    env = tool_env(GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='https:ssh')
    parts = urlsplit(repo_url or "")
    if token and parts.scheme == "https" and parts.hostname:
        basic = base64.b64encode(f"oauth2:{token}".encode()).decode()
        env['GIT_CONFIG_COUNT'] = '1'
        env['GIT_CONFIG_KEY_0'] = f"http.https://{parts.netloc.rsplit('@', 1)[-1]}/.extraHeader"
        env['GIT_CONFIG_VALUE_0'] = f"Authorization: Basic {basic}"
    return env


def run_git(args, git_dir, env, timeout):
    """Runs git in the checkout (git_dir None: without one); returns (ok, error text)."""

    result = run_tool("/usr/bin/git", args, env=env, timeout=timeout, cwd=git_dir)
    return result.returncode == 0, result.stderr


# Every git command of a sync is stopped much earlier, so an older lock file belongs to no running sync
STALE_LOCK_SECONDS = 600


def remove_stale_locks(git_dir):
    """Removes lock files left behind by a killed git; with them every further sync would fail."""

    for name in ("index.lock", "HEAD.lock"):
        path = os.path.join(git_dir, ".git", name)
        try:
            if time.time() - os.path.getmtime(path) > STALE_LOCK_SECONDS:
                os.remove(path)
                logger.warning(f"Git sync: removed the old lock file {path}")
        except FileNotFoundError:
            continue


def sync_repository(repo_url, branch, git_dir, env):
    """Clones the repository or sets the checkout to the state of the branch on the server; returns (ok, error text).

    No 'git pull': it merges, so after another branch was chosen the checkout would contain both. Changes to files
    made on the server are kept; if the sync would overwrite them, git stops with an error.
    """

    if not os.path.isdir(os.path.join(git_dir, ".git")):
        return run_git(["clone", "--branch", branch, repo_url, git_dir], None, env, 120)

    remove_stale_locks(git_dir)
    if os.path.exists(os.path.join(git_dir, ".git", "MERGE_HEAD")):
        # left behind by a 'git pull' of an older version that ended in a conflict
        run_git(["merge", "--abort"], git_dir, env, 30)
    for args, timeout in ((["remote", "set-url", "origin", repo_url], 10),
                          (["fetch", "origin", branch], 60),
                          (["checkout", "--no-track", "-B", branch, "FETCH_HEAD"], 60)):
        ok, error = run_git(args, git_dir, env, timeout)
        if not ok:
            return False, error
    return True, ""
