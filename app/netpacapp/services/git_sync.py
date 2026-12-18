"""Settings and environment for the Git repository with scripts and playbooks."""

import base64
import json
import os
import subprocess

from netpacapp.core.config import STATE_DIR, config_path
from netpacapp.core.environment import tool_env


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


def run_git(args, git_dir, env, timeout):
    """Runs git in the checkout (git_dir None: without one); returns (ok, error text)."""

    result = subprocess.run(["/usr/bin/git", *args], capture_output=True, text=True, errors="replace", timeout=timeout,
                            cwd=git_dir, env=env)
    return result.returncode == 0, result.stderr


def sync_repository(repo_url, branch, git_dir, env):
    """Clones the repository or sets the checkout to the state of the branch on the server; returns (ok, error text).

    No 'git pull': it merges, so after another branch was chosen the checkout would contain both. Changes to files
    made on the server are kept; if the sync would overwrite them, git stops with an error.
    """

    if not os.path.isdir(os.path.join(git_dir, ".git")):
        return run_git(["clone", "--branch", branch, repo_url, git_dir], None, env, 120)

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
