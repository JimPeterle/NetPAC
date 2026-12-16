"""Settings and environment for the Git repository with scripts and playbooks."""

import base64
import json
import os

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
