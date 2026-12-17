"""Environments for child processes: NetPAC's own tools and user scripts/playbooks."""

import os
import shutil

from netpacapp.core.config import DATA_DIR


TOOL_PATH_PREFIX = '/usr/bin:/usr/local/bin:'

JOB_ENV_WHITELIST = (
    'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LANGUAGE', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR',
    'http_proxy', 'https_proxy', 'no_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY',
    'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
    'ANSIBLE_CONFIG', 'ANSIBLE_COLLECTIONS_PATH', 'ANSIBLE_COLLECTIONS_PATHS',
)


def tool_env(**extra):
    """Environment for NetPAC's own tools (pip, git, ansible-galaxy, mysqldump)."""

    env = os.environ.copy()
    env['PATH'] = TOOL_PATH_PREFIX + env.get('PATH', '')
    env.update(extra)
    return env


def job_env(**extra):
    """Minimal environment for user scripts and playbooks (whitelist only)."""

    env = {key: value for key, value in os.environ.items() if key in JOB_ENV_WHITELIST}
    env['PATH'] = TOOL_PATH_PREFIX + env.get('PATH', '')
    env['NETPAC_DATA_DIR'] = DATA_DIR
    env.update(extra)
    return env


ANSIBLE_GALAXY = shutil.which("ansible-galaxy") or "/usr/bin/ansible-galaxy"
