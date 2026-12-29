"""Paths, version and the settings from config/secret.env.

Importing this module reads secret.env and stops the process if a required value is missing.
"""

import os

from dotenv import dotenv_values

from netpacapp.core.logs import logger

APP_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
BASE_DIR = os.path.dirname(APP_DIR)
CONFIG_DIR = os.path.join(BASE_DIR, "config")
STATE_DIR = os.environ.get("NETPAC_STATE_DIR") or CONFIG_DIR


def config_path(name, folder=CONFIG_DIR):
    """Returns the path of a local config file; falls back to its old place in the main folder (before 7.0.0)."""

    path = os.path.join(folder, name)
    legacy = os.path.join(BASE_DIR, name)
    return legacy if not os.path.exists(path) and os.path.exists(legacy) else path


APP_VERSION = "10.0.0"

DEFAULT_PASSWORD = "admin"
db_database = "netpac_db"
SSL_CERT_DIR = "/etc/netpac/certs"
IN_DOCKER = os.environ.get("NETPAC_DOCKER") == "1"
BACKUP_DIR = os.path.join(os.path.dirname(BASE_DIR), "netpac_backups")
SECRET_FILE = config_path("secret.env")
DB_CNF_FILE = config_path("db_secrets.cnf")
VENV_DIR = os.path.join(BASE_DIR, "venv")

SCRIPTS_DIR = "/var/lib/netpac/scripts"
PLAYBOOKS_DIR = "/var/lib/netpac/playbooks"
GIT_DIR = "/var/lib/netpac/git"  # checkout of older versions; its content moves to repos/git-<name> (core/paths.py) at the first start
DATA_DIR = "/var/lib/netpac/data"
PLAYBOOK_EXTENSIONS = ('.yml', '.yaml')


secret_config = dotenv_values(SECRET_FILE)

REQUIRED_SETTINGS = ("FLASK_KEY", "DB_USER", "DB_PW", "DB_IP", "DB_PORT")

missing_settings = [key for key in REQUIRED_SETTINGS if not secret_config.get(key)]
if missing_settings:
    logger.critical(f"secret.env is missing required values: {', '.join(missing_settings)} — NetPAC can't start")
    raise SystemExit(f"NetPAC: secret.env is missing required values: {', '.join(missing_settings)}")

try:
    db_port = int(secret_config["DB_PORT"])
except ValueError:
    logger.critical("DB_PORT in secret.env is not a number — NetPAC can't start")
    raise SystemExit("NetPAC: DB_PORT in secret.env must be a number")

flask_key = secret_config["FLASK_KEY"]
db_user = secret_config["DB_USER"]
db_pw = secret_config["DB_PW"]
db_ip = secret_config["DB_IP"]
