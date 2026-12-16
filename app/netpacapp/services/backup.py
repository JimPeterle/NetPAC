"""Database backups with mysqldump into the backup folder (0600 files)."""

import glob
import os
import shutil
import subprocess

from netpacapp.core.config import BACKUP_DIR, DB_CNF_FILE, db_database
from netpacapp.core.environment import tool_env
from netpacapp.core.logs import logger


def ensure_backup_dir():
    """Creates the backup folder and restricts it to the NetPAC user."""

    try:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
        for path in glob.glob(os.path.join(BACKUP_DIR, "*.sql")):
            os.chmod(path, 0o600)
    except OSError as e:
        logger.error(f"Could not restrict permissions of {BACKUP_DIR}: {e}")


def open_private(path):
    """Opens a file for writing that only the owner can read (0600)."""

    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w")


def run_backup_background(backup_type, filename, output_path, tables):
    """Creates a database backup with mysqldump."""

    mysqldump = shutil.which("mysqldump") or "/usr/bin/mysqldump"

    env = tool_env()

    try:
        with open_private(output_path) as f:
            result = subprocess.run(
                [mysqldump, f"--defaults-extra-file={DB_CNF_FILE}", "--single-transaction", "--routines", db_database] + tables,
                stdout=f,
                stderr=subprocess.PIPE,
                text=True,
                timeout=300,
                env=env
            )

        if result.returncode == 0:
            logger.info(f"Backup completed: {filename} ({backup_type})")
        else:
            if os.path.exists(output_path):
                os.remove(output_path)
            logger.error(f"Backup failed: {result.stderr}")

    except subprocess.TimeoutExpired:
        if os.path.exists(output_path):
            os.remove(output_path)
        logger.error(f"Backup timed out: {filename}")
    except Exception as e:
        if os.path.exists(output_path):
            os.remove(output_path)
        logger.error(f"Backup error: {e}")
