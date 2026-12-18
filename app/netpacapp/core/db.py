"""Database connection, startup migrations and the app_settings table."""

import pymysql
from netpacapp.core.migrations import MigrationError, run_migrations

from netpacapp.core.config import BACKUP_DIR, DB_CNF_FILE, db_database, db_ip, db_port, db_pw, db_user
from netpacapp.core.logs import logger


def get_db():
    """Opens a new database connection."""

    return pymysql.connect(
        user=db_user,
        password=db_pw,
        host=db_ip,
        database=db_database,
        port=db_port,
        autocommit=True
)


def get_app_setting(name):
    """Returns a value from the app_settings table, or None if it isn't set."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT value FROM app_settings WHERE name = %s", (name,))
        row = cur.fetchone()
        return row[0] if row else None
    finally:
        cur.close()
        conn.close()


def set_app_setting(name, value):
    """Stores a value in the app_settings table."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO app_settings (name, value) VALUES (%s, %s) "
                    "ON DUPLICATE KEY UPDATE value = VALUES(value)", (name, str(value)))
        conn.commit()
    finally:
        cur.close()
        conn.close()


def delete_app_setting(name):
    """Removes a value from the app_settings table; returns False if it wasn't set."""

    conn = get_db()
    cur = conn.cursor()
    try:
        deleted = cur.execute("DELETE FROM app_settings WHERE name = %s", (name,))
        conn.commit()
        return deleted > 0
    finally:
        cur.close()
        conn.close()


def run_startup_migrations():
    """Applies pending database migrations (with a backup first); stops the process if that fails.

    Every NetPAC process calls this at start; a database lock makes sure only one of them migrates.
    """

    try:
        run_migrations(get_db, logger, DB_CNF_FILE, BACKUP_DIR, db_database)
    except MigrationError as e:
        logger.critical(f"Database migration failed — NetPAC can't start: {e}")
        raise SystemExit(f"NetPAC: database migration failed: {e}")
