#!/usr/bin/env python3
"""netpac-executor: starts queued jobs. Loads only the netpacapp package, not the web interface."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from netpacapp.core.db import run_startup_migrations
from netpacapp.core.logs import exec_logger
from netpacapp.services.executor import run_executor
from netpacapp.services.git_repos import migrate_git_layout

if __name__ == "__main__":
    run_startup_migrations()
    migrate_git_layout()
    try:
        run_executor()
    except (KeyboardInterrupt, SystemExit):
        exec_logger.info("Executor stopped")
