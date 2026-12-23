#!/usr/bin/env python3
"""netpac-scheduler: runs the schedules, the automatic Git sync, the LDAP user check and the daily cleanup. Loads only the netpacapp package, not the web interface."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

import logging
from netpacapp.core.db import run_startup_migrations
from netpacapp.core.logs import scheduler_logger
from netpacapp.services.git_jobs import queue_auto_sync
from netpacapp.services.heartbeat import record_heartbeat
from netpacapp.services.housekeeping import cleanup_audit_log, cleanup_job_history
from netpacapp.services.ldap_users import LDAP_CHECK_SECONDS, run_ldap_check
from netpacapp.services.scheduling import load_jobs_from_db, scheduler, start_scheduler_paused
from netpacapp.services.git_repos import migrate_git_layout
import time

aps_logger = logging.getLogger('apscheduler')
aps_logger.propagate = False
aps_handler = logging.FileHandler('/var/log/netpac/scheduler.log')
aps_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M'))
aps_logger.addHandler(aps_handler)
aps_logger.setLevel(logging.WARNING)

HISTORY_CLEANUP_INTERVAL = 24 * 3600

if __name__ == "__main__":
    run_startup_migrations()
    migrate_git_layout()
    start_scheduler_paused()
    # Register the schedules before resuming: this also rewrites schedules stored by older versions
    # (which pointed to netpac.trigger_schedule_job), so this process never has to load the web interface
    load_jobs_from_db()
    scheduler.resume()
    scheduler_logger.info("Standalone scheduler process resumed and active")

    last_cleanup = 0.0
    last_ldap_check = 0.0

    try:
        while True:
            record_heartbeat("scheduler", f"{len(scheduler.get_jobs())} scheduled")
            if time.time() - last_cleanup >= HISTORY_CLEANUP_INTERVAL:
                cleanup_job_history()
                cleanup_audit_log()
                last_cleanup = time.time()
            queue_auto_sync()
            if time.time() - last_ldap_check >= LDAP_CHECK_SECONDS:
                run_ldap_check()
                last_ldap_check = time.time()
            time.sleep(30)
            scheduler.wakeup()
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()
