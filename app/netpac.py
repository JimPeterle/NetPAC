"""Entry point of the web interface: gunicorn runs netpac:app.

The application lives in netpacapp/web (create_app, blueprints in netpacapp/web/views).
"""

from netpacapp.core.db import run_startup_migrations
from netpacapp.services.git_repos import migrate_git_layout
from netpacapp.services.scheduling import start_scheduler_paused
from netpacapp.web.factory import create_app

app = create_app()

# Same order as before: database migrations, then the (paused) scheduler of the web workers
run_startup_migrations()
migrate_git_layout()
start_scheduler_paused()
