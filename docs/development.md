# Development

## Repository layout

| Folder | Content |
|---|---|
| `app/` | NetPAC itself: the entry points (`netpac.py` for gunicorn, `netpac_executor.py`, `netpac_scheduler.py`, `db_migrations.py` for `netpac db`), the package `netpacapp/` with all code (see below), templates, static files |
| `config/` | `secret_examples.env` (template), the RADIUS dictionary; locally also `secret.env`, `db_secrets.cnf` (not in Git) |
| `maintenance/` | `setup.sh`, `update_netpac.sh`, `uninstall.sh`, `update_vendor.py` and the `netpac` command |
| `database/migrations/` | Database changes as numbered SQL files, applied automatically on start |
| `docker/` | Dockerfile, docker-compose.yml, entrypoint and Gunicorn configuration of the image |
| `docs/` | This documentation and screenshots |
| `monitoring/` | Grafana dashboard and Prometheus alert rules for the metrics endpoint |
| `tests/` | Automated tests (pytest) |
| `.github/workflows/` | GitHub Actions: tests, CodeQL, Docker image |

## Code layout

The web interface lives in `app/netpacapp/web/`: `create_app()` builds the Flask app, and each area
has a blueprint in `netpacapp/web/views/`.
`app/netpac.py` only creates the app for gunicorn (`netpac:app`) and runs the database migrations.
Everything the background services need lives in `app/netpacapp/core/` and `app/netpacapp/services/`, which don't use Flask:

| Module | Content |
|---|---|
| `netpacapp/core/config.py` | Paths, `APP_VERSION` and the values from `config/secret.env` |
| `netpacapp/core/logs.py` | `netpac.log`, `scheduler.log`, `execution.log` |
| `netpacapp/core/db.py` | Database connection, startup migrations, `app_settings` |
| `netpacapp/core/crypto.py`, `audit.py`, `paths.py`, `environment.py`, `totp.py` | Encryption, audit log, safe paths, environments of child processes, TOTP secrets and codes |
| `netpacapp/services/executor.py`, `job_runner.py`, `job_queue.py`, `job_secrets.py` | Job queue, running scripts and playbooks, secrets for jobs |
| `netpacapp/services/workflows.py`, `workflow_rules.py`, `workflow_values.py` | Workflows: graphs and runs in the database, which step starts next, values passed between steps |
| `static/workflow_graph.js`, `workflow_editor.js` | Draws the workflow graph (editor and live view); side panel, step picker and saving of the editor |
| `netpacapp/ansible_plugins/callback/` | Ansible callback that hands `set_stats` values to the next workflow step (loaded by Ansible, not by NetPAC) |
| `netpacapp/services/scheduling.py`, `housekeeping.py`, `heartbeat.py` | Schedules, daily cleanup, service heartbeats |
| `netpacapp/services/notifications.py`, `netbox.py`, `templates.py`, `monitoring.py`, `backup.py`, `git_sync.py`, `git_repos.py`, `git_jobs.py` | Notifications, NetBox sync, job templates, metrics, backups, Git repositories and their sync jobs |
| `netpacapp/web/factory.py`, `extensions.py`, `templating.py` | Web interface only: `create_app()` (Flask configuration, ProxyFix, blueprints), login manager, CSRF, rate limiter, bcrypt, template filters and helpers |
| `netpacapp/web/auth.py` | User object, `role_required`, `audit()` with user and IP of the request, session fingerprint |
| `netpacapp/web/forms.py` | Form helpers used by several areas (secret choices, playbook target) |
| `netpacapp/web/messages.py` | Messages on the page: shortens long error output, sums up updates |
| `netpacapp/web/radius.py` | RADIUS login: settings, client, Message-Authenticator check (login and settings) |
| `netpacapp/web/hooks.py` | Error page and the checks before every request (default password, long-running jobs) |
| `netpacapp/web/views/*.py` | One blueprint per area; endpoints are named `<area>.<function>`, e.g. `url_for('health.index')` |
| `netpacapp/services/repo_files.py` | Lists the files of the scripts and playbooks folders and of the Git checkouts |
| `netpacapp/services/inventory_parse.py`, `inventory_import.py` | Reads Ansible inventories (INI, YAML, ZIP) and writes them as hosts and groups |
| `netpacapp/core/requirements_rules.py` | Which requirement files of a Git checkout are installed after a sync |

`netpac_executor.py` and `netpac_scheduler.py` import only `netpacapp`, never `netpac.py`; the
static test `tests/test_structure.py` checks this, that no module in `netpacapp/core/` and
`netpacapp/services/` loads Flask, and that `netpacapp/web/` doesn't import `netpac.py`.
Logic without database lives in small modules of `netpacapp/core/` (`roles.py`, `validation.py`,
`cron.py`, `process.py`, `redaction.py`, `migrations.py`) and `netpacapp/services/` (`survey.py`, `host_vars.py`, `netbox_sync.py`,
`secret_backends.py`, `metrics.py`, …); `netpacapp/web/api_rules.py` checks the REST API input.

The version is set in `app/netpacapp/core/config.py` (`APP_VERSION`).

## Tests

The tests cover the logic that runs without a database: roles, input validation, hiding of
sensitive values, survey fields of templates, job output limits and the job queue rules. A static
test also checks that every page needs a login and every action (POST) checks the role. This logic
lives in the small modules of `netpacapp/` listed above.

Run them from the repository root:

```bash
python3 -m pip install -r tests/requirements.txt
python3 -m pyflakes app tests   # finds unused imports and undefined names
python3 -m pytest               # runs all files tests/test_*.py
```

A new public route has to be added to `PUBLIC_ROUTES` in `tests/test_routes.py`, otherwise the test
fails — on purpose, so no page is public by accident. Both static tests find the routes in the blueprints with `tests/route_scan.py`, without importing the app.

`tests/test_structure.py` checks the code structure without a database: every `url_for()` and every
name compared with `request.endpoint` (active menu entries) in templates and code names an existing route, the scheduler and executor don't load the web interface, and
modules import the submodules they use (`import urllib.parse`, not only `import urllib`).

Five test files need a MariaDB and run only on GitHub Actions (locally they are skipped):

| File | Checks |
|---|---|
| `tests/test_migrations_db.py` | All migrations on an empty database (new installation), and updates from the schemas of v5.0.0 and v6.0.0 (`tests/fixtures/`) — afterwards every table and column of a new installation must exist and the roles must be set |
| `tests/test_api_db.py` | Uses the REST API with tokens of different roles: only operators and admins get in (not the local user `admin`), jobs only start with a token that allows it, variables that could run commands are refused, every change works and is in the audit log |
| `tests/test_pages.py` | Imports NetPAC with a real database, fills in test data and opens every page as admin and as viewer; a page with an error (500) fails the test and shows the end of `netpac.log` |
| `tests/test_workflows_db.py` | Saves and runs workflows: order of the steps, rollback after an error, cancelling, values passed between steps, approvals, notifications |
| `tests/test_services_db.py` | Git sync between branches, job output, jobs that can't start, schedules: weekdays, late runs, several of the same script |

The job `database` in `tests.yml` runs them with MariaDB 10.11 and 11.8 and installs the same Ubuntu
packages as `setup.sh`. New pages without URL parameters are tested automatically.

GitHub Actions runs the tests on every push to `main` and every pull request (Python 3.10 and 3.14),
and before every Docker image build: if a test fails, no image is published. The tests run in a
separate job without write access; only the build job may publish the image. CodeQL
(`.github/workflows/codeql.yml`) scans Python and JavaScript for security issues; results appear
under **Security → Code scanning** on GitHub.

The actions are pinned to a commit (`@<sha> # v4.4.0`) and the test tools to fixed versions in
`tests/requirements.txt`. Dependabot (`.github/dependabot.yml`) opens a pull request every week when
new versions are available — new major versions of an action come as a separate pull request, check
their changelog before merging.

## Frontend libraries

NetPAC loads nothing from the internet: all frontend libraries (anime.js, highlight.js, Chart.js,
flatpickr, github-markdown-css) and the fonts are stored in `app/static/vendor/`. This also works in
management networks without internet access and transfers no user data to third parties. Each
library keeps its license file in its folder.

The versions are defined in `app/static/vendor/manifest.json`. Update them on your development
machine and commit the result — servers get them with the next update.

```bash
python3 maintenance/update_vendor.py                          # show available updates, changes nothing
python3 maintenance/update_vendor.py --update                 # update all libraries
python3 maintenance/update_vendor.py --update --major chartjs # also a new major version, single library
```

- `--update` downloads the new version, updates `manifest.json` and removes the old version. If a
  download fails, the library stays on its current version.
- New major versions (e.g. 4.x → 5.x) are skipped unless `--major` is given — check the changelog first.
- Restart NetPAC afterwards, because the manifest is read at startup.

## Docker image

The image is built by GitHub Actions (`.github/workflows/docker.yml`) and published as
`ghcr.io/jimpeterle/netpac`:

| Trigger | Built version | Tags |
|---|---|---|
| New tag `v*` | this version, after the tests pass | `9.0.1`, `9.0`, `9`, and `latest` if it is the newest version |
| Every Monday 03:00 UTC | the newest release, with current Ubuntu packages | `9.0.1`, `9.0`, `9`, `latest` |
| Manual run | the newest release, or the `main` branch for testing (tag `main`) | as above / `main` |

Build the image locally from the repository root:

```bash
docker build -f docker/Dockerfile -t ghcr.io/jimpeterle/netpac:latest .
```
