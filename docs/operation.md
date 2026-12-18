# Operation

This page covers the installation with `setup.sh`. With Docker, use the commands in
[install-docker.md](install-docker.md#commands).

## The netpac command

`setup.sh` installs the command `netpac` (`/usr/local/bin/netpac`). Run it as the NetPAC user:

| Command | |
|---|---|
| `netpac status` | State of the NetPAC services |
| `netpac start` / `stop` / `restart` | Start, stop or restart all NetPAC services |
| `netpac update` | Update NetPAC (git pull, database changes, restart) |
| `netpac logs [name]` | Follow a log file: `netpac` (default), `execution`, `scheduler`, `gunicorn_error`, `gunicorn_access` |
| `netpac db` | Database migration state (`--apply` applies pending changes now) |
| `netpac version` | NetPAC version and Git commit |
| `netpac uninstall` | Remove NetPAC from the server (asks before every step) |
| `netpac help` | All commands |

## Updates

```bash
netpac update
```

The update pulls the new version, applies database changes (with a backup first) and restarts the
services. Read the release notes before updating to a new major version.

<details>
<summary>Updating from NetPAC 7.x or older</summary>

Older versions don't have the `netpac` command yet. Run the update script from the NetPAC folder
as before:

```bash
bash update_netpac.sh
```

If it stops with "No such file", run the new script once — it moves `secret.env` to `config/`,
updates the services and nginx and installs the `netpac` command:

```bash
bash maintenance/update_netpac.sh
```
</details>

## Job queue

Jobs are started by the service **netpac-executor**:

- Every job is first queued (status **queued**) and starts as soon as a slot is free. Up to 5 jobs
  run in parallel (`MAX_PARALLEL_JOBS` in `app/netpacapp/services/executor.py`).
- A host is only used by one job at a time, no matter which script or playbook. The check uses
  the actual hosts behind the target: an update playbook can run against the groups *routers* and
  *switches* in parallel, but if both contain the same host, the second job waits.
- Jobs without hosts (no target or localhost) only wait for a running job of the same script or playbook.
- Queued jobs can be removed from the queue on the job detail page; running jobs can be cancelled
  there (status **cancelled**).
- Jobs running longer than 4 hours are stopped (status **timeout**).
- Up to 10 MB of output is stored per job; for larger output the beginning and the end are kept.
- Restarting `netpac-web` doesn't affect running jobs; restarting `netpac-executor` stops them
  (they are marked as **failed**).

## Job history and logs

- The output of every job is shown live in the job history and can be exported as TXT.
- Jobs are kept for 180 days by default; older finished jobs are deleted automatically once a day.
  Admins change this under **Settings → Logs → Job history retention** (7 to 3650 days, or 0 to keep
  jobs forever).
- The audit log (**Settings → Audit**) records logins, changes and denied actions and keeps them for 365 days.
- Log files are in `/var/log/netpac`, rotated weekly and kept for 8 weeks. Admins can view them under
  **Settings → Logs**, on the server with `netpac logs`.

## Metrics (Prometheus)

NetPAC can offer its state in the Prometheus format at `https://<server>/metrics`. NetPAC itself
doesn't store or show this data over time: you need your own Prometheus (or a compatible system such as
VictoriaMetrics, Grafana Alloy, Zabbix or Checkmk) and, for dashboards, your own Grafana.

### Set up Prometheus

These steps are for a Prometheus installed as a package (`apt install prometheus`).

1. In NetPAC under **Settings → Metrics**, enable the endpoint and create a token.
2. Save the token on the Prometheus server, readable only by Prometheus:

   ```bash
   sudo nano /etc/prometheus/netpac_token
   sudo chown prometheus:prometheus /etc/prometheus/netpac_token
   sudo chmod 600 /etc/prometheus/netpac_token
   ```

3. Add this job under `scrape_configs:` in `/etc/prometheus/prometheus.yml`. Keep the name `netpac`, the
   alert rules use it:

   ```yaml
     - job_name: netpac
       scheme: https
       scrape_interval: 60s
       authorization:
         credentials_file: /etc/prometheus/netpac_token
       static_configs:
         - targets: ['netpac.example.com']
       # with a self-signed certificate: copy it to the Prometheus server and add
       # tls_config:
       #   ca_file: /etc/prometheus/netpac.crt
   ```

4. Check the file and restart Prometheus:

   ```bash
   sudo promtool check config /etc/prometheus/prometheus.yml
   sudo systemctl restart prometheus
   ```

5. After about a minute, `up{job="netpac"}` must be `1`:

   ```bash
   curl -s 'http://localhost:9090/api/v1/query?query=up'
   ```

If it is `0`, this shows the reason:

```bash
curl -s http://localhost:9090/api/v1/targets | grep -o '"lastError":"[^"]*"'
```

| Error | Cause |
|---|---|
| 401 | Wrong token, or it was replaced or deleted in NetPAC |
| 404 | The endpoint is disabled |
| x509 / certificate | The certificate isn't trusted or is issued for another name, see `tls_config` |
| connection refused / timeout | Wrong address, or a firewall blocks the connection |

### Grafana dashboard and alert rules

Both can be downloaded under **Settings → Metrics** and are in the repository under `monitoring/`.

- **Dashboard:** import it in Grafana under *Dashboards → New → Import* and select your Prometheus data source.
- **Alert rules:** save the file on the Prometheus server and add it to `rule_files` in `prometheus.yml`.

### Token

The token can only read the metrics. It is shown once, because NetPAC stores only a hash of it; it stays valid
until it is replaced or deleted:

- **Create new token** replaces it; the old token stops working at once.
- **Delete token** removes it without creating a new one.
- Disabling the endpoint keeps the token: it works again when the endpoint is enabled.

### Available metrics

Without a valid token the endpoint answers 401; while it is disabled, 404. Values are computed from the
database and refreshed at most every 10 seconds.

| Metric | Content |
|---|---|
| `netpac_jobs_total{type,status}` | Finished jobs (completed, failed, timeout, cancelled) |
| `netpac_job_duration_seconds_total{type}` | Summed run time; divided by `netpac_jobs_total` gives the average |
| `netpac_jobs{state}` | Jobs queued and running now |
| `netpac_queue_oldest_job_age_seconds` | How long the oldest queued job is waiting |
| `netpac_service_up{service}`, `netpac_service_heartbeat_age_seconds{service}` | Scheduler and executor alive |
| `netpac_database_up` | Database reachable |
| `netpac_schedules{state}`, `netpac_hosts{state}`, `netpac_groups`, `netpac_secrets{source}` | Inventory |
| `netpac_login_failures_total` | Failed logins |
| `netpac_netbox_last_sync_timestamp_seconds`, `netpac_netbox_last_sync_success` | Last NetBox sync |
| `netpac_tls_certificate_expiry_timestamp_seconds` | Expiry of the web certificate |
| `netpac_api_token_expiry_timestamp_seconds{user,name}` | Expiry of each API token |
| `netpac_last_backup_timestamp_seconds` | Newest backup file |
| `netpac_build_info{version}` | Running version |

The counters don't go down when the job history or the audit log is cleaned up: deleted jobs and
failed logins are added to stored totals first.

## Health page

The **Health** page (admins only) shows the state of the database, scheduler, job executor, queue,
encryption, venv, Ansible, the script and playbook folders and the Git sync at a glance.

## Database migrations

NetPAC creates its tables on the first start and applies later database changes automatically on
every start (`database/migrations`). Before changing an existing database it creates a backup in
`netpac_backups` next to the NetPAC folder. Check the state with:

```bash
netpac db
```

## Backups

Admins create, download, restore and delete database backups under **Settings → Backup**.
Keep a copy of `config/secret.env` as well — a backup is useless without the `ENCRYPTION_KEY`.
