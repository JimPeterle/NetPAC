# REST API

With the API, scripts and other tools (e.g. a CI pipeline, monitoring or a ticket system) can:

- manage the **inventory**: view, create, change and delete **hosts** and **groups**
- with a token that **may run jobs**: start **templates** and **workflows**, read status and output, cancel them

Nothing else is reachable through it — no schedules, secrets or settings. Scripts and playbooks can only be
started through a template, so a token can't run anything that wasn't prepared in NetPAC. For the same reason the API
refuses some [variables](#variables).

## API tokens

- Users with the role **Operator** or **Admin** can use the API. Viewers and the local user `admin`
  can't, not even with a token. Admins can do the same through the API as operators.
- **May run jobs** is set when creating a token and can't be changed later. Without it, a token only manages hosts
  and groups. Tokens created before NetPAC had this option don't have it — create a new one.
- An **admin** creates tokens for every operator and admin, an **operator** creates tokens for
  themselves — both under **Settings → User → API tokens**.
- Every token gets a name (e.g. "inventory sync") and starts with `nppat-` (NetPAC personal access
  token), so it can be recognised — also by secret scanners — if it ends up in a file or log.
- A token is valid for 30, 90 or 365 days. It is shown **only once**, right after creating it; NetPAC
  only stores a hash of it and can't show it again. The list shows its name, its first characters,
  the expiry date and when it was last used. Delete a token there to revoke it.
- Tokens are deleted when their user is deleted or becomes a viewer.
- Every change made through the API is recorded in the audit log under the token's user, with the
  name of the token.

Send the token in the `Authorization` header:

```bash
export NETPAC_TOKEN="nppat-…"
curl -H "Authorization: Bearer $NETPAC_TOKEN" https://netpac.example.com/api/v1/hosts
```

With the self-signed certificate of a new installation, add `--cacert <certificate>` (or `-k` for a
quick test).

## Endpoints

All requests and responses use JSON. Hosts are addressed by hostname, groups by name, everything else by its id.

### Hosts and groups

| Method | Path | Does |
|---|---|---|
| `GET` | `/api/v1/hosts` | List all hosts; `?group=core` only the hosts of one group |
| `POST` | `/api/v1/hosts` | Create a host |
| `GET` | `/api/v1/hosts/<hostname>` | Show one host |
| `PATCH` | `/api/v1/hosts/<hostname>` | Change a host (only the fields you send) |
| `DELETE` | `/api/v1/hosts/<hostname>` | Delete a host |
| `GET` | `/api/v1/groups` | List all groups with their variables and hosts |
| `POST` | `/api/v1/groups` | Create a group |
| `GET` | `/api/v1/groups/<name>` | Show one group |
| `PATCH` | `/api/v1/groups/<name>` | Replace the Ansible variables of a group |
| `DELETE` | `/api/v1/groups/<name>` | Delete a group (its hosts stay, they only leave the group) |

### Templates, jobs and workflows

These need a token that **may run jobs**.

| Method | Path | Does |
|---|---|---|
| `GET` | `/api/v1/templates` | List all templates with their survey fields; `?name=Backup` finds one by name |
| `GET` | `/api/v1/templates/<id>` | Show one template |
| `POST` | `/api/v1/templates/<id>/launch` | Start a template |
| `GET` | `/api/v1/jobs/<id>` | Show the status of a job |
| `GET` | `/api/v1/jobs/<id>/output` | Show the output of a job; `?offset=1200` only what follows |
| `POST` | `/api/v1/jobs/<id>/cancel` | Cancel a queued or running job |
| `GET` | `/api/v1/workflows` | List all workflows with their last run; `?name=…` finds one by name |
| `POST` | `/api/v1/workflows/<id>/launch` | Start a workflow |
| `GET` | `/api/v1/workflow_runs/<id>` | Show a workflow run and its steps |
| `POST` | `/api/v1/workflow_runs/<id>/cancel` | Cancel a workflow run and its jobs |

Jobs started through the API run as the user of the token and appear in the history like all others.

### Host

```json
{
  "id": 12,
  "hostname": "core-sw01.example.com",
  "description": "Core switch",
  "is_active": true,
  "groups": ["core", "switches"],
  "vars": {"ansible_port": 2222, "vlans": [{"id": 10, "name": "mgmt"}]},
  "type": "netbox",
  "netbox": {"kind": "device", "status": "active", "site": "Berlin", "role": "Core switch", "platform": "Cisco IOS",
             "platform_slug": "cisco-ios", "oob_ip": "10.99.0.7", "primary_ip": "10.0.0.7", "url": "https://netbox.example.com/dcim/devices/7/",
             "missing": false}
}
```

| Field | Create (`POST`) | Change (`PATCH`) |
|---|---|---|
| `hostname` | required | renames the host |
| `description` | optional, default empty | |
| `groups` | optional, list of existing group names | replaces all groups; `[]` removes them |
| `is_active` | optional, default `true` | `false` deactivates the host |
| `vars` | optional object of Ansible variables; values can be text, numbers, lists or objects | replaces all variables of the host |

`type` is `netpac` for hosts created in NetPAC and `netbox` for hosts imported from NetBox; `netbox` holds
the data from NetBox (read-only, `null` for NetPAC hosts). Hosts created through the API are NetPAC hosts.
For NetBox hosts, `hostname` and `description` can't be changed (`409`), and `DELETE` only works once the
host is no longer in NetBox (`netbox.missing` is `true`).

### Group

```json
{
  "id": 3,
  "name": "core",
  "ansible_vars": {"ntp_server": "10.0.0.1", "ansible_user": "netops"},
  "hosts": ["core-sw01.example.com"]
}
```

| Field | Create (`POST`) | Change (`PATCH`) |
|---|---|---|
| `name` | required: letters, digits and `_` | can't be changed |
| `ansible_vars` | optional object; values are strings, numbers or `true`/`false` | replaces all variables |

`hosts` is read-only — assign hosts to a group through the host's `groups`.

### Variables

Host and group variables can make Ansible run commands on the NetPAC server. The API therefore answers `400` to:

- values with a template (`{{ … }}`, `{% … %}`, `{# … #}`)
- variables that start with `ansible_`, except `ansible_host`, `ansible_port`, `ansible_user`, `ansible_password`,
  `ansible_network_os`, `ansible_connection` (not `local`), `ansible_become`, `ansible_become_method` (`enable` or
  `sudo`) and `ansible_become_password`
- `localhost` and other addresses of the NetPAC server as `hostname` or `ansible_host`

Set these in the web interface. Variables that are already stored can be sent back unchanged.

### Starting a template

The body is optional:

```json
{"vars": {"version": "17.9", "reboot": true}, "dry_run": false}
```

- `vars` are the values of the template's **survey fields**. Fields you leave out use their default value; a
  required field without one leads to `400`. Other variables are refused — add a survey field for what should be
  changeable from outside.
- Values are strings or numbers, `true`/`false` for checkboxes and a list of strings for multiple choice.
- Ansible uses the texts exactly as they are sent; a template like `{{ … }}` in them is not executed.
- `dry_run` runs a playbook with `--check`.

The answer is `202` with the new job; `Location` points to its status.

### Job

```json
{
  "id": 481,
  "type": "ansible",
  "file": "update.yml",
  "target": "switches",
  "user": "olga",
  "status": "running",
  "dry_run": false,
  "started_at": "2026-12-18T14:03:11",
  "finished_at": null,
  "duration": null,
  "template": "Update switches",
  "workflow_run": null
}
```

`status` is `queued`, `running`, `completed`, `failed`, `timeout` or `cancelled`. Times are in the time zone of the
server, `duration` is in seconds.

The output comes as `{"status": "running", "output": "…", "offset": 0, "next_offset": 1200}`. To follow a running job,
send `next_offset` as `offset` in the next request. The text can contain colour codes.

### Workflow run

```json
{
  "id": 17,
  "workflow_id": 3,
  "name": "Nightly update",
  "user": "olga",
  "status": "waiting_for_approval",
  "started_at": "2026-12-18T14:03:11",
  "finished_at": null,
  "steps": [
    {"key": "n1", "name": "Backup", "kind": "template", "status": "completed", "job_id": 481, "message": null,
     "values": {"backup_file": "core-sw01.cfg"}},
    {"key": "n2", "name": "Approve update", "kind": "approval", "status": "waiting_for_approval", "job_id": null,
     "message": null, "values": {}}
  ]
}
```

- `status` is `running`, `waiting_for_approval`, `completed`, `failed` or `cancelled`.
- Steps can also be `waiting`, `queued`, `skipped` or `timeout`. `values` are the values a step passed on; those whose
  name looks like a password or token are hidden.
- A workflow that can't start, e.g. because the template of a step was deleted, leads to `409`.
- **Approvals** can't be given through the API; they need a person in the web interface.

## Examples

```bash
API=https://netpac.example.com/api/v1
AUTH="Authorization: Bearer $NETPAC_TOKEN"

# Create a group and a host in it
curl -X POST -H "$AUTH" -H "Content-Type: application/json" \
     -d '{"name": "core", "ansible_vars": {"ntp_server": "10.0.0.1"}}' "$API/groups"
curl -X POST -H "$AUTH" -H "Content-Type: application/json" \
     -d '{"hostname": "core-sw01", "description": "Core switch", "groups": ["core"]}' "$API/hosts"

# Deactivate the host
curl -X PATCH -H "$AUTH" -H "Content-Type: application/json" -d '{"is_active": false}' "$API/hosts/core-sw01"

# Delete it
curl -X DELETE -H "$AUTH" "$API/hosts/core-sw01"
```

Python:

```python
import os
import requests

api = "https://netpac.example.com/api/v1"
headers = {"Authorization": f"Bearer {os.environ['NETPAC_TOKEN']}"}

for host in requests.get(f"{api}/hosts", headers=headers, params={"group": "core"}).json():
    print(host["hostname"], host["is_active"])
```

Start a template and wait for the result, e.g. in a pipeline (token with **May run jobs**):

```python
import os
import sys
import time
import requests

api = "https://netpac.example.com/api/v1"
headers = {"Authorization": f"Bearer {os.environ['NETPAC_TOKEN']}"}


def call(method, path, **options):
    response = requests.request(method, f"{api}{path}", headers=headers, timeout=30, **options)
    if not response.ok:
        sys.exit(f"{response.status_code}: {response.json()['error']}")
    return response.json()


template = call("GET", "/templates", params={"name": "Update switches"})[0]
job = call("POST", f"/templates/{template['id']}/launch", json={"vars": {"version": "17.9"}})
while job["status"] in ("queued", "running"):
    time.sleep(5)
    job = call("GET", f"/jobs/{job['id']}")

print(call("GET", f"/jobs/{job['id']}/output")["output"])
sys.exit(0 if job["status"] == "completed" else 1)
```

## Responses and errors

| Status | Meaning |
|---|---|
| `200` / `201` | OK / created; the body is what you asked for, created or changed |
| `202` | Started; the body is the job or the workflow run |
| `204` | Deleted |
| `400` | Invalid request; `error` says what is wrong |
| `401` | Token missing, unknown or expired |
| `403` | The token's user may not use the API (anymore), or the token may not run jobs |
| `404` | Not found |
| `409` | Not possible at the moment, e.g. the name already exists, the job has already ended or the workflow can't start |
| `429` | More than 120 requests per minute to one endpoint from one address |

Errors always come as `{"error": "…"}`.
