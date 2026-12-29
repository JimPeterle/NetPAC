# Configuration and usage

## Login and two-factor authentication

- Users log in with a local account, via RADIUS or via LDAP / Active Directory.
- Every user sets up two-factor authentication (TOTP) on the first login.
- On the first start, log in with **admin** / **admin**, set up TOTP and change the password right
  away under **Settings → User**. NetPAC shows a warning as long as the default password is in use.
- Local users change their own password under **Settings → User**. RADIUS and LDAP passwords are managed by
  the RADIUS server or the directory.
- The login page only offers RADIUS and LDAP once they are set up; with neither of them there is no choice,
  everyone logs in locally. It remembers the last login method in the browser.

## RADIUS

An admin configures the RADIUS server under **Settings → RADIUS** and can test it there. The shared
secret is stored encrypted. The login page offers RADIUS as soon as server and secret are saved. The RADIUS
server must send a valid Message-Authenticator (protection against BlastRADIUS, CVE-2024-3596), otherwise the
login is rejected.

RADIUS users are created on their first login with the role Viewer. Upper and lower case and accents in the name
don't matter: `JAN` logs in to the account `jan`. If only the domain differs (`jan` and `jan@example.com`), the second
name is rejected, as it would be a new account with its own TOTP setup for the same person.

## LDAP / Active Directory

An admin configures the directory under **Settings → LDAP / AD** and can test a user's login there; the test
shows the user's DN, the number of groups and the role NetPAC would give. The login page offers LDAP as soon as
a server is saved. **Switch off** removes the settings again.

| Setting | Meaning |
|---------|---------|
| Server URL | `ldaps://dc01.example.com` (port 636) or `ldap://…` with **StartTLS**. Plain `ldap://` sends passwords unencrypted. |
| Verify the server certificate | On by default. Paste the CA of your domain controllers under **CA certificate** if the system doesn't trust it. |
| Bind DN / password | An account that may read users, e.g. `svc-netpac@example.com`. Empty: anonymous search. The password is stored encrypted. |
| Base DN | Users are searched below this entry, e.g. `OU=Users,DC=example,DC=com`. |
| User filter | `{username}` is the name from the login form; see below. |
| Login group | Optional: only members of this group may log in. |
| Admin group / Operator group | Optional: the role follows the groups on every login. |

The default user filter fits Active Directory, with the short name or the name@domain form:

```
(|(sAMAccountName={username})(userPrincipalName={username}))
```

For OpenLDAP use `(uid={username})`.

How a login works: the bind account searches the user, then NetPAC binds with the user's own DN and password.
The user name is escaped for the filter, an empty password is refused (it would be an anonymous bind), and a
filter that finds more than one entry refuses the login. `DOMAIN\jan` is searched as `jan`. After the password,
LDAP users set up TOTP like everyone else.

Roles: without an admin or operator group, LDAP users are created as Viewer and an admin sets their role under
**Settings → Users**. With one of these groups, the role is set from the groups on every login (admin group →
Admin, operator group → Operator, everyone else → Viewer), and a role changed by hand is set back at the next
login. Only direct memberships count, not nested groups. When the groups lower a role, the user's schedules are
paused and API tokens deleted, as with a role change by an admin.

**Locking disabled users:** with **Lock users that are disabled or removed in the directory** (on by default),
the scheduler looks up every LDAP user with the bind account every 15 minutes. A user that is disabled in Active
Directory, no longer found or no longer in the login group is locked: open sessions end at the next click, API
tokens are refused and the user's schedules are paused. The user list under **Settings → Users** marks them as
**Locked**. As soon as the directory allows the user again (or the user logs in successfully), the lock is lifted;
paused schedules stay paused until an operator activates them. When the bind account can't log in, a search fails
or not a single user is found (for example after a wrong base DN), nobody is locked. **Check now** runs the check
right away, and switching the option off lifts all locks it set.

Names are matched like RADIUS names: `JAN` is the account `jan`. A name that belongs to a local or RADIUS account
can't log in via LDAP. LDAP needs the package `python3-ldap3`; `setup.sh`, `netpac update` and the Docker image
install it.

## Users and roles

Every user has one of three roles:

| Role | Permissions |
|---|---|
| **Admin** | Everything, including Settings (users and roles, RADIUS, LDAP, notifications, Git repositories, SSL, backups, logs, audit log) and Health |
| **Operator** | Everything except Settings and Health: run scripts and playbooks, manage hosts, groups, templates, schedules, secrets, Python packages and Ansible collections |
| **Viewer** | View only: hosts, scripts, playbooks, templates, schedules, job history and the list of secrets — no changes |

- An admin assigns roles under **Settings → User**; changes take effect immediately.
- The local user `admin` always has the Admin role and can't be deleted. Further users can be admins as well.
- Actions a role may not use are hidden. If called anyway, NetPAC shows a message and records
  `access.denied` in the audit log.
- All operators see and manage all schedules. A schedule runs in the name of its owner. If the owner
  is deleted or downgraded to Viewer, their schedules are paused; an operator who activates such a
  schedule again becomes its owner.
- When roles are introduced by an update, existing users become Operator and `admin` becomes Admin.

> [!IMPORTANT]
> Give the Operator role only to people you trust with the server itself. Operators run scripts
> and playbooks, set Ansible variables and install Python packages and Ansible collections — all
> of this executes code on the NetPAC server as the NetPAC user, which can read `config/secret.env`.
> The roles protect against mistakes and limit Viewers; they are not a barrier against a malicious
> Operator.

## Hosts and groups

Hosts are created, edited and deleted in the web interface and can belong to several groups.
Groups carry Ansible variables (one `key=value` per line). Each host has its own page — click the
hostname — with its variables in YAML, so lists and nested values are possible (e.g. VLANs or interfaces
for config templates), and a table of the **effective variables**: what Ansible finally gets for the
host and where each value comes from. Variables of a host override those of its groups. The host list can be searched and filtered by status; several hosts can
be edited at once. A label shows where a host comes from: **NetPAC** (created here) or **NetBox**.

### Importing and exporting an Ansible inventory

**Settings → Inventory** (operators and admins) imports and exports hosts and groups.

**Import** reads an existing Ansible inventory: an INI or YAML file (`hosts.ini`, `inventory.yml`), or a
ZIP of the inventory folder with `group_vars/` and `host_vars/` (files or folders per group or host). Operators see
a **preview** first: new and existing hosts and groups and everything to check. Nothing is saved before
**Import now**.

- Host ranges such as `sw[01:24].lab` become single hosts; host and group variables are taken over.
- NetPAC has no nested groups: a child group stays a group, and its hosts are also added to every parent group,
  so a job for the parent still reaches them.
- Variables of `all` go to the group `all_vars`, which gets every imported host.
- Group names with other characters than letters, digits and `_` are changed (`core-switches` → `core_switches`).
- Values and files encrypted with Ansible Vault are skipped — enter them as secrets.
- Group variables are stored as `name=value`: text that looks like a number (`port: "22"`) becomes a number, text
  with line breaks is skipped. The preview lists such cases.
- Existing hosts and groups keep their variables unless **Update the variables of hosts and groups that exist
  already** is ticked; then imported values win and the others stay. Hosts from NetBox keep theirs. Group
  memberships are only added; nothing is deleted.
- A host can't get the name of a group (or the other way round); the import then stops without saving.

**Export** (**Download inventory**) gives all hosts and groups with their variables as one YAML inventory,
`netpac-inventory-<date>.yml`:

- Every host is listed once under `all` with its variables; the groups carry their variables and name their hosts.
- Hosts from NetBox include the variables NetBox provides, as a job gets them.
- Ansible reads the file as it is (`ansible-inventory -i netpac-inventory-<date>.yml --list`), and the import reads
  it again, e.g. to move hosts to another NetPAC server. Each export is written to the audit log.
- Secrets are not part of it, but the variables are in plain text: keep the file as safe as the server.

## NetBox inventory

NetPAC can import devices and virtual machines from NetBox as hosts. Operators and admins set it up
under **Settings → NetBox**: URL, API token (stored encrypted, read access is enough), filters by
status, site, role and tag, and which NetBox platform becomes which `ansible_network_os`. The import
runs with **Sync NetBox** on the Hosts page.

- Name and description come from NetBox and can't be changed in NetPAC. Groups, host variables and
  active/inactive are set in NetPAC, so assign NetBox hosts to groups as usual.
- The connection address (`ansible_host`) is the OOB IP, else the primary IP; without both, Ansible
  connects by the hostname. The platform becomes `ansible_network_os`. Variables set on
  the host in NetPAC override both.
- A host with a name that already exists as NetPAC host is skipped and reported.
- A device that is deleted in NetBox, or no longer matches the filters, is labelled **Not in NetBox**:
  jobs skip it and it can be deleted. If it comes back, it keeps its groups and variables.
- If NetBox is not reachable, the sync fails and changes nothing: jobs keep using the hosts as last read. A host that
  jobs should skip in the meantime can be deactivated.
- **Disconnect NetBox** (below the settings) is for when NetBox is no longer used; it works without NetBox. The hosts
  either become normal NetPAC hosts, with `ansible_host` and `ansible_network_os` from NetBox saved as host variables and
  hosts labelled **Not in NetBox** set to inactive, or they are deleted. If NetBox is connected again later, hosts that
  were kept are skipped by the sync because their names already exist in NetPAC.
- Every sync is recorded in the audit log.

## REST API

Operators and admins can manage hosts and groups and, if the token allows it, start templates and workflows
through a REST API with an API token; the local user
`admin` can't have a token. Admins create tokens for all of these users, operators for themselves, under
**Settings → User → API tokens**. See [REST API](api.md).

## Secrets

Credentials are stored encrypted under **Secrets** and passed to scripts and playbooks at runtime:

| Type | Use |
|---|---|
| Username + password | Environment variables `SECRET_1_USERNAME`, `SECRET_1_PASSWORD`, … |
| SSH key | Temporary key file; passed to Ansible as `--private-key` |
| Ansible Vault password | Passed to Ansible as `--vault-id`, decrypts vault files and `!vault` strings |

The dashboard explains how to use them in Python scripts and playbooks. Put passwords into secrets,
not into extra vars: values of variables like `password`, `secret` or `token` are hidden in the job
history, but secrets are the safe place for credentials.

### External secret backends

A secret is either **stored in NetPAC** (encrypted in the database, the default) or read from an
external backend **when a job starts**: HashiCorp Vault / OpenBao or Bitwarden Secrets Manager.
NetPAC then stores only the reference (path and field, or the ID of the secret). A password changed in
the backend is used by the next job — also by schedules — without a change in NetPAC. Scripts and
playbooks see no difference: they get `SECRET_1_PASSWORD`, the key file or the vault file as before.

1. An admin adds the backend under **Settings → Secret backends** and checks it with **Test**.
2. Under **Secrets → Add Secret**, choose the backend under **Stored in** and enter the reference.
   **Test** next to the reference reads it and shows only the length of the value.

If a secret can't be read, the job stops before it connects to any host and shows why (e.g.
`permission denied`). Jobs with secrets stored in NetPAC are not affected when a backend is down. Every
read is in the audit log (`secret.fetch`, with the job number).

> [!IMPORTANT]
> Operators can use every secret NetPAC can read in their jobs. Give NetPAC read access only to the
> paths or projects meant for NetPAC.

**HashiCorp Vault / OpenBao** — KV version 2. The reference is `path#field` inside the mount, e.g.
`netpac/core#password`. For an SSH key the field holds the private key, an optional second reference
the passphrase. With **AppRole** NetPAC logs in for every job and revokes the token afterwards; a
fixed **token** also works. OpenBao has the same API — use `bao` instead of `vault` below.

```bash
vault secrets enable -version=2 -path=secret kv        # if there is no KV v2 mount yet
vault kv put secret/netpac/core username=admin password='S3cret!'
vault kv put secret/netpac/jump key=@id_ed25519        # an SSH key

cat > netpac-read.hcl <<'EOF'
path "secret/data/netpac/*" { capabilities = ["read"] }
EOF
vault policy write netpac-read netpac-read.hcl
vault auth enable approle
vault write auth/approle/role/netpac token_policies=netpac-read token_ttl=5m token_max_ttl=15m \
    secret_id_ttl=0 secret_id_num_uses=0
vault read -field=role_id auth/approle/role/netpac/role-id          # → Role ID in NetPAC
vault write -f -field=secret_id auth/approle/role/netpac/secret-id  # → Secret ID in NetPAC
```

For a Vault with an internal CA, paste the CA certificate (PEM) into the backend. With namespaces
(Vault Enterprise, OpenBao) enter the namespace.

**Bitwarden Secrets Manager** — the reference is the ID of the secret (shown in Bitwarden next to the
secret). In Bitwarden, create a *machine account*, give it read access to the project with the secrets
and create an access token for it; that token goes into the backend. Leave the server URL empty for
the Bitwarden cloud in the US, use `https://vault.bitwarden.eu` for the EU cloud or the address of a
self-hosted Bitwarden.

NetPAC reads these secrets with the Bitwarden Secrets Manager CLI `bws` (end-to-end encrypted, the
values are decrypted on the NetPAC server). Download the Linux build from the Bitwarden Secrets
Manager SDK releases on GitHub (`bitwarden/sdk-sm`, file `bws-x86_64-unknown-linux-gnu-….zip`) and
put the binary to `/usr/local/bin/bws` (or `~/bin/bws` of the user `netpac`). With Docker, mount it
into the containers: see the commented line in `docker-compose.yml`.

Vaultwarden doesn't offer the Secrets Manager and can't be used as a backend.

## Python scripts

- All scripts under `/var/lib/netpac/scripts` are shown in the web interface and can be started
  against a host, a group or without a target.
- Variables can be passed at start; scripts can be scheduled.
- Scripts and playbooks can keep files between runs in `/var/lib/netpac/data` (environment variable
  `NETPAC_DATA_DIR`); the folder is kept across updates.
- A Python virtual environment (venv) is available for scripts. Packages are installed, updated
  and removed in the web interface. **Update All** runs as a job named *Update Python packages*: the job page in
  the History shows each package as it is updated, with a progress bar, and the job can be cancelled there.
- **Script templates** (**Templates** in Python mode) save a script with target, fixed arguments,
  venv, secrets and survey fields. Survey values reach the script as environment variables
  `NETPAC_VAR_<NAME>`, e.g. the field `version` as `NETPAC_VAR_VERSION`.

## Ansible playbooks

- All playbooks under `/var/lib/netpac/playbooks` are shown in the web interface and can be started
  against a host, a group or locally on the NetPAC server.
- Extra vars at start, syntax check and dry run (`--check --diff`).
- **Graph:** NetPAC draws plays, roles, tasks, blocks and imports from the playbook files with Graphviz,
  without running anything. Includes that depend on variables are only known at run time and are marked in red.
- **Forks** set how many hosts Ansible works on at the same time (1–100). They can be set when starting
  a playbook, in a template and in a schedule; empty uses the Ansible default (5, or `forks` from an
  `ansible.cfg` next to the playbook). A schedule that runs a template uses the forks of the template.
- **Playbook templates** save a playbook together with target, extra vars, forks, secrets and survey fields
  (text, number, selection, checkbox, password …) for repeatable launches. Ansible uses texts entered at launch
  exactly as typed and doesn't run templates (`{{ … }}`) in them; default values of the template may contain some.
- For playbook jobs, the **Hosts** tab shows the result per host; failed hosts can be re-run with one click.
- Ansible collections are installed, updated and removed in the web interface. Collections of the
  system installation are shown separately as read-only. **Update All** runs as a job named
  *Update Ansible collections*, with live output and a progress bar like the update of the Python packages.

## Workflows

A workflow connects templates (scripts and playbooks, also mixed) to a chain, e.g. backup → update → check,
with a rollback if the update fails. Operators build it under **Workflows** in a graph editor:

- **Add step** shows all templates. Clicking one of the three points on the right of a step adds the next step;
  dragging a point to another step connects the two:

  | Point | The next step runs |
  |---|---|
  | grey, top | always |
  | green, middle | if the step completed |
  | red, bottom | if the step failed, timed out or was cancelled |

- A click on a step or connection opens its settings; `Del` removes it, `Ctrl+Z` undoes, `Ctrl+S` saves.
- Steps without a connection on the left start with the workflow. Several connections from one step start the
  next steps in parallel; jobs on the same host still wait for each other in the job queue.
- A step with several connections on the left waits until all steps before it have ended. It then runs if one of
  the connections matches, or only if all match (setting of the step).
- Each step uses target, variables and secrets of its template and the default values of its survey fields.

**Run** starts the workflow and shows the same graph with the live status. A run fails if a step fails that has no
*On failure* connection. Changing a workflow doesn't affect runs that have already started. Old runs are deleted
together with the job history.

### Approval steps

The step **Approval** (under *Control* in **Add step**) stops a workflow until a person decides, e.g. backup →
approval → update:

- Every operator can approve or reject, with an optional comment, on the page of the run. The instructions of the
  step are shown there. The decision is stored with the run and in the audit log (`workflow.approve`, `workflow.reject`).
- The points on the right mean *Approved* (green), *Rejected* (red) and *Always* (grey). If the step is rejected and
  has no *Rejected* connection, the workflow fails.
- With a **time limit**, a step without a decision ends as *timeout* and continues like a rejected one. Without a time
  limit it waits until someone decides or cancels the workflow.
- Notification rules with *waiting for approval* send a message with a link when a step starts to wait.
- Schedules skip a workflow while its previous run is waiting. For scheduled workflows, set a time limit.

### Passing values to the next steps

Values of a step are available in all steps after it, as extra vars in playbooks and as environment variables
`NETPAC_VAR_<NAME>` in scripts. They also fill survey fields with the same name, including required ones.

In a playbook, set them with `set_stats`:

```yaml
- ansible.builtin.set_stats:
    data:
      version: "17.9"
```

In a script, write a JSON object to the file in `NETPAC_OUTPUT_FILE` (only set in workflows):

```python
import json, os

if path := os.environ.get("NETPAC_OUTPUT_FILE"):
    with open(path, "w") as f:
        json.dump({"version": "17.9"}, f)
```

- Names consist of letters, digits and `_`; all values of a step together can have up to 64 KB.
- Values whose name looks like a password or token are hidden in the web interface.
- `{{ … }}` inside a passed value is not evaluated by Ansible, because values can come from devices.
- In workflows, NetPAC sets `ANSIBLE_CALLBACK_PLUGINS`; callback plugins from another folder set in an
  `ansible.cfg` are not loaded there.

## Git sync

Scripts and playbooks can be synced from one or more Git repositories. An admin adds them under
**Settings → Git → Add repository** with URL, branch, access token and automatic sync. Scripts and playbooks
share the repositories.

Every repository has a **name**: lower case letters, digits and `-`, at most 40 characters. It is suggested from the
last part of the URL (`…/ansible-roles.git` → `ansible-roles`). The repository is checked out to
`/var/lib/netpac/repos/git-<name>` and shows up on the Code page as the folder `git-<name>`; templates and schedules
use paths like `git-ansible-roles/site.yml`. The name can't change later, because those paths contain it.

Operators sync all repositories with the **Sync** button on the Code page; admins sync one with **Sync now** in the
settings. Every sync runs as a job named **Git sync: &lt;name&gt;** and shows up in the History (filter **Git**), with
the commit before and after and the new commits. Two repositories can sync at the same time, one repository never
twice: a second click while its sync waits or runs opens the waiting one.

**Automatic sync** syncs a repository every 15 or 30 minutes, every hour, every 6 hours or once a day.
The scheduler queues it when its last sync started longer ago than the interval; these jobs have the user
`scheduler`. Only failed syncs trigger the notification rules, so a rule for all jobs doesn't send a message
every 15 minutes.

**Requirements** (off by default, **Install requirements after each sync** in the repository settings): after each
sync NetPAC installs `collections/requirements.yml`, `roles/requirements.yml` and a `requirements.yml` at the top of
the repository with `ansible-galaxy`, like AWX does for projects.

- Every repository gets folders of its own (`/var/lib/netpac/repos/.requirements/git-<name>`). Its playbooks find
  these collections and roles first, then the ones installed under **Ansible Collections**; playbooks of other
  repositories don't see them. So one repository can't replace a collection that others use.
- A file is only installed again when it changed. The output is part of the sync job; a failed install makes the
  job fail and is tried again with the next sync.
- Roles and collections from Git URLs on the repository's own server get its access token, limited to that server
  (`https://server/`). Galaxy, GitHub or any other server in the file never get it; private repositories there need
  access for the NetPAC user (e.g. an SSH key).
- Git sources in the file may only use `https://` or SSH; local paths, `file://` and `ext::` are refused.
- Everyone who can push to the repository decides what is installed and run. Switch it on only for repositories you
  trust as much as the playbooks in them.

**Deleting** a repository removes its folder and its installed requirements. The dialog says how many templates and schedules use its files; they
stop working until they point to other files. A repository can't be deleted while its sync waits or runs.

A sync sets the checkout to exactly the state of the branch on the server, also after choosing another branch or
after a force push. Files you changed directly on the server are kept; if the sync would overwrite one of them, it
stops with an error. Don't commit in the checkout on the server: such commits are dropped by the next sync.

**Update from older versions:** NetPAC had one repository in `/var/lib/netpac/git`. At the first start after the
update it becomes a repository named after its URL: the files move to `/var/lib/netpac/repos/git-<name>`, and
templates and schedules change from `git/…` to `git-<name>/…`. Older paths such as `git/site.yml` in the history
still open the moved files. `netpac update` creates `/var/lib/netpac/repos`; with Docker the container does.

The repository URL must not contain a user name or password; the access token has its own field and is stored encrypted.

## Schedules

Scripts and playbooks can be scheduled with cron expressions (hourly, daily, weekly or custom),
each with target, variables and secrets. A schedule is skipped while its previous run is still
waiting in the queue.

- Weekdays count like in cron: `0` or `7` is Sunday, `1` Monday, `1-5` Monday to Friday. Names (`mon`, `sun`) work too.
- If an expression limits both day and weekday, both must match (cron itself runs when one of them matches).
- If the service is restarted or busy at the start time, the run is started up to 5 minutes late; after that it is
  dropped.

> [!NOTE]
> Up to version 9.6.1 numeric weekdays ran one day late (Sunday on Monday). After the update, schedules run on the day
> they show. If you had moved a schedule by a day to make up for it, move it back.

A schedule can also run a **template** (script or playbook). It uses the template's current
script or playbook, target, variables and secrets at every run, and the default values of its survey fields. Templates with a
required survey field without default value, or with a required password field, can't be scheduled.
Deleting a template also deletes the schedules that run it — the delete dialog lists them.

**Workflows** are scheduled the same way (job type *Workflow*). Every run uses the current version of the workflow.
A run is skipped while the previous run of the workflow has not ended; the audit log then shows `schedule.skipped`.
Deleting a workflow also deletes its schedules.

## Notifications

NetPAC sends e-mail or Matrix messages when jobs or workflows finish (completed, failed, timeout, cancelled).
An admin configures the mail server and Matrix access under **Settings → Notifications** and defines
rules per recipient, status and job type. Each rule can be tested.

Rules with **Workflows** selected send one message at the end of a workflow, with the result of every step, instead
of one message per step. A failed step counts as *failed* even if an *On failure* connection handled it: a rule for
*failed* also reports a workflow whose rollback succeeded. Rules without **Workflows** (also all rules created
before this option existed) treat the steps of a workflow like any other job.

The status *waiting for approval* only applies to rules with **Workflows**. The message contains the instructions of
the approval step and, if the base URL is set, a link to the page where operators approve or reject.

## TLS certificate

The installation creates a self-signed certificate. Upload your own certificate and key under
**Settings → SSL/TLS**, then reload nginx (`sudo systemctl reload nginx`, with Docker
`docker compose restart nginx`).
