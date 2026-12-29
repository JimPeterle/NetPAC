"""Opens every page once against a real database (runs on GitHub Actions, see tests.yml).

Importing netpac reads config/secret.env, connects to the database and runs the migrations, so
these tests only run with NETPAC_TEST_PAGES=1.
"""

import http.server
import io
import json
import os
import re
import threading
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

import ldap_fake

if os.environ.get("NETPAC_TEST_PAGES") != "1":
    pytest.skip("needs a database and config/secret.env (runs on GitHub Actions)", allow_module_level=True)

import netpac
from netpacapp.core.config import APP_VERSION, PLAYBOOKS_DIR, SCRIPTS_DIR
from netpacapp.core.crypto import encryption
from netpacapp.core import paths
from netpacapp.core.db import get_db, set_app_setting
from netpacapp.services import job_secrets
from netpacapp.services.housekeeping import cleanup_job_history, get_history_retention_days
from netpacapp.services.job_queue import resolve_job_hosts
from netpacapp.services.ldap_users import check_ldap_users
from netpacapp.services.netbox import load_inventory_vars
from netpacapp.services.scheduling import load_jobs_from_db, trigger_schedule_job
from netpacapp.services.templates import build_template_job
from netpacapp.services.workflows import advance_workflows, cancel_workflow_run, save_workflow, start_workflow
from netpacapp.web.auth import auth_fingerprint, load_auth_row
from netpacapp.services import ldap_directory as ldap_login
from netpacapp.web.extensions import limiter
from netpacapp.web.views import login
from netpacapp.web.views import metrics as metrics_view
from netpacapp.web.views.playbooks import graph_file_name

LOG_FILE = Path("/var/log/netpac/netpac.log")

# Endpoints that are no page of the logged-in area
NOT_A_PAGE = {"static", "auth.login", "auth.totp_setup", "auth.totp_verify", "icons.favicon", "icons.apple_touch_icon",
              "metrics.scrape"}

# Every GET page without URL parameters, so new pages are tested automatically
PAGES = sorted(rule.rule for rule in netpac.app.url_map.iter_rules()
               if "GET" in rule.methods and not rule.arguments and rule.endpoint not in NOT_A_PAGE
               and not rule.rule.startswith("/api/"))

VIEWER_ALLOWED = ["/dashboard", "/hosts", "/groups", "/scripts", "/playbooks/", "/playbook_templates",
                  "/history", "/schedule", "/secrets", "/settings", "/workflows"]
VIEWER_DENIED = ["/health", "/audit", "/secrets/create", "/workflows/new"]

ANSIBLE_OUTPUT = """PLAY [all] *********************************************************************

TASK [Ping] ********************************************************************
ok: [r1]

PLAY RECAP *********************************************************************
r1                         : ok=1    changed=0    unreachable=0    failed=0    skipped=0
"""


def execute(sql, params=None):
    """Runs one statement in the NetPAC database and returns the new row id."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.lastrowid
    finally:
        conn.close()


@pytest.fixture(scope="module")
def data():
    """Fills the database with one of everything, so the pages render real rows and not only empty lists."""

    Path(SCRIPTS_DIR, "hello.py").write_text('import os\nprint("Hello", os.environ.get("NETPAC_VAR_NAME"))\n')
    Path(PLAYBOOKS_DIR, "site.yml").write_text(
        "- hosts: all\n  gather_facts: false\n  tasks:\n    - name: Ping\n      ansible.builtin.ping:\n")

    group = execute("INSERT INTO host_groups (name, ansible_vars) VALUES ('core', 'ntp_server=10.0.0.1')")
    host = execute("INSERT INTO hosts (hostname, description) VALUES ('r1', 'Core router')")
    execute("INSERT INTO host_group_membership (host_id, group_id) VALUES (%s, %s)", (host, group))
    execute("INSERT INTO user (name, password, method, role) VALUES ('vera', NULL, 'local', 'viewer')")

    ansible_job = execute("""
        INSERT INTO history_jobs (script_name, user_id, target, variables, status, output, started_at,
                                  finished_at, duration, job_type, resolved_hosts)
        VALUES ('site.yml', 'admin', 'core', %s, 'completed', %s, NOW(), NOW(), 5, 'ansible', 'r1')
    """, ('{"extra_vars": {"vlan": "10", "password": "********"}, "redacted_fields": ["password"]}', ANSIBLE_OUTPUT))
    python_job = execute("""
        INSERT INTO history_jobs (script_name, user_id, target, variables, status, output, started_at,
                                  finished_at, duration, job_type, resolved_hosts)
        VALUES ('hello.py', 'admin', 'r1', '{"varCount": 1, "variable1": "core"}', 'failed', 'Traceback (most recent call last):\nValueError\n',
                NOW(), NOW(), 2, 'python', 'r1')
    """)

    execute("""
        INSERT INTO playbook_templates (name, description, playbook_path, job_type, target, extra_vars, created_by)
        VALUES ('Ping core', 'Pings all routers', 'site.yml', 'ansible', 'core', 'vlan=10', 'admin')
    """)
    execute("""
        INSERT INTO playbook_templates (name, description, playbook_path, job_type, target, script_args, use_venv, created_by)
        VALUES ('Hello', '', 'hello.py', 'python', 'r1', '--verbose', 1, 'admin')
    """)
    execute("""
        INSERT INTO schedule_jobs (script_name, user_id, target, variables, is_active, schedule_expression, job_type)
        VALUES ('site.yml', 'admin', 'core', '{"extra_vars": {"vlan": "10"}}', 0, '0 3 * * *', 'ansible')
    """)

    return {"group": group, "ansible_job": ansible_job, "python_job": python_job}


@pytest.fixture
def client(data):
    netpac.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    limiter.enabled = False
    test_client = netpac.app.test_client()
    # most page tests check the old design; the preview fixture and the tests named test_new_design_… the new one
    test_client.set_cookie("netpac_design", "old")
    return test_client


def log_in(client, username):
    """Logs a user in by writing the session like the login (password + TOTP) does."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            password_hash, totp_secret = load_auth_row(cur, username)[:2]
    finally:
        conn.close()
    with client.session_transaction() as session:
        session["_user_id"] = username
        session["_fresh"] = True
        session["auth_fp"] = auth_fingerprint(password_hash, totp_secret)
    return client


def location_path(response):
    return urllib.parse.urlparse(response.headers.get("Location", "")).path


def assert_opens(response, path):
    """The page loads (or redirects inside NetPAC, not to the login page)."""

    if response.status_code >= 500:
        log = LOG_FILE.read_text()[-3000:] if LOG_FILE.exists() else "(no log file)"
        pytest.fail(f"{path} returned {response.status_code}. End of netpac.log:\n{log}")
    assert response.status_code in (200, 302), f"{path} returned {response.status_code}"
    if response.status_code == 302:
        assert location_path(response) != "/", f"{path} redirected to the login page"


def test_pages_were_found():
    assert "/dashboard" in PAGES and "/settings" in PAGES


def test_login_page_opens(client):
    assert client.get("/").status_code == 200


def test_login_page_offers_only_the_methods_that_are_set_up(client):
    def methods():
        page = netpac.app.test_client().get("/").data.decode()
        return re.findall(r'name="auth_mode" value="(\w+)"', page), 'type="hidden" name="auth_mode"' in page

    execute("DELETE FROM radius")
    assert methods() == (["local"], True), "with Local only there is nothing to choose"
    try:
        execute("INSERT INTO radius (id, server, port, encrypted_secret, timeout) VALUES (1, 'radius.example.com', 1812, NULL, 5)")
        assert methods() == (["local"], True), "without a shared secret RADIUS can't work"
        execute("UPDATE radius SET encrypted_secret = %s WHERE id = 1", (encryption.encrypt("secret"),))
        assert methods() == (["radius", "local"], False)
    finally:
        execute("DELETE FROM radius")


def test_pages_need_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302 and location_path(response) == "/"


def test_admin_is_logged_in(client):
    response = log_in(client, "admin").get("/dashboard")
    assert response.status_code == 200
    assert b"admin" in response.data


@pytest.mark.parametrize("path", PAGES)
def test_page_opens_as_admin(client, path):
    assert_opens(log_in(client, "admin").get(path), path)


@pytest.mark.parametrize("page", ["hosts/{group}", "host/r1", "history/{ansible_job}", "history/{python_job}",
                                  "history/{ansible_job}/status", "export_history_txt/{ansible_job}",
                                  "scripts/hello.py", "playbooks/site.yml"])
def test_detail_page_opens_as_admin(client, data, page):
    path = "/" + page.format(**data)
    assert_opens(log_in(client, "admin").get(path), path)


@pytest.mark.parametrize("path", VIEWER_ALLOWED)
def test_viewer_can_view(client, path):
    response = log_in(client, "vera").get(path)
    assert_opens(response, path)
    assert response.status_code == 200


@pytest.mark.parametrize("path", VIEWER_DENIED)
def test_viewer_is_sent_back(client, path):
    response = log_in(client, "vera").get(path)
    assert response.status_code == 302, f"{path} returned {response.status_code} for a viewer"


def test_template_passes_forks_to_the_job(data):
    template_id = execute("""
        INSERT INTO playbook_templates (name, playbook_path, job_type, target, forks, created_by)
        VALUES ('Forks', 'site.yml', 'ansible', 'core', 20, 'admin')
    """)
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job, error = build_template_job(cur, template_id)
    finally:
        conn.close()
    assert error is None
    assert job["payload"]["forks"] == 20
    assert '"forks": 20' in job["variables"]


def test_typed_survey_text_is_marked_untrusted(data):
    template_id = execute("""
        INSERT INTO playbook_templates (name, playbook_path, job_type, target, extra_vars, created_by)
        VALUES ('Typed', 'site.yml', 'ansible', 'core', 'own={{ 1 + 1 }}', 'admin')
    """)
    execute("INSERT INTO template_fields (template_id, var_name, label, field_type) VALUES (%s, 'note', 'Note', 'text')", (template_id,))
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job, error = build_template_job(cur, template_id, {"field_note": "{{ x }}"})
    finally:
        conn.close()
    assert error is None
    # the history keeps it too, for a re-run
    assert job["payload"]["untrusted_vars"] == json.loads(job["variables"])["untrusted_vars"] == ["note"]


def test_radius_name_in_another_spelling_is_the_same_account(client, monkeypatch):
    execute("INSERT INTO user (name, method, role, totp_secret, totp_confirmed) VALUES ('rita', 'radius', 'admin', 'JBSWY3DPEHPK3PXP', 1)")

    class Server:
        """Accepts every login."""

        def CreateAuthPacket(self, **_):
            return MagicMock()

        def SendPacket(self, _):
            return SimpleNamespace(code=login.pyrad.packet.AccessAccept)

    monkeypatch.setattr(login, "load_radius_config", lambda: {"server_host": "r", "server_port": 1812, "timeout": 1})
    monkeypatch.setattr(login, "get_radius_secret", lambda: "secret")
    monkeypatch.setattr(login, "make_radius_client", lambda *_: Server())
    monkeypatch.setattr(login, "radius_reply_is_authentic", lambda *_: True)
    monkeypatch.setitem(netpac.app.config, "WTF_CSRF_ENABLED", False)
    for name, target in (("rita", "/totp/verify"), ("RITA", "/totp/verify"), ("rita@example.com", "/"), ("ronja", "/totp/setup")):
        response = client.post("/", data={"username": name, "password": "x", "auth_mode": "radius"})
        assert location_path(response) == target, name
    assert [row[0] for row in execute_rows("SELECT name FROM user WHERE name LIKE 'r%' OR name LIKE 'R%' ORDER BY name")
            if row[0].lower().startswith(("rita", "ronja"))] == ["rita", "ronja"]


LDAP_ADMINS = "CN=NetPAC Admins,OU=Groups,DC=example,DC=com"


def ldap_directory():
    return ldap_fake.Directory({
        "CN=Rittersporn,OU=Users,DC=example,DC=com": ("besterbardederwelt", "rittersporn", [LDAP_ADMINS]),
        "CN=Yennefer,OU=Users,DC=example,DC=com": ("keinemachtnilfgard", "yennefer", []),
        "CN=Admin,OU=Users,DC=example,DC=com": ("admin-pw", "admin", [LDAP_ADMINS]),
    })


LDAP_FORM = {"server_url": "ldaps://dc01.example.com", "base_dn": "DC=example,DC=com", "bind_dn": ldap_fake.SERVICE_DN,
             "bind_password": ldap_fake.SERVICE_PASSWORD, "admin_group": LDAP_ADMINS, "verify_cert": "on", "timeout": "5"}


def test_ldap_settings_are_saved_and_tested(client, monkeypatch):
    directory = ldap_directory()
    monkeypatch.setattr(ldap_login, "ldap3_module", lambda: ldap_fake.make_module(directory))
    try:
        assert b'value="ldap"' not in netpac.app.test_client().get("/").data
        post(client, "/settings/ldap", LDAP_FORM)
        row = execute_rows("SELECT server_url, encrypted_bind_password, user_filter FROM ldap")[0]
        assert row[0] == "ldaps://dc01.example.com" and row[1] and ldap_fake.SERVICE_PASSWORD not in row[1]
        assert "{username}" in row[2]
        assert b'value="ldap"' in netpac.app.test_client().get("/").data
        assert "LDAP / Active Directory" in log_in(client, "admin").get("/settings?tab=ldap").data.decode()

        # the saved password stays when the field is left empty
        post(client, "/settings/ldap", {**LDAP_FORM, "bind_password": ""})
        assert execute_rows("SELECT encrypted_bind_password FROM ldap")[0][0] == row[1]
        response = post(client, "/settings/ldap/test", {**LDAP_FORM, "bind_password": "", "test_username": "rittersporn",
                                                        "test_password": "besterbardederwelt"})
        assert response.json["success"] and "role: Admin" in response.json["message"]
        response = post(client, "/settings/ldap/test", {**LDAP_FORM, "test_username": "rittersporn", "test_password": "wrong"})
        assert not response.json["success"]

        post(client, "/settings/ldap", {**LDAP_FORM, "server_url": "http://dc01.example.com"})
        assert execute_rows("SELECT server_url FROM ldap")[0][0] == "ldaps://dc01.example.com"
    finally:
        post(client, "/settings/ldap/delete")
    assert execute_rows("SELECT COUNT(*) FROM ldap")[0][0] == 0


def test_ldap_login_creates_the_account_with_the_role_of_its_groups(client, monkeypatch):
    directory = ldap_directory()
    monkeypatch.setattr(ldap_login, "ldap3_module", lambda: ldap_fake.make_module(directory))
    post(client, "/settings/ldap", LDAP_FORM)
    monkeypatch.setitem(netpac.app.config, "WTF_CSRF_ENABLED", False)
    browser = netpac.app.test_client()

    def login_as(name, password):
        with browser.session_transaction() as session:
            session.clear()
        return location_path(browser.post("/", data={"username": name, "password": password, "auth_mode": "ldap"}))

    try:
        assert login_as("rittersporn", "besterbardederwelt") == "/totp/setup"
        assert login_as("yennefer", "keinemachtnilfgard") == "/totp/setup"
        assert list(execute_rows("SELECT name, method, role FROM user WHERE name IN ('rittersporn', 'yennefer') ORDER BY name")) == \
            [("rittersporn", "ldap", "admin"), ("yennefer", "ldap", "viewer")]

        # wrong password, an empty password and the name of a local account don't get in
        assert login_as("rittersporn", "wrong") == "/"
        assert login_as("rittersporn", "") == "/"
        assert login_as("*", "besterbardederwelt") == "/"
        assert "sAMAccountName=\\2a)" in directory.filters[-1], "the name is escaped in the filter"
        assert login_as("admin", "admin-pw") == "/"
        assert execute_rows("SELECT method FROM user WHERE name = 'admin'")[0][0] != "ldap"

        # the role follows the groups on the next login
        directory.users["CN=Rittersporn,OU=Users,DC=example,DC=com"] = ("besterbardederwelt", "rittersporn", [])
        assert login_as("RITTERSPORN", "besterbardederwelt") == "/totp/setup"
        assert execute_rows("SELECT role FROM user WHERE name = 'rittersporn'")[0][0] == "viewer"

        # with a login group, users outside of it are refused
        post(client, "/settings/ldap", {**LDAP_FORM, "bind_password": "", "login_group": LDAP_ADMINS})
        # post() switches the CSRF check on again afterwards
        monkeypatch.setitem(netpac.app.config, "WTF_CSRF_ENABLED", False)
        assert login_as("yennefer", "keinemachtnilfgard") == "/"
    finally:
        post(client, "/settings/ldap/delete")
        execute("DELETE FROM user WHERE name IN ('rittersporn', 'yennefer')")


@pytest.fixture
def repos_root(tmp_path, monkeypatch):
    root = tmp_path / "repos"
    root.mkdir()
    monkeypatch.setattr(paths, "REPOS_ROOT", str(root))
    yield root
    execute("DELETE FROM git_repos")
    execute("DELETE FROM history_jobs WHERE job_type = 'git'")


GIT_FORM = {"repo_url": "https://git.example.com/net/Ansible-Roles.git", "branch": "main", "auto_sync_minutes": "15"}


def test_git_repositories_are_added_and_synced_as_jobs(client, repos_root):
    assert "Add repository" in log_in(client, "admin").get("/settings?tab=git").data.decode()
    assert "git-" in client.get("/settings/git/new").data.decode()

    response = post(client, "/settings/git/new", {**GIT_FORM, "name": ""})
    assert response.status_code == 302
    assert list(execute_rows("SELECT name, auto_sync_minutes FROM git_repos")) == [("ansible-roles", 15)]
    first_job = execute_rows("SELECT job_id, script_name FROM history_jobs WHERE job_type = 'git'")
    assert [row[1] for row in first_job] == ["Git sync: ansible-roles"]

    # names are checked: taken, invalid or a folder that exists
    for name in ("ansible-roles", "Bad_Name", "-x"):
        post(client, "/settings/git/new", {**GIT_FORM, "name": name})
    (repos_root / "git-taken").mkdir()
    post(client, "/settings/git/new", {**GIT_FORM, "name": "taken"})
    post(client, "/settings/git/new", {**GIT_FORM, "name": "team-b", "auto_sync_minutes": "7"})
    assert [row[0] for row in execute_rows("SELECT name FROM git_repos ORDER BY name")] == ["ansible-roles"]

    post(client, "/settings/git/new", {**GIT_FORM, "name": "team-b", "branch": "dev"})
    page = log_in(client, "admin").get("/settings?tab=git").data.decode()
    assert "ansible-roles" in page and "team-b" in page and "git-team-b/" in page

    # Sync on the code page: one job per repository, the waiting one is reused
    response = post(client, "/scripts/sync")
    assert location_path(response) == "/history"
    assert sorted(row[0] for row in execute_rows("SELECT script_name FROM history_jobs WHERE job_type = 'git'")) == \
        ["Git sync: ansible-roles", "Git sync: team-b"]

    response = post(client, "/settings/git/team-b/sync")
    job_path = location_path(response)
    assert job_path.startswith("/history/")
    page = log_in(client, "admin").get(job_path).data.decode()
    assert "Git Sync Output" in page and "Started by hand" in page

    # Edit keeps the name; the interval is checked
    post(client, "/settings/git/team-b/edit", {**GIT_FORM, "branch": "release", "auto_sync_minutes": "7"})
    post(client, "/settings/git/team-b/edit", {**GIT_FORM, "branch": "release", "auto_sync_minutes": "60", "name": "other"})
    assert list(execute_rows("SELECT name, branch, auto_sync_minutes FROM git_repos WHERE name = 'team-b'")) == \
        [("team-b", "release", 60)]


def test_git_repository_delete_waits_for_its_sync_and_removes_the_folder(client, repos_root):
    post(client, "/settings/git/new", {**GIT_FORM, "name": "roles"})
    (repos_root / "git-roles").mkdir()
    (repos_root / "git-roles" / "play.yml").write_text("")
    execute("INSERT INTO playbook_templates (name, playbook_path) VALUES ('repo-use', 'git-roles/play.yml')")
    try:
        assert 'data-templates="1"' in log_in(client, "admin").get("/settings?tab=git").data.decode()
        post(client, "/settings/git/roles/delete")
        assert execute_rows("SELECT name FROM git_repos")
        execute("UPDATE history_jobs SET status = 'completed' WHERE job_type = 'git'")
        post(client, "/settings/git/roles/delete")
        assert not execute_rows("SELECT name FROM git_repos")
        assert not (repos_root / "git-roles").exists()
    finally:
        execute("DELETE FROM playbook_templates WHERE name = 'repo-use'")


def test_ldap_check_locks_users_the_directory_no_longer_allows(client, monkeypatch):
    directory = ldap_directory()
    monkeypatch.setattr(ldap_login, "ldap3_module", lambda: ldap_fake.make_module(directory))
    post(client, "/settings/ldap", {**LDAP_FORM, "lock_disabled_users": "on"})
    execute("INSERT INTO user (name, method, role) VALUES ('rittersporn', 'ldap', 'operator'), ('yennefer', 'ldap', 'viewer')")
    yennefer = "CN=Yennefer,OU=Users,DC=example,DC=com"
    session_client = netpac.app.test_client()

    def locked():
        return dict(execute_rows("SELECT name, locked_reason FROM user WHERE name IN ('rittersporn', 'yennefer')"))

    try:
        assert log_in(session_client, "yennefer").get("/dashboard").status_code == 200
        assert check_ldap_users()["locked"] == [] and locked() == {"rittersporn": None, "yennefer": None}

        # disabled in AD: locked, the open session ends
        directory.users[yennefer] = ("keinemachtnilfgard", "yennefer", [], 514)
        assert check_ldap_users()["locked"] == ["yennefer"]
        assert locked()["yennefer"] == "LDAP: disabled in the directory"
        assert location_path(session_client.get("/dashboard")) == "/"
        assert 'title="LDAP: disabled in the directory">Locked</span>' in log_in(client, "admin").get("/settings?tab=users").data.decode()

        # an outage or a search that finds nobody changes nothing
        monkeypatch.setattr(ldap_login, "ldap3_module", lambda: ldap_fake.make_module(ldap_fake.Directory({})))
        result = check_ldap_users()
        assert "Not a single LDAP user" in result["error"] and locked()["rittersporn"] is None
        post(client, "/settings/ldap", {**LDAP_FORM, "bind_password": "wrong", "lock_disabled_users": "on"})
        assert check_ldap_users()["error"] and locked()["rittersporn"] is None
        post(client, "/settings/ldap", {**LDAP_FORM, "lock_disabled_users": "on"})
        monkeypatch.setattr(ldap_login, "ldap3_module", lambda: ldap_fake.make_module(directory))

        # removed from AD, then back: locked, then unlocked again
        del directory.users[yennefer]
        assert check_ldap_users()["locked"] == ["yennefer"] and locked()["yennefer"] == "LDAP: no longer in the directory"
        directory.users[yennefer] = ("keinemachtnilfgard", "yennefer", [])
        assert check_ldap_users()["unlocked"] == ["yennefer"] and locked()["yennefer"] is None

        # switching the check off lifts its locks
        directory.users[yennefer] = ("keinemachtnilfgard", "yennefer", [], 514)
        assert location_path(post(client, "/settings/ldap/check")) == "/settings"
        assert locked()["yennefer"]
        post(client, "/settings/ldap", {**LDAP_FORM, "bind_password": ""})
        assert locked()["yennefer"] is None and check_ldap_users() is None
    finally:
        post(client, "/settings/ldap/delete")
        execute("DELETE FROM user WHERE name IN ('rittersporn', 'yennefer')")


@pytest.mark.parametrize("path, name", [("/venv/update_all", "Update Python packages"),
                                        ("/ansible_collections/update_all", "Update Ansible collections")])
def test_update_all_runs_as_a_job_with_progress(client, path, name):
    try:
        job_path = location_path(post(client, path))
        assert job_path.startswith("/history/") and location_path(post(client, path)) == job_path
        job_id = int(job_path.rsplit("/", 1)[1])
        assert list(execute_rows("SELECT script_name, job_type, status FROM history_jobs WHERE job_id = %s", (job_id,))) == \
            [(name, "system", "planned")]
        page = log_in(client, "admin").get(job_path).data.decode()
        assert "Update Output" in page and 'id="jobProgressBar"' in page
    finally:
        execute("DELETE FROM history_jobs WHERE job_type = 'system'")


def test_code_page_shows_where_you_are(preview):
    folder = SCRIPTS_DIR + "/navtest/inner"
    os.makedirs(folder, exist_ok=True)
    try:
        page = log_in(preview, "admin").get("/scripts?path=navtest/inner").data.decode()
        assert 'class="code-up folder-link"' in page and 'href="/scripts?path=navtest"' in page
        assert '<span class="code-crumb-current" aria-current="page">inner</span>' in page
        assert "Parent folder" not in page and '<h3 class="card-title">' not in page
    finally:
        os.rmdir(folder)
        os.rmdir(SCRIPTS_DIR + "/navtest")


def test_graph_names_differ_for_similar_paths():
    names = {graph_file_name(path) for path in ("a/b.yml", "a_b.yml", "a/b.yaml", "git/a/b.yml")}
    assert len(names) == 4
    assert all(name.startswith(("a_b-", "git_a_b-")) for name in names)


def test_playbook_graph_is_drawn(client):
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        response = log_in(client, "admin").post("/playbook_graph/site.yml")
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True
    name = graph_file_name("site.yml")
    assert response.status_code == 302 and location_path(response) == f"/playbook_graph/view/{name}"
    assert client.get(f"/playbook_graph/view/{name}").status_code == 200
    svg = client.get(f"/playbook_graph/raw/{name}.svg")
    assert svg.status_code == 200 and b"<svg" in svg.data and b"Ping" in svg.data


@pytest.mark.parametrize("referrer, target", [
    ("http://localhost/playbooks/", "/playbooks/"),
    ("http://localhost/scripts", "/scripts"),
    (None, "/scripts"),
])
def test_git_sync_returns_to_the_page_it_was_started_on(client, referrer, target):
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        response = log_in(client, "admin").post("/scripts/sync", headers={"Referer": referrer} if referrer else {})
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True
    assert response.status_code == 302 and location_path(response) == target


@pytest.mark.parametrize("referrer, target", [
    ("http://localhost/hosts/{group}?view=all", "/hosts/{group}?view=all"),
    ("https://evil.example/hosts", "/hosts"),
    ("http://localhost//evil.example/", "/hosts"),
    ("http://localhost/no/such/page", "/hosts"),
])
def test_back_link_only_leads_to_netpac_pages(client, data, referrer, target):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT host_id FROM hosts WHERE hostname = 'r1'")
            host_id = cur.fetchone()[0]
    finally:
        conn.close()
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        response = log_in(client, "admin").post(f"/hosts/toggle/{host_id}", headers={"Referer": referrer.format(**data)})
        client.post(f"/hosts/toggle/{host_id}")
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True
    location = response.headers["Location"]
    assert urllib.parse.urlparse(location).netloc in ("", "localhost")
    assert location.split("localhost")[-1] == target.format(**data)


class FakeNetBox(http.server.BaseHTTPRequestHandler):
    """Answers like NetBox with the devices in DEVICES; checks the API token."""

    DEVICES = []

    def do_GET(self):
        if self.headers.get("Authorization") != "Token netbox-test-token":
            self.send_response(403)
            self.end_headers()
            return
        devices = FakeNetBox.DEVICES if self.path.startswith("/api/dcim/devices/") else []
        body = json.dumps({"count": len(devices), "results": devices}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def netbox_url():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeNetBox)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    execute("""
        INSERT INTO netbox_settings (id, url, encrypted_token, verify_tls, include_devices, include_vms, filter_status)
        VALUES (1, %s, %s, 1, 1, 0, 'active')
        ON DUPLICATE KEY UPDATE url = VALUES(url), encrypted_token = VALUES(encrypted_token)
    """, (url, encryption.encrypt("netbox-test-token")))
    yield url
    server.shutdown()


def netbox_device(device_id, name):
    return {"id": device_id, "name": name, "description": f"{name} from NetBox", "status": {"value": "active"},
            "site": {"name": "Berlin"}, "role": {"name": "Core"}, "platform": {"name": "IOS", "slug": "cisco-ios"},
            "primary_ip": {"address": f"10.9.0.{device_id}/24"}}


def execute_rows(sql, params=None):
    """Runs a query in the NetPAC database and returns all rows."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()
    finally:
        conn.close()


def post(client, path, form=None):
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        return log_in(client, "admin").post(path, data=form or {})
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True


def host_row(hostname):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT type, description, host_vars, netbox_missing FROM hosts WHERE hostname = %s", (hostname,))
            return cur.fetchone()
    finally:
        conn.close()


def test_netbox_sync(client, netbox_url):
    FakeNetBox.DEVICES = [netbox_device(1, "nb-sw01"), netbox_device(2, "nb-sw02"), netbox_device(3, "r1")]
    response = post(client, "/hosts/netbox_sync")
    assert response.status_code == 302

    assert host_row("nb-sw01") == ("netbox", "nb-sw01 from NetBox", None, 0)
    assert host_row("r1")[0] == "netpac"  # a NetPAC host with the same name is not taken over

    page = client.get("/hosts").data
    assert b"source-netbox" in page and b"source-netpac" in page and b"Sync NetBox" in page

    # Variables are set on the host page (YAML)
    post(client, "/host/nb-sw01/vars", {"host_vars": "ansible_port: 2222\nvlans:\n  - 10\n  - 20\n"})
    assert host_row("nb-sw01")[2] == "ansible_port: 2222\nvlans:\n  - 10\n  - 20"

    # Invalid YAML is not saved, the text stays in the editor
    response = post(client, "/host/nb-sw01/vars", {"host_vars": "vlans: [10, 20\n"})
    assert response.status_code == 200 and b"vlans: [10, 20" in response.data
    assert host_row("nb-sw01")[2] == "ansible_port: 2222\nvlans:\n  - 10\n  - 20"

    # Name and description stay as NetBox has them; the edit dialog doesn't touch the variables
    post(client, "/update_host", {"OriginalHostname": "nb-sw01", "Hostname": "renamed", "Description": "changed"})
    assert host_row("nb-sw01") == ("netbox", "nb-sw01 from NetBox", "ansible_port: 2222\nvlans:\n  - 10\n  - 20", 0)

    page = client.get("/host/nb-sw01")
    assert page.status_code == 200 and b"Effective variables" in page.data and b"10.9.0.1" in page.data

    # NetBox hosts can't be deleted while they are in NetBox
    post(client, "/hosts/delete", {"hostname": "nb-sw01"})
    assert host_row("nb-sw01") is not None

    # Variables from NetBox and the host's own variables reach the inventory
    conn = get_db()
    try:
        with conn.cursor() as cur:
            inventory = load_inventory_vars(cur, ["nb-sw01"])
    finally:
        conn.close()
    assert inventory == {"nb-sw01": {"ansible_host": "10.9.0.1", "ansible_port": 2222, "vlans": [10, 20]}}

    # A device that disappears from NetBox is marked, skipped by jobs and can then be deleted
    FakeNetBox.DEVICES = [netbox_device(1, "nb-sw01")]
    post(client, "/hosts/netbox_sync")
    assert host_row("nb-sw02")[3] == 1
    conn = get_db()
    try:
        with conn.cursor() as cur:
            with pytest.raises(ValueError):
                resolve_job_hosts(cur, "nb-sw02", "ansible")
    finally:
        conn.close()
    post(client, "/hosts/delete", {"hostname": "nb-sw02"})
    assert host_row("nb-sw02") is None


def test_netbox_settings_are_open_to_operators(client, netbox_url):
    execute("INSERT IGNORE INTO user (name, password, method, role) VALUES ('olaf', NULL, 'local', 'operator')")
    response = log_in(client, "olaf").get("/settings?tab=netbox")
    assert response.status_code == 200 and b'id="tabNetbox"' in response.data
    assert b'id="tabRadius"' not in response.data



def test_changed_netbox_url_removes_the_saved_token(client, netbox_url):
    response = post(client, "/settings/netbox", {"url": "https://other.example", "include_devices": "on",
                                                 "filter_status": "active"})
    assert response.status_code == 302
    rows = execute_rows("SELECT url, encrypted_token FROM netbox_settings WHERE id = 1")
    assert rows == (("https://other.example", None),)


def test_disconnect_netbox(client, netbox_url):
    def hosts():
        return dict((row[0], row[1:]) for row in execute_rows(
            "SELECT hostname, type, host_vars, is_active, netbox_id, netbox_missing FROM hosts WHERE hostname LIKE 'nbx-%%'"))

    def import_hosts():
        for name, netbox_id, missing in (("nbx-1", "device:901", 0), ("nbx-2", "device:902", 1)):
            execute("INSERT INTO hosts (hostname, type, host_vars, netbox_id, netbox_data, netbox_missing) "
                    "VALUES (%s, 'netbox', 'port: 22', %s, %s, %s)",
                    (name, netbox_id, json.dumps({"primary_ip": "10.7.0.1", "platform_slug": "cisco-ios"}), missing))

    execute("INSERT INTO hosts (hostname, type) VALUES ('nbx-own', 'netpac')")
    execute("UPDATE netbox_settings SET platform_map = 'cisco-ios=cisco.ios.ios' WHERE id = 1")
    import_hosts()
    assert "Disconnect NetBox" in log_in(client, "admin").get("/settings?tab=netbox").data.decode()
    post(client, "/settings/netbox/disconnect", {"hosts": "other"})
    assert hosts()["nbx-1"][0] == "netbox"

    post(client, "/settings/netbox/disconnect", {"hosts": "keep"})
    kept = hosts()
    assert kept["nbx-1"] == ("netpac", "ansible_host: 10.7.0.1\nansible_network_os: cisco.ios.ios\nport: 22", 1, None, 0)
    # Jobs skipped this one before, so it must not become a target now
    assert kept["nbx-2"][0] == "netpac" and kept["nbx-2"][2] == 0
    assert execute_rows("SELECT url, encrypted_token FROM netbox_settings WHERE id = 1")[0] == (None, None)

    execute("DELETE FROM hosts WHERE hostname IN ('nbx-1', 'nbx-2')")
    import_hosts()
    post(client, "/settings/netbox/disconnect", {"hosts": "delete"})
    assert set(hosts()) == {"nbx-own"}
    execute("DELETE FROM hosts WHERE hostname = 'nbx-own'")


def test_history_retention_is_saved_and_used(client):
    response = post(client, "/settings/retention", {"history_retention_days": "30"})
    assert response.status_code == 302
    assert get_history_retention_days() == 30
    assert b'value="30"' in log_in(client, "admin").get("/settings?tab=logs").data

    post(client, "/settings/retention", {"history_retention_days": "3"})
    assert get_history_retention_days() == 30

    post(client, "/settings/retention", {"history_retention_days": "0"})
    assert get_history_retention_days() == 0
    assert cleanup_job_history() == 0
    execute("DELETE FROM app_settings WHERE name = 'history_retention_days'")


class FakeSecretClient:
    """Stands in for Vault: returns the reference as value and remembers it was closed."""

    closed = False

    def fetch(self, reference):
        return f"value-of-{reference}"

    def close(self):
        FakeSecretClient.closed = True


def test_external_secret_is_read_when_a_job_starts(client, monkeypatch):
    response = post(client, "/settings/secret_backends", {
        "name": "Vault test", "backend_type": "vault", "url": "https://vault.example:8200", "verify_tls": "on",
        "vault_mount": "secret", "auth_method": "approle", "role_id": "role-1", "credential": "secret-1"})
    assert response.status_code == 302
    backend_id, encrypted = execute_rows("SELECT backend_id, encrypted_credential FROM secret_backends WHERE name = 'Vault test'")[0]
    assert encrypted and "secret-1" not in encrypted

    response = post(client, "/secrets/create", {"name": "vault-core", "secret_type": "password", "username": "admin",
                                                "source": "vault", "backend_id": str(backend_id),
                                                "reference": "/network/core#password"})
    assert response.status_code == 302
    rows = execute_rows("SELECT source, backend_id, reference, encrypted_password FROM secrets WHERE name = 'vault-core'")
    assert rows == (("vault", backend_id, "network/core#password", None),)

    secret_id = execute_rows("SELECT id FROM secrets WHERE name = 'vault-core'")[0][0]
    assert b"Vault: Vault test" in log_in(client, "admin").get("/secrets").data
    assert b'value="network/core#password"' in log_in(client, "admin").get(f"/secrets/edit/{secret_id}").data
    assert b"Vault test" in log_in(client, "admin").get("/settings?tab=backends").data

    monkeypatch.setattr(job_secrets, "make_client", lambda backend, credential: FakeSecretClient())
    env, temp_files = {}, []
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job_secrets.prepare_job_secrets(cur, ["vault-core"], env, temp_files, job_id=None)
    finally:
        conn.close()
    assert env["SECRET_1_USERNAME"] == "admin" and env["SECRET_1_PASSWORD"] == "value-of-network/core#password"
    assert FakeSecretClient.closed

    post(client, f"/settings/secret_backends/delete/{backend_id}")
    assert execute_rows("SELECT COUNT(*) FROM secret_backends WHERE backend_id = %s", (backend_id,))[0][0] == 1

    response = post(client, f"/secrets/edit/{secret_id}", {"name": "vault-core", "secret_type": "password",
                                                           "username": "admin", "source": "local", "password": ""})
    assert execute_rows("SELECT source FROM secrets WHERE id = %s", (secret_id,))[0][0] == "vault"
    post(client, f"/secrets/edit/{secret_id}", {"name": "vault-core", "secret_type": "password", "username": "admin",
                                                "source": "local", "password": "local-pw"})
    source, reference, encrypted_pw = execute_rows("SELECT source, reference, encrypted_password FROM secrets WHERE id = %s", (secret_id,))[0]
    assert source == "local" and reference is None and encryption.decrypt(encrypted_pw) == "local-pw"

    post(client, f"/secrets/delete/{secret_id}")
    post(client, f"/settings/secret_backends/delete/{backend_id}")
    assert execute_rows("SELECT COUNT(*) FROM secret_backends WHERE backend_id = %s", (backend_id,))[0][0] == 0


def metrics_text(client, token):
    metrics_view._metrics_cache["text"] = None
    return client.get("/metrics", headers={"Authorization": f"Bearer {token}"} if token else {})


def jobs_total(text, job_type, status):
    match = re.search(rf'^netpac_jobs_total{{status="{status}",type="{job_type}"}} (\d+)$', text, re.MULTILINE)
    return int(match.group(1))


def test_metrics_endpoint_and_counters_survive_the_cleanup(client):
    post(client, "/settings/metrics", {})
    assert client.get("/metrics").status_code == 404

    post(client, "/settings/metrics", {"metrics_enabled": "on"})
    post(client, "/settings/metrics/token")
    with log_in(client, "admin").session_transaction() as session:
        assert "new_metrics_token" in session
    page = log_in(client, "admin").get("/settings?tab=metrics").data.decode()
    token = re.search(r"(npmet-[A-Za-z0-9_-]+)", page).group(1)

    assert metrics_text(client, None).status_code == 401
    assert metrics_text(client, "npmet-wrong").status_code == 401
    response = metrics_text(client, token)
    assert response.status_code == 200 and response.mimetype == "text/plain"
    text = response.data.decode()
    assert f'netpac_build_info{{version="{APP_VERSION}"}} 1' in text
    assert "netpac_database_up 1" in text and 'netpac_service_up{service="executor"}' in text

    execute("""INSERT INTO history_jobs (script_name, user_id, status, output, started_at, finished_at, duration, job_type)
               VALUES ('old.yml', 'admin', 'failed', '', NOW() - INTERVAL 400 DAY, NOW() - INTERVAL 400 DAY, 7, 'ansible')""")
    before = jobs_total(metrics_text(client, token).data.decode(), "ansible", "failed")
    set_app_setting("history_retention_days", 30)
    try:
        assert cleanup_job_history() >= 1
    finally:
        execute("DELETE FROM app_settings WHERE name = 'history_retention_days'")
    assert execute_rows("SELECT COUNT(*) FROM history_jobs WHERE script_name = 'old.yml'")[0][0] == 0
    assert jobs_total(metrics_text(client, token).data.decode(), "ansible", "failed") == before

    for kind in ("dashboard", "alerts"):
        assert log_in(client, "admin").get(f"/settings/metrics/download/{kind}").status_code == 200

    # After a reload the token is hidden but still valid, until it is deleted
    page = log_in(client, "admin").get("/settings?tab=metrics").data.decode()
    assert token not in page and "Token saved" in page and "Delete token" in page
    post(client, "/settings/metrics/token/delete")
    assert metrics_text(client, token).status_code == 401
    page = log_in(client, "admin").get("/settings?tab=metrics").data.decode()
    assert "No token yet" in page and "Delete token" not in page
    post(client, "/settings/metrics", {})


def test_scheduler_start_removes_inactive_stored_schedules_without_reading_them():
    # Older versions stored schedules with a reference to netpac.trigger_schedule_job; the scheduler service
    # no longer loads netpac.py, so it must drop such entries by id instead of unpickling them
    execute("INSERT INTO apscheduler_jobs (id, next_run_time, job_state) VALUES ('stale-test', NULL, %s)",
            (b"not a pickled job",))
    load_jobs_from_db()
    assert execute_rows("SELECT COUNT(*) FROM apscheduler_jobs WHERE id = 'stale-test'")[0][0] == 0


def test_scheduler_start_catches_up_a_run_missed_during_the_restart():
    minute = time.time() // 60 * 60
    ids = {}
    for name, missed_at in (("just missed", minute), ("too old", minute - 3600)):
        ids[name] = str(execute("INSERT INTO schedule_jobs (script_name, user_id, target, variables, is_active, "
                                "schedule_expression, job_type) VALUES ('late.py', 'admin', '', '{}', 1, '* * * * *', 'python')"))
        execute("INSERT INTO apscheduler_jobs (id, next_run_time, job_state) VALUES (%s, %s, %s)", (ids[name], missed_at, b"old"))
    try:
        load_jobs_from_db()
        times = dict(execute_rows("SELECT id, next_run_time FROM apscheduler_jobs"))
        assert times[ids["just missed"]] == minute
        assert times[ids["too old"]] > minute
    finally:
        for job_id in ids.values():
            execute("DELETE FROM apscheduler_jobs WHERE id = %s", (job_id,))
        execute("DELETE FROM schedule_jobs WHERE script_name = 'late.py'")


def test_workflow_from_the_editor_to_the_run(client, data):
    template_id = execute_rows("SELECT template_id FROM playbook_templates WHERE name = 'Hello'")[0][0]
    graph = {"name": "Nightly <b>", "description": "", "edges": [{"from": "n1", "to": "n2", "on": "failure"}],
             "nodes": [{"key": key, "name": f"Step {key}", "template_id": template_id, "run_if": "any", "x": 0, "y": 0}
                       for key in ("n1", "n2")]}
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        answer = log_in(client, "admin").post("/workflows/create", json=graph).get_json()
        assert answer["success"], answer
        workflow_id = answer["workflow_id"]
        page = client.get(f"/workflows/{workflow_id}").data.decode()
        assert "Nightly &lt;b&gt;" in page and "Nightly <b>" not in page
        assert client.post(f"/workflows/{workflow_id}/save", json={**graph, "name": "Nightly"}).get_json()["success"]
        refused = client.post(f"/workflows/{workflow_id}/save", json={**graph, "nodes": []})
        assert refused.status_code == 400 and "no steps" in refused.get_json()["message"]

        # Viewers see everything but change nothing
        log_in(client, "vera")
        page = client.get(f"/workflows/{workflow_id}").data.decode()
        assert "editable: false" in page and 'id="wfSave"' not in page
        assert client.post(f"/workflows/{workflow_id}/save", json=graph).status_code == 403

        log_in(client, "admin")
        run_path = location_path(client.post(f"/workflows/{workflow_id}/launch"))
        assert re.fullmatch(r"/workflows/runs/\d+", run_path)
        advance_workflows()
        status = client.get(f"{run_path}/status").get_json()
        assert status["status"] == "running"
        assert {key: node["status"] for key, node in status["nodes"].items()} == {"n1": "queued", "n2": "waiting"}
        assert "Nightly" in client.get(run_path).data.decode()
        # The job page leads back to the run, the template page warns before deleting
        assert run_path in client.get(f"/history/{status['nodes']['n1']['job_id']}").data.decode()
        assert '["Nightly"]' in client.get("/playbook_templates?mode=python").data.decode()

        client.post(f"{run_path}/cancel")
        assert client.get(f"{run_path}/status").get_json()["status"] == "cancelled"
        client.post(f"/workflows/{workflow_id}/delete")
        assert client.get(f"/workflows/{workflow_id}").status_code == 404
        # The run stays visible after its workflow is deleted
        assert client.get(run_path).status_code == 200 and run_path in client.get("/workflows").data.decode()
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True


def test_workflow_schedule(client, data):
    template_id = execute_rows("SELECT template_id FROM playbook_templates WHERE name = 'Hello'")[0][0]
    nodes = {"n1": {"name": "Hello", "template_id": template_id, "run_if": "any", "x": 0, "y": 0}}
    workflow_id, error = save_workflow(None, "Every night", "", nodes, [], "admin")
    assert error is None
    runs = "SELECT run_id FROM workflow_runs WHERE workflow_id = %s ORDER BY run_id"

    form = {"job_type": "workflow", "schedule_type": "custom", "schedule": "0 3 * * *"}
    post(client, "/schedule/add", {**form, "workflow_id": "999999"})
    assert not execute_rows("SELECT job_id FROM schedule_jobs WHERE workflow_id = 999999")
    post(client, "/schedule/add", {**form, "workflow_id": workflow_id})
    schedule_id = execute_rows("SELECT job_id FROM schedule_jobs WHERE workflow_id = %s", (workflow_id,))[0][0]
    post(client, f"/schedule/edit/{schedule_id}", {**form, "workflow_id": workflow_id, "schedule": "0 4 * * *"})
    assert "Every night" in log_in(client, "admin").get("/schedule").data.decode()
    assert "0 4 * * *" in client.get("/workflows").data.decode()

    # The second run is skipped until the first one has ended
    for _ in range(2):
        trigger_schedule_job(schedule_id, f"workflow #{workflow_id}", "admin", "", "{}", "{}", False, "workflow")
    assert len(execute_rows(runs, (workflow_id,))) == 1
    cancel_workflow_run(execute_rows(runs, (workflow_id,))[0][0])
    trigger_schedule_job(schedule_id, f"workflow #{workflow_id}", "admin", "", "{}", "{}", False, "workflow")
    assert len(execute_rows(runs, (workflow_id,))) == 2
    cancel_workflow_run(execute_rows(runs, (workflow_id,))[1][0])

    post(client, f"/workflows/{workflow_id}/delete")
    assert not execute_rows("SELECT job_id FROM schedule_jobs WHERE job_id = %s", (schedule_id,))


def test_notification_rule_for_workflows(client):
    rule = {"name": "Workflows", "channel": "email", "target": "ops@example.com", "on_failed": "1"}
    post(client, "/settings/notifications/rules", rule)
    assert not execute_rows("SELECT rule_id FROM notification_rules WHERE name = 'Workflows'")
    post(client, "/settings/notifications/rules", {**rule, "type_workflow": "1", "on_approval": "1"})
    rule_id, job_type, workflows, on_approval = execute_rows(
        "SELECT rule_id, job_type, workflows, on_approval FROM notification_rules WHERE name = 'Workflows'")[0]
    assert (job_type, workflows, on_approval) == ("none", 1, 1)
    post(client, f"/settings/notifications/rules/edit/{rule_id}", {**rule, "type_python": "1", "on_approval": "1"})
    assert execute_rows("SELECT job_type, workflows, on_approval FROM notification_rules WHERE rule_id = %s",
                        (rule_id,))[0] == ("python", 0, 0)
    execute("DELETE FROM notification_rules WHERE rule_id = %s", (rule_id,))


def test_approval_in_the_web_interface(client, data):
    template_id = execute_rows("SELECT template_id FROM playbook_templates WHERE name = 'Hello'")[0][0]
    place = {"run_if": "any", "x": 0, "y": 0}
    nodes = {"ask": {"name": "Go?", "kind": "approval", "template_id": None, "instructions": "Check </script> first", **place},
             "run": {"name": "Hello", "template_id": template_id, **place}}
    workflow_id, error = save_workflow(None, "With approval", "", nodes, [{"from": "ask", "to": "run", "on": "success"}], "admin")
    assert error is None
    run_id, error = start_workflow(workflow_id, "admin")
    assert error is None
    advance_workflows()

    path = f"/workflows/runs/{run_id}"
    decide = f"{path}/steps/ask/decide"
    page = log_in(client, "vera").get(path).data.decode()
    assert "CAN_DECIDE = false" in page and "Check </script>" not in page
    assert "waiting for approval" in client.get("/workflows").data.decode()
    step = "SELECT status FROM workflow_run_nodes WHERE run_id = %s AND node_key = 'ask'"
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        client.post(decide, data={"decision": "approve"})
        assert execute_rows(step, (run_id,))[0][0] == "approval"
        assert log_in(client, "admin").post(decide, data={"decision": "maybe"}).status_code == 400
        client.post(decide, data={"decision": "approve", "comment": "ok"})
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True
    assert execute_rows(step, (run_id,))[0][0] == "completed"
    assert client.get(f"{path}/status").get_json()["nodes"]["ask"]["message"] == "Approved by admin: ok"
    cancel_workflow_run(run_id)


def test_logout_ends_a_copied_session(client):
    log_in(client, "admin")
    with client.session_transaction() as session:
        session["sid"] = "copied-session"
        copy = dict(session)
    assert client.get("/dashboard").status_code == 200
    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        assert client.post("/logout").status_code == 302
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True

    other = netpac.app.test_client()
    with other.session_transaction() as session:
        session.update(copy)
    assert location_path(other.get("/dashboard")) == "/"

    # Another session of the same user goes on
    with other.session_transaction() as session:
        session.clear()
        session.update({**copy, "sid": "other-session"})
    assert other.get("/dashboard").status_code == 200


def test_git_token_is_only_kept_for_its_server(client, repos_root):
    query = "SELECT token_encrypted, repo_url FROM git_repos WHERE name = 'a'"
    post(client, "/settings/git/new", {**GIT_FORM, "repo_url": "https://git.example.com/a.git", "name": "a",
                                       "access_token": "token"})
    stored = execute_rows(query)[0][0]
    assert stored
    post(client, "/settings/git/a/edit", {**GIT_FORM, "repo_url": "https://git.example.com/b.git"})
    assert execute_rows(query)[0] == (stored, "https://git.example.com/b.git")
    post(client, "/settings/git/a/edit", {**GIT_FORM, "repo_url": "https://user:pw@git.example.com/a.git"})
    assert execute_rows(query)[0][1] == "https://git.example.com/b.git"
    post(client, "/settings/git/a/edit", {**GIT_FORM, "repo_url": "https://other.example.com/a.git"})
    assert execute_rows(query)[0][0] is None


def test_notification_credentials_are_only_kept_for_their_server(client):
    form = {"smtp_host": "mail.example.com", "smtp_port": "587", "smtp_security": "starttls",
            "matrix_homeserver": "https://matrix.example.com"}
    query = "SELECT smtp_encrypted_password IS NOT NULL, matrix_encrypted_token IS NOT NULL FROM notification_settings"
    post(client, "/settings/notifications", {**form, "smtp_password": "pw", "matrix_token": "token"})
    post(client, "/settings/notifications", form)
    assert execute_rows(query)[0] == (1, 1)
    post(client, "/settings/notifications", {**form, "smtp_host": "other.example.com"})
    assert execute_rows(query)[0] == (0, 1)
    post(client, "/settings/notifications", {**form, "matrix_homeserver": "https://other.example.com"})
    assert execute_rows(query)[0] == (0, 0)
    execute("DELETE FROM notification_settings")


def test_restore_attempts_are_limited(client):
    limiter.enabled = True
    try:
        answers = [post(client, "/settings/backup/restore", {"confirm_password": "wrong"}).status_code for _ in range(6)]
    finally:
        limiter.enabled = False
        limiter.reset()
    assert 429 not in answers[:5] and answers[5] == 429


def test_new_design_is_the_default_and_the_old_one_has_an_address(client):
    fresh = netpac.app.test_client()
    log_in(fresh, "vera")
    assert b"design-new.css" in fresh.get("/dashboard").data, "without the cookie the new design is shown"
    assert location_path(client.get("/design/old")) == "/", "only for logged-in users"
    log_in(client, "vera")
    assert b"design-new.css" not in client.get("/dashboard").data
    client.get("/design/new", base_url="https://localhost")
    assert b"design-new.css" in client.get("/dashboard", base_url="https://localhost").data
    client.get("/design/old", base_url="https://localhost")
    assert b"design-new.css" not in client.get("/dashboard", base_url="https://localhost").data
    assert client.get("/design/other").status_code == 404


@pytest.fixture
def preview(client):
    """A client with the new design."""

    client.set_cookie("netpac_design", "new")
    return client


@pytest.mark.parametrize("username", ["admin", "vera"])
@pytest.mark.parametrize("path", PAGES)
def test_new_design_opens_every_page(preview, username, path):
    assert_opens(log_in(preview, username).get(path), path)


def test_new_design_dashboard(preview):
    page = log_in(preview, "vera").get("/dashboard").data.decode()
    assert "Latest jobs" in page and "hello.py" in page and "site.yml" in page
    assert 'id="modePython"' not in page


def test_new_design_shows_schedules_and_approvals(preview):
    schedule_id = execute("INSERT INTO schedule_jobs (script_name, user_id, target, variables, is_active, schedule_expression, "
                          "job_type) VALUES ('soon.py', 'admin', 'r1', '{}', 1, '0 3 * * *', 'python')")
    execute("INSERT INTO apscheduler_jobs (id, next_run_time, job_state) VALUES (%s, %s, %s)",
            (str(schedule_id), time.time() + 7260, b"x"))
    try:
        page = log_in(preview, "admin").get("/dashboard").data.decode()
        assert "soon.py" in page and "in 2 h" in page
    finally:
        execute("DELETE FROM apscheduler_jobs WHERE id = %s", (str(schedule_id),))
        execute("DELETE FROM schedule_jobs WHERE job_id = %s", (schedule_id,))


def test_new_design_history_shows_both_types(preview):
    log_in(preview, "admin")
    page = preview.get("/history").data.decode()
    assert "hello.py" in page and "site.yml" in page
    page = preview.get("/history?mode=python").data.decode()
    assert "hello.py" in page and "site.yml" not in page

    def headings(mode):
        """Returns the texts above the list, they stay the same for every filter."""

        page = preview.get(f"/history?mode={mode}").data.decode()
        return re.findall(r"<th>.*?</th>|<h[13].*?</h[13]>|<p class=.page-subtitle.*?</p>", page)

    assert headings("all") == headings("python") == headings("ansible")


def settings_menu(page):
    """Returns the pages in the settings menu of the new design."""

    return re.findall(r'class="settings-nav-link[^>]*>([^<]+)<', page)


def test_new_design_settings_menu(preview):
    execute("INSERT INTO user (name, password, method, role) VALUES ('oskar', NULL, 'local', 'operator')")
    try:
        menus = {name: settings_menu(log_in(preview, name).get("/settings").data.decode()) for name in ("vera", "oskar", "admin")}
        assert menus["vera"] == ["My account"]
        assert menus["oskar"] == ["My account", "API tokens", "NetBox", "Inventory"]
        assert len(menus["admin"]) == 15 and "Audit" in menus["admin"] and "LDAP / AD" in menus["admin"]
        assert "Inventory" in menus["admin"]
        page = log_in(preview, "oskar").get("/settings?tab=users").data.decode()
        assert "Users and roles" not in page and "Change Password" in page, "operators get their account instead"
    finally:
        execute("DELETE FROM user WHERE name = 'oskar'")


def test_new_design_settings_pages(preview):
    log_in(preview, "admin")
    titles = {"user": "Change Password", "users": "Users and roles", "tokens": "Tokens are deleted when"}
    for tab, title in titles.items():
        page = preview.get(f"/settings?tab={tab}").data.decode()
        assert [key for key, text in titles.items() if text in page] == [tab], title


@pytest.mark.parametrize("tab", ["users", "tokens"])
def test_old_design_shows_users_and_tokens_in_one_tab(client, tab):
    page = log_in(client, "admin").get(f"/settings?tab={tab}").data.decode()
    assert "Users and roles" in page and "Tokens are deleted when" in page and "Change Password" in page
    assert settings_menu(page) == []
    assert '<div id="tabUser" style="">' in page, "the tab is open"


def preview_post(preview, path, form, username="admin"):
    """Posts a form in the new design without the CSRF token."""

    netpac.app.config["WTF_CSRF_ENABLED"] = False
    try:
        return log_in(preview, username).post(path, data=form)
    finally:
        netpac.app.config["WTF_CSRF_ENABLED"] = True


def host_groups_of(hostname):
    """Returns the group names of a host."""

    return {row[0] for row in execute_rows("""
        SELECT g.name FROM host_groups g JOIN host_group_membership m ON m.group_id = g.group_id
        JOIN hosts h ON h.host_id = m.host_id WHERE h.hostname = %s""", (hostname,))}


def test_new_design_host_page_saves_everything(preview, data):
    form = {"hostname": "edge-1", "description": "Edge router", "is_active": "on", "group_ids": [str(data["group"])],
            "host_vars": "ansible_port: 2222"}
    response = preview_post(preview, "/hosts/new", form)
    assert response.status_code == 302
    try:
        assert host_row("edge-1") == ("netpac", "Edge router", "ansible_port: 2222", 0)
        assert host_groups_of("edge-1") == {"core"}
        page = preview.get("/host/edge-1").data.decode()
        assert 'id="hostForm"' in page and "ntp_server" in page, "the form and the variables of the group"

        # one form: rename, deactivate, leave the groups, change the variables
        response = preview_post(preview, "/host/edge-1", {"hostname": "edge-2", "description": "", "host_vars": "x: 1"})
        assert location_path(response) == "/host/edge-2"
        assert host_row("edge-2") == ("netpac", "", "x: 1", 0) and host_groups_of("edge-2") == set()
        assert execute_rows("SELECT is_active FROM hosts WHERE hostname = 'edge-2'")[0][0] == 0

        # an error keeps everything that was entered and saves nothing
        response = preview_post(preview, "/host/edge-2", {"hostname": "edge-3", "host_vars": "vlans: [10"})
        assert response.status_code == 200 and b"vlans: [10" in response.data and b'value="edge-3"' in response.data
        assert host_row("edge-3") is None and host_row("edge-2")[2] == "x: 1"
        response = preview_post(preview, "/host/edge-2", {"hostname": "r1"})
        assert b"already exists" in response.data and host_row("edge-2") is not None
        response = preview_post(preview, "/hosts/new", {"hostname": "bad name"})
        assert response.status_code == 200 and host_row("bad name") is None
    finally:
        execute("DELETE FROM hosts WHERE hostname LIKE 'edge-%%'")


def test_new_design_host_page_for_viewers(preview):
    page = log_in(preview, "vera").get("/host/r1").data.decode()
    assert 'id="hostForm"' not in page and "Effective variables" in page
    assert preview_post(preview, "/host/r1", {"hostname": "taken-over"}, "vera").status_code == 302
    assert host_row("taken-over") is None and host_row("r1") is not None
    assert "Edit host" not in page


def test_new_design_lists_python_and_ansible_templates_together(preview, data):
    page = log_in(preview, "admin").get("/playbook_templates").data.decode()
    assert "Ping core" in page and "Hello" in page
    assert "kind-python" in page and "kind-ansible" in page
    form = preview.get("/playbook_templates/new").data.decode()
    assert 'data-kind="python" data-value="hello.py"' in form and 'data-kind="ansible" data-value="site.yml"' in form

    # a Python template made in the new design keeps its type
    response = preview_post(preview, "/playbook_templates/create", {"name": "New one", "job_type": "python",
                                                                     "playbook_path": "hello.py", "target": ""})
    assert response.status_code == 302
    try:
        assert execute_rows("SELECT job_type FROM playbook_templates WHERE name = 'New one'")[0][0] == "python"
    finally:
        execute("DELETE FROM playbook_templates WHERE name = 'New one'")


def test_new_design_lists_scripts_and_playbooks_together(preview):
    page = log_in(preview, "vera").get("/scripts").data.decode()
    assert "<h1 class=\"page-title\">Code</h1>" in page
    assert 'href="/scripts/hello.py"' in page and 'href="/playbooks/site.yml"' in page
    assert location_path(preview.get("/playbooks/")) == "/scripts"
    assert preview.get("/playbooks/site.yml").status_code == 200


def test_old_design_keeps_scripts_playbooks_and_templates_apart(client, data):
    page = log_in(client, "admin").get("/scripts").data.decode()
    assert "<h1 class=\"page-title\">Scripts</h1>" in page and "site.yml" not in page
    assert client.get("/playbooks/").status_code == 200
    page = client.get("/playbook_templates?mode=python").data.decode()
    assert "Hello" in page and "Ping core" not in page


def test_new_design_shows_guides_and_docs_on_the_help_page(preview):
    page = log_in(preview, "vera").get("/help").data.decode()
    assert "Script directory" in page and 'href="/help/api"' in page and 'href="/help"' in page
    page = preview.get("/help/install-docker").data.decode()
    assert "Installation with Docker" in page
    assert 'href="/help/install-setup#1-prepare-the-server"' in page, "links between the docs stay in the help"
    assert 'id="1-prepare-the-server"' in preview.get("/help/install-setup").data.decode()
    assert preview.get("/help/../README").status_code == 404
    assert preview.get("/help/README").status_code == 404
    assert "Script directory" not in preview.get("/dashboard").data.decode()
    preview.set_cookie("netpac_design", "old")
    assert location_path(preview.get("/help")) == "/dashboard"
    page = preview.get("/dashboard").data.decode()
    assert 'href="/help"' not in page and "Script directory" in page and "<h1>Python scripts</h1>" not in page


def test_new_design_code_page_shows_folders_of_both(preview):
    Path(SCRIPTS_DIR, "shared").mkdir(exist_ok=True)
    Path(PLAYBOOKS_DIR, "shared").mkdir(exist_ok=True)
    Path(SCRIPTS_DIR, "shared", "tool.py").write_text("print(1)\n")
    Path(PLAYBOOKS_DIR, "shared", "play.yml").write_text("- hosts: all\n  tasks: []\n")
    try:
        page = log_in(preview, "vera").get("/scripts").data.decode()
        assert page.count('href="/scripts?path=shared"') == 1, "a folder in both is listed once"
        page = preview.get("/scripts?path=shared").data.decode()
        assert 'href="/scripts/shared/tool.py"' in page and 'href="/playbooks/shared/play.yml"' in page
        assert location_path(preview.get("/scripts/shared")) == "/scripts"
        assert location_path(preview.get("/playbooks/shared")) == "/scripts"
        assert preview.get("/scripts?path=missing").status_code == 404
        assert preview.get("/scripts?path=../etc").status_code == 403
    finally:
        for path in (Path(SCRIPTS_DIR, "shared", "tool.py"), Path(PLAYBOOKS_DIR, "shared", "play.yml")):
            path.unlink()
        Path(SCRIPTS_DIR, "shared").rmdir()
        Path(PLAYBOOKS_DIR, "shared").rmdir()


def test_new_design_host_names_are_no_links_for_editors(preview):
    assert 'class="host-link"' not in log_in(preview, "admin").get("/hosts").data.decode()
    assert 'href="/host/r1" class="action-button' in preview.get("/hosts").data.decode(), "the pencil opens the host"
    assert 'class="host-link"' in log_in(preview, "vera").get("/hosts").data.decode(), "viewers have no pencil"
    # the preview fixture is the same client; without the cookie it shows the old design
    preview.set_cookie("netpac_design", "old")
    assert 'class="host-link"' in log_in(preview, "admin").get("/hosts").data.decode(), "the old design keeps the link"


def test_group_delete_dialog_names_hosts_and_jobs_that_target_the_group(client, data):
    page = log_in(client, "admin").get("/groups").data.decode()
    call = re.search(r'confirmDelete\(\d+, "core", (\d+), (.*?)\)\'', page)
    assert call, "the delete button passes host count and targets"
    usage = json.loads(call.group(2))
    assert int(call.group(1)) >= 1
    assert "Ping core" in usage["templates"] and "Hello" not in usage["templates"]
    assert any("0 3 * * *" in schedule for schedule in usage["schedules"])
    assert "deleteUsageWarning" in page and "deleteHostWarning" in page


def test_hosts_and_groups_never_share_a_name(client, data):
    response = post(client, "/groups", {"name": "r1"})
    assert location_path(response) == "/groups" and not execute_rows("SELECT 1 FROM host_groups WHERE name = 'r1'")
    response = post(client, "/hosts", {"Hostname": "CORE", "Description": ""})
    assert host_row("CORE") is None, "a group is named core"
    execute("INSERT INTO hosts (hostname, type) VALUES ('clash-1', 'netpac')")
    try:
        post(client, "/update_host", {"OriginalHostname": "clash-1", "Hostname": "core", "Description": ""})
        assert host_row("clash-1") is not None
    finally:
        execute("DELETE FROM hosts WHERE hostname = 'clash-1'")


def test_renaming_a_host_renames_it_in_targets(preview, data):
    execute("INSERT INTO hosts (hostname, type) VALUES ('ren-1', 'netpac')")
    execute("INSERT INTO playbook_templates (name, playbook_path, job_type, target) VALUES ('Rename me', 'site.yml', 'ansible', 'ren-1,core')")
    execute("""INSERT INTO schedule_jobs (script_name, user_id, target, variables, is_active, schedule_expression, job_type)
               VALUES ('hello.py', 'admin', 'Ren-1', '{}', 0, '0 4 * * *', 'python')""")
    try:
        page = log_in(preview, "admin").get("/host/ren-1").data.decode()
        assert "Used by" in page and "Rename me" in page and "0 4 * * *" in page
        assert "Ping core" not in page, "ren-1 is in no group, so the template of core does not run on it"
        hosts_page = preview.get("/hosts").data.decode()
        assert '"Rename me"' in hosts_page, "the delete dialog names the template"

        response = preview_post(preview, "/host/ren-1", {"hostname": "ren-2", "host_vars": ""})
        assert location_path(response) == "/host/ren-2"
        assert execute_rows("SELECT target FROM playbook_templates WHERE name = 'Rename me'")[0][0] == "ren-2,core"
        assert execute_rows("SELECT target FROM schedule_jobs WHERE schedule_expression = '0 4 * * *'")[0][0] == "ren-2"
    finally:
        execute("DELETE FROM schedule_jobs WHERE schedule_expression = '0 4 * * *'")
        execute("DELETE FROM playbook_templates WHERE name = 'Rename me'")
        execute("DELETE FROM hosts WHERE hostname LIKE 'ren-%%'")


def test_new_design_edits_templates_on_their_own_page(preview, data):
    page = log_in(preview, "admin").get("/playbook_templates").data.decode()
    assert 'href="/playbook_templates/new"' in page and "openEditModal" not in page
    template_id = execute_rows("SELECT template_id FROM playbook_templates WHERE name = 'Ping core'")[0][0]
    page = preview.get(f"/playbook_templates/edit/{template_id}").data.decode()
    assert 'value="Ping core"' in page and 'value="site.yml"' in page and "vlan=10" in page
    assert preview.get("/playbook_templates/edit/999999").status_code == 404

    # an error shows the page again with what was entered
    response = preview_post(preview, "/playbook_templates/create",
                            {"name": "Half done", "job_type": "ansible", "playbook_path": "", "target": "core"})
    assert response.status_code == 200 and b'value="Half done"' in response.data
    assert not execute_rows("SELECT 1 FROM playbook_templates WHERE name = 'Half done'")

    preview.set_cookie("netpac_design", "old")
    assert location_path(preview.get("/playbook_templates/new")) == "/playbook_templates"


def test_new_design_edits_schedules_on_their_own_page(preview, data):
    page = log_in(preview, "admin").get("/schedule").data.decode()
    assert 'href="/schedule/new"' in page
    cron_id = execute_rows("SELECT job_id FROM schedule_jobs WHERE schedule_expression = '0 3 * * *'")[0][0]
    assert f'href="/schedule/edit/{cron_id}"' in page
    page = preview.get(f"/schedule/edit/{cron_id}").data.decode()
    assert "schedule-page-form" in page and "openScheduleModal({" in page and '"site.yml"' in page
    assert "openScheduleModal(null)" in preview.get("/schedule/new").data.decode()
    assert preview.get("/schedule/edit/999999").status_code == 404

    # an error goes back to the page
    response = preview_post(preview, "/schedule/add", {"job_type": "python", "script_name": "hello.py", "schedule_type": "nope"})
    assert location_path(response) == "/schedule/new"

    preview.set_cookie("netpac_design", "old")
    assert location_path(preview.get("/schedule/new")) == "/schedule"


def test_new_design_edits_a_group_with_its_hosts(preview, data):
    page = log_in(preview, "admin").get(f"/group/{data['group']}").data.decode()
    assert "ntp_server=10.0.0.1" in page and "Used by" in page and "Ping core" in page
    r1 = execute_rows("SELECT host_id FROM hosts WHERE hostname = 'r1'")[0][0]
    assert f'value="{r1}" class="checkbox" checked' in page

    response = preview_post(preview, "/groups/new", {"name": "edge_new", "ansible_vars": "a=1", "host_ids": [str(r1)]})
    assert location_path(response) == "/groups"
    try:
        group_id = execute_rows("SELECT group_id FROM host_groups WHERE name = 'edge_new'")[0][0]
        assert "edge_new" in host_groups_of("r1")
        response = preview_post(preview, f"/group/{group_id}", {"ansible_vars": "a=2\nb=3", "host_ids": []})
        assert location_path(response) == f"/group/{group_id}"
        assert execute_rows("SELECT ansible_vars FROM host_groups WHERE group_id = %s", (group_id,))[0][0] == "a=2\nb=3"
        assert "edge_new" not in host_groups_of("r1")

        response = preview_post(preview, "/groups/new", {"name": "r1", "ansible_vars": "x=1"})
        assert response.status_code == 200 and b"name of a host" in response.data and b"x=1" in response.data
    finally:
        execute("DELETE FROM host_groups WHERE name = 'edge_new'")

    page = log_in(preview, "vera").get(f"/group/{data['group']}")
    assert location_path(page) == f"/hosts/{data['group']}", "viewers see the hosts of the group"


def test_inventory_import_shows_a_preview_and_then_imports(client):
    ini = (b"[ios]\nimp-sw[1:2] ansible_host=10.0.0.1\n[ios:vars]\nansible_network_os=cisco.ios\n"
           b"[core:children]\nios\n")
    execute("INSERT INTO hosts (hostname, type, host_vars) VALUES ('imp-sw1', 'netpac', 'keep: 1\n')")
    try:
        assert "Download inventory" in log_in(client, "admin").get("/settings/inventory").data.decode()
        page = post(client, "/settings/inventory", {"inventory": (io.BytesIO(ini), "hosts.ini"), "action": "preview"}).data.decode()
        assert "Preview" in page and "imp-sw2" in page and "Import now" in page
        assert not execute_rows("SELECT hostname FROM hosts WHERE hostname = 'imp-sw2'")

        data = re.search(r'name="data" value="([^"]+)"', page).group(1)
        page = post(client, "/settings/inventory", {"filename": "hosts.ini", "data": data, "action": "import",
                                              "update_existing": "on"}).data.decode()
        assert "Imported" in page
        assert [row[0] for row in execute_rows("SELECT hostname FROM hosts WHERE hostname LIKE 'imp-sw%%' ORDER BY 1")] == \
            ["imp-sw1", "imp-sw2"]
        assert execute_rows("SELECT host_vars FROM hosts WHERE hostname = 'imp-sw1'")[0][0] == \
            "keep: 1\nansible_host: 10.0.0.1\n"
        assert execute_rows("SELECT ansible_vars FROM host_groups WHERE name = 'ios'")[0][0] == "ansible_network_os=cisco.ios"
        assert sorted(execute_rows("""
            SELECT g.name, h.hostname FROM host_group_membership m JOIN hosts h ON h.host_id = m.host_id
            JOIN host_groups g ON g.group_id = m.group_id WHERE h.hostname LIKE 'imp-sw%%'""")) == \
            [("core", "imp-sw1"), ("core", "imp-sw2"), ("ios", "imp-sw1"), ("ios", "imp-sw2")]

        # the export lists every host once with its variables and the groups with their hosts; the import reads it again
        response = client.get("/settings/inventory/export")
        assert response.status_code == 200 and "attachment" in response.headers["Content-Disposition"]
        exported = yaml.safe_load(response.data)
        assert exported["all"]["hosts"]["imp-sw1"] == {"keep": 1, "ansible_host": "10.0.0.1"}
        assert exported["all"]["children"]["ios"] == {"vars": {"ansible_network_os": "cisco.ios"},
                                                      "hosts": {"imp-sw1": None, "imp-sw2": None}}
        page = post(client, "/settings/inventory", {"inventory": (io.BytesIO(response.data), "netpac.yml"),
                                                    "action": "preview", "update_existing": "on"}).data.decode()
        assert "Preview" in page and "Can&#39;t be imported" not in page
        assert "hosts.export" in [row[0] for row in execute_rows("SELECT action FROM audit_log ORDER BY id DESC LIMIT 3")]
        assert log_in(client, "vera").get("/settings/inventory/export").status_code in (302, 403), "viewers can't export"
        log_in(client, "admin")

        # a host may not get the name of a group
        page = post(client, "/settings/inventory", {"inventory": (io.BytesIO(b"core\n"), "hosts.ini"), "action": "import"}).data.decode()
        assert "Can&#39;t be imported" in page or "Can't be imported" in page
        assert not execute_rows("SELECT hostname FROM hosts WHERE hostname = 'core'")
    finally:
        execute("DELETE FROM hosts WHERE hostname LIKE 'imp-sw%%'")
        execute("DELETE FROM host_groups WHERE name IN ('ios', 'core')")

