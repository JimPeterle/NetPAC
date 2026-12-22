"""Uses the REST API against a real database (runs on GitHub Actions together with test_pages.py)."""

import os

import pytest

if os.environ.get("NETPAC_TEST_PAGES") != "1":
    pytest.skip("needs a database and config/secret.env (runs on GitHub Actions)", allow_module_level=True)

import netpac
from netpacapp.core.db import get_db
from netpacapp.services.workflows import advance_workflows, save_workflow
from netpacapp.web.api_rules import new_token
from netpacapp.web.extensions import limiter


def execute(sql, params=None):
    """Runs one statement in the NetPAC database and returns the affected rows."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()
    finally:
        conn.close()


def add_user(name, role):
    execute("INSERT IGNORE INTO user (name, password, method, role) VALUES (%s, NULL, 'local', %s)", (name, role))


def add_token(username, days_valid=30, allow_jobs=False):
    """Stores a token for a user and returns the Authorization header."""

    token, token_hash, prefix = new_token()
    execute("""INSERT INTO api_tokens (username, name, token_hash, prefix, allow_jobs, created_by, expires_at)
               VALUES (%s, 'test', %s, %s, %s, 'admin', NOW() + INTERVAL %s DAY)""",
            (username, token_hash, prefix, allow_jobs, days_valid))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def client():
    netpac.app.config.update(TESTING=True)
    limiter.enabled = False
    add_user("otto", "operator")
    add_user("vera_api", "viewer")
    add_user("boss", "admin")
    return netpac.app.test_client()


@pytest.fixture(scope="module")
def operator(client):
    return add_token("otto")


def test_without_token(client):
    response = client.get("/api/v1/hosts")
    assert response.status_code == 401 and "error" in response.get_json()


def test_unknown_token(client):
    assert client.get("/api/v1/hosts", headers={"Authorization": "Bearer nppat-doesnotexist"}).status_code == 401


def test_expired_token(client):
    add_user("olga", "operator")
    assert client.get("/api/v1/hosts", headers=add_token("olga", days_valid=-1)).status_code == 401


@pytest.mark.parametrize("username", ["vera_api", "admin"])
def test_viewer_and_local_admin_are_refused(client, username):
    assert client.get("/api/v1/hosts", headers=add_token(username)).status_code == 403


def test_admin_group_may_use_the_api(client):
    assert client.get("/api/v1/hosts", headers=add_token("boss")).status_code == 200


def test_downgraded_operator_loses_access(client):
    add_user("paul", "operator")
    headers = add_token("paul")
    assert client.get("/api/v1/hosts", headers=headers).status_code == 200
    execute("UPDATE user SET role = 'viewer' WHERE name = 'paul'")
    assert client.get("/api/v1/hosts", headers=headers).status_code == 403


def test_session_login_is_not_enough(client):
    # A browser session without a token must not reach the API
    with client.session_transaction() as session:
        session["_user_id"] = "otto"
    assert client.get("/api/v1/hosts").status_code == 401


def test_group_and_host_lifecycle(client, operator):
    response = client.post("/api/v1/groups", json={"name": "api_core", "ansible_vars": {"ntp_server": "10.0.0.1"}},
                           headers=operator)
    assert response.status_code == 201
    assert response.get_json()["ansible_vars"] == {"ntp_server": "10.0.0.1"}
    assert client.post("/api/v1/groups", json={"name": "api_core"}, headers=operator).status_code == 409

    response = client.post("/api/v1/hosts", json={"hostname": "api-r1", "description": "Router", "groups": ["api_core"]},
                           headers=operator)
    assert response.status_code == 201
    host = response.get_json()
    assert host["groups"] == ["api_core"] and host["is_active"] is True
    assert response.headers["Location"].endswith("/api/v1/hosts/api-r1")

    assert client.post("/api/v1/hosts", json={"hostname": "api-r1"}, headers=operator).status_code == 409
    assert client.post("/api/v1/hosts", json={"hostname": "api-r2", "groups": ["nope"]}, headers=operator).status_code == 400
    assert client.post("/api/v1/hosts", data="not json", headers=operator).status_code == 400

    assert [h["hostname"] for h in client.get("/api/v1/hosts?group=api_core", headers=operator).get_json()] == ["api-r1"]
    assert client.get("/api/v1/hosts?group=nope", headers=operator).status_code == 404
    assert client.get("/api/v1/groups/api_core", headers=operator).get_json()["hosts"] == ["api-r1"]

    response = client.patch("/api/v1/hosts/api-r1", json={"hostname": "api-r1b", "is_active": False, "groups": []},
                            headers=operator)
    assert response.status_code == 200
    updated = response.get_json()
    assert {k: updated[k] for k in ("hostname", "description", "is_active", "groups", "type")} == {
        "hostname": "api-r1b", "description": "Router", "is_active": False, "groups": [], "type": "netpac"}
    assert client.get("/api/v1/hosts/api-r1", headers=operator).status_code == 404

    response = client.patch("/api/v1/groups/api_core", json={"ansible_vars": {"a": "1"}}, headers=operator)
    assert response.get_json()["ansible_vars"] == {"a": "1"}
    assert client.patch("/api/v1/groups/api_core", json={"name": "x"}, headers=operator).status_code == 400

    assert client.delete("/api/v1/hosts/api-r1b", headers=operator).status_code == 204
    assert client.delete("/api/v1/hosts/api-r1b", headers=operator).status_code == 404
    assert client.delete("/api/v1/groups/api_core", headers=operator).status_code == 204
    assert client.get("/api/v1/groups/api_core", headers=operator).status_code == 404


def test_variables_that_could_run_commands_are_refused(client, operator, runner):
    bad = {"ansible_ssh_common_args": "-o ProxyCommand=id"}
    for token in (operator, runner):
        assert client.post("/api/v1/hosts", json={"hostname": "api-bad", "vars": bad}, headers=token).status_code == 400
        assert client.post("/api/v1/groups", json={"name": "api_bad", "ansible_vars": bad}, headers=token).status_code == 400
    execute("INSERT INTO hosts (hostname, type, host_vars) VALUES ('api-own', 'netpac', 'ansible_connection: local')")
    execute("INSERT INTO host_groups (name, ansible_vars) VALUES ('api_own', 'ansible_connection=local')")
    for path, field in (("/api/v1/hosts/api-own", "vars"), ("/api/v1/groups/api_own", "ansible_vars")):
        # stored by an operator: can be sent back, but nothing dangerous can be added
        assert client.patch(path, json={field: {"ansible_connection": "local", "a": "1"}}, headers=operator).status_code == 200
        assert client.patch(path, json={field: {**bad, "ansible_connection": "local"}}, headers=operator).status_code == 400
        assert client.delete(path, headers=operator).status_code == 204


def test_changes_are_in_the_audit_log(client, operator):
    client.post("/api/v1/groups", json={"name": "api_audit"}, headers=operator)
    rows = execute("SELECT username, details FROM audit_log WHERE action = 'group.create' AND target = 'api_audit'")
    assert rows and rows[-1][0] == "otto" and "API token" in rows[-1][1]


def test_no_other_endpoints(client, operator):
    for path in ("/api/v1/schedules", "/api/v1/secrets", "/api/v1/settings", "/api/v1/users"):
        response = client.get(path, headers=operator)
        assert response.status_code == 404 and response.is_json


def test_wrong_method_is_json(client, operator):
    response = client.put("/api/v1/hosts", json={}, headers=operator)
    assert response.status_code == 405 and response.is_json


def test_netbox_hosts_are_protected(client, operator):
    execute("""INSERT INTO hosts (hostname, type, description, netbox_id, netbox_data)
               VALUES ('api-nb1', 'netbox', 'from NetBox', 'device:900', '{"primary_ip": "10.8.0.1"}')""")
    host = client.get("/api/v1/hosts/api-nb1", headers=operator).get_json()
    assert host["type"] == "netbox" and host["netbox"]["primary_ip"] == "10.8.0.1" and host["netbox"]["missing"] is False

    assert client.patch("/api/v1/hosts/api-nb1", json={"hostname": "x"}, headers=operator).status_code == 409
    assert client.patch("/api/v1/hosts/api-nb1", json={"description": "x"}, headers=operator).status_code == 409
    variables = {"ansible_port": 2222, "vlans": [{"id": 10, "name": "mgmt"}]}
    response = client.patch("/api/v1/hosts/api-nb1", json={"vars": variables, "is_active": False}, headers=operator)
    assert response.status_code == 200 and response.get_json()["vars"] == variables

    assert client.delete("/api/v1/hosts/api-nb1", headers=operator).status_code == 409
    execute("UPDATE hosts SET netbox_missing = 1 WHERE hostname = 'api-nb1'")
    assert client.delete("/api/v1/hosts/api-nb1", headers=operator).status_code == 204


@pytest.fixture(scope="module")
def runner(client):
    """A token that may run jobs."""

    return add_token("otto", allow_jobs=True)


@pytest.fixture
def template():
    """A script template with a required survey field."""

    execute("INSERT INTO playbook_templates (name, playbook_path, job_type, target) VALUES ('api job', 'api_job.py', 'python', '')")
    template_id = execute("SELECT MAX(template_id) FROM playbook_templates")[0][0]
    execute("INSERT INTO template_fields (template_id, var_name, label, field_type, required) "
            "VALUES (%s, 'version', 'Version', 'text', 1)", (template_id,))
    yield template_id
    execute("DELETE FROM playbook_templates WHERE template_id = %s", (template_id,))


def test_jobs_need_a_token_with_this_right(client, operator, template):
    for method, path in (("get", "/templates"), ("get", "/workflows"), ("get", "/jobs/1"), ("get", "/jobs/1/output"),
                         ("get", "/workflow_runs/1"), ("post", f"/templates/{template}/launch"), ("post", "/jobs/1/cancel")):
        response = getattr(client, method)(f"/api/v1{path}", headers=operator)
        assert response.status_code == 403 and "May run jobs" in response.get_json()["error"], path


def test_launch_template(client, runner, template):
    found = client.get("/api/v1/templates?name=api job", headers=runner).get_json()
    assert [t["id"] for t in found] == [template] and found[0]["fields"][0]["name"] == "version"
    launch = f"/api/v1/templates/{template}/launch"
    assert "required" in client.post(launch, headers=runner).get_json()["error"]
    for wrong in ({"vars": {"other": 1}}, {"target": "all"}, {"vars": {"version": "1"}, "dry_run": True}, []):
        assert client.post(launch, json=wrong, headers=runner).status_code == 400, wrong
    assert client.post(launch, data="{broken", headers=runner).status_code == 400
    assert client.post("/api/v1/templates/999999/launch", json={}, headers=runner).status_code == 404

    response = client.post(launch, json={"vars": {"version": "17.9"}}, headers=runner)
    assert response.status_code == 202
    job = response.get_json()
    assert (job["status"], job["user"], job["template"], job["file"]) == ("queued", "otto", "api job", "api_job.py")
    path = f"/api/v1/jobs/{job['id']}"
    assert response.headers["Location"].endswith(path)
    assert "17.9" in execute("SELECT variables FROM history_jobs WHERE job_id = %s", (job["id"],))[0][0]
    rows = execute("SELECT username, details FROM audit_log WHERE action = 'template.launch' AND target = 'api job'")
    assert rows[-1][0] == "otto" and f"job #{job['id']}" in rows[-1][1]

    execute("UPDATE history_jobs SET status = 'running', output = 'line one' WHERE job_id = %s", (job["id"],))
    assert client.get(path, headers=runner).get_json()["status"] == "running"
    assert client.get(f"{path}/output?offset=5", headers=runner).get_json() == {
        "status": "running", "output": "one", "offset": 5, "next_offset": 8}
    assert client.post(f"{path}/cancel", headers=runner).get_json()["status"] == "cancelled"
    assert client.post(f"{path}/cancel", headers=runner).status_code == 409
    for missing in ("/api/v1/jobs/999999", "/api/v1/jobs/999999/output"):
        assert client.get(missing, headers=runner).status_code == 404
    assert client.post("/api/v1/jobs/999999/cancel", headers=runner).status_code == 404


def test_launch_workflow(client, runner, template):
    place = {"run_if": "any", "x": 0, "y": 0}
    nodes = {"ask": {"name": "Go?", "kind": "approval", "template_id": None, **place},
             "run": {"name": "Run", "template_id": template, **place}}
    workflow_id, error = save_workflow(None, "api flow", "", nodes, [{"from": "ask", "to": "run", "on": "success"}], "admin")
    assert error is None
    response = client.post(f"/api/v1/workflows/{workflow_id}/launch", headers=runner)
    assert response.status_code == 202 and response.get_json()["status"] == "running"
    path = f"/api/v1/workflow_runs/{response.get_json()['id']}"
    assert response.headers["Location"].endswith(path)
    advance_workflows()
    run = client.get(path, headers=runner).get_json()
    assert run["status"] == "waiting_for_approval" and run["user"] == "otto"
    assert {step["key"]: step["status"] for step in run["steps"]} == {"ask": "waiting_for_approval", "run": "waiting"}
    listed = client.get("/api/v1/workflows?name=API flow", headers=runner).get_json()
    assert listed[0]["id"] == workflow_id and listed[0]["last_run"] == {"id": run["id"], "status": "waiting_for_approval"}

    assert client.post(f"{path}/cancel", headers=runner).get_json()["status"] == "cancelled"
    assert client.post(f"{path}/cancel", headers=runner).status_code == 409
    assert client.post("/api/v1/workflows/999999/launch", headers=runner).status_code == 404
    assert client.get("/api/v1/workflow_runs/999999", headers=runner).status_code == 404

    # A first step with a required field but without a value can't run unattended
    workflow_id, _ = save_workflow(None, "api flow 2", "", {"run": nodes["run"]}, [], "admin")
    assert client.post(f"/api/v1/workflows/{workflow_id}/launch", headers=runner).status_code == 409


def test_api_keeps_host_and_group_names_apart_and_renames_targets(client, operator):
    execute("INSERT INTO host_groups (name) VALUES ('api_clash')")
    execute("INSERT INTO hosts (hostname, type) VALUES ('api-ren1', 'netpac')")
    execute("INSERT INTO playbook_templates (name, playbook_path, job_type, target) VALUES ('api rename', 'x.yml', 'ansible', 'api_clash,api-ren1')")
    try:
        assert client.post("/api/v1/hosts", json={"hostname": "api_clash"}, headers=operator).status_code == 409
        assert client.post("/api/v1/groups", json={"name": "api-ren1"}, headers=operator).status_code == 409
        assert client.patch("/api/v1/hosts/api-ren1", json={"hostname": "API_CLASH"}, headers=operator).status_code == 409

        assert client.patch("/api/v1/hosts/api-ren1", json={"hostname": "api-ren2"}, headers=operator).status_code == 200
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT target FROM playbook_templates WHERE name = 'api rename'")
        assert cur.fetchone()[0] == "api_clash,api-ren2", "the template follows the renamed host"
        cur.close()
        conn.close()
    finally:
        execute("DELETE FROM playbook_templates WHERE name = 'api rename'")
        execute("DELETE FROM hosts WHERE hostname LIKE 'api-ren%%'")
        execute("DELETE FROM host_groups WHERE name = 'api_clash'")
