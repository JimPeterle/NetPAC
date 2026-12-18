"""Runs workflows against a real database (runs on GitHub Actions together with test_pages.py)."""

import json
import os
from pathlib import Path

import pytest

if os.environ.get("NETPAC_TEST_PAGES") != "1":
    pytest.skip("needs a database and config/secret.env (runs on GitHub Actions)", allow_module_level=True)

from netpacapp.core.config import SCRIPTS_DIR
from netpacapp.core.db import get_db, run_startup_migrations, set_app_setting
from netpacapp.services import notifications
from netpacapp.services.housekeeping import cleanup_job_history
from netpacapp.services.job_queue import decode_payload, encode_payload
from netpacapp.services.job_runner import execute_script_background
from netpacapp.services.retention import HISTORY_RETENTION_SETTING
from netpacapp.services.workflows import (advance_workflows, cancel_workflow_run, decide_approval, load_workflow,
                                          save_workflow, start_workflow)


def execute(sql, params=None):
    """Runs one statement and returns (rows, last id)."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall(), cur.lastrowid
    finally:
        conn.close()


@pytest.fixture(scope="module", autouse=True)
def migrated():
    run_startup_migrations()


@pytest.fixture
def template():
    """A script template without target."""

    _, template_id = execute("INSERT INTO playbook_templates (name, playbook_path, job_type, target) "
                             "VALUES ('wf step', 'wf_step.py', 'python', '')")
    yield template_id
    execute("DELETE FROM playbook_templates WHERE template_id = %s", (template_id,))


def node(template_id, name="step", run_if="any"):
    return {"name": name, "kind": "template", "template_id": template_id, "instructions": "", "timeout_hours": 0,
            "run_if": run_if, "x": 10, "y": 20}


def approval(hours=0):
    """An approval step."""

    return {"name": "Go?", "kind": "approval", "template_id": None, "instructions": "Check <it>", "timeout_hours": hours,
            "run_if": "any", "x": 10, "y": 20}


def edge(start, end, condition="success"):
    return {"from": start, "to": end, "on": condition}


def start(nodes, edges):
    """Saves and starts a workflow; returns (workflow id, run id)."""

    workflow_id, error = save_workflow(None, "wf", "", nodes, edges, "admin")
    assert error is None
    run_id, error = start_workflow(workflow_id, "admin")
    assert error is None
    advance_workflows()
    return workflow_id, run_id


def step_statuses(run_id):
    return dict(execute("SELECT node_key, status FROM workflow_run_nodes WHERE run_id = %s", (run_id,))[0])


def run_status(run_id):
    return execute("SELECT status FROM workflow_runs WHERE run_id = %s", (run_id,))[0][0][0]


def job_of(run_id, key):
    return execute("SELECT job_id FROM workflow_run_nodes WHERE run_id = %s AND node_key = %s", (run_id, key))[0][0][0]


def finish(run_id, key, status="completed"):
    """Ends the job of a step as if the executor had run it."""

    execute("UPDATE history_jobs SET status = %s, finished_at = NOW() WHERE job_id = %s", (status, job_of(run_id, key)))
    advance_workflows()


def test_save_and_load(template):
    nodes, edges = {"a": node(template), "b": node(template, "second", "all")}, [edge("a", "b", "always")]
    workflow_id, error = save_workflow(None, "saved", "text", nodes, edges, "admin")
    assert error is None
    nodes["c"] = node(template, "third")
    nodes["d"] = approval(24)
    assert save_workflow(workflow_id, "renamed", "", nodes, edges, "admin") == (workflow_id, None)
    conn = get_db()
    try:
        workflow = load_workflow(conn.cursor(), workflow_id)
    finally:
        conn.close()
    assert workflow == {"workflow_id": workflow_id, "name": "renamed", "description": "", "nodes": nodes, "edges": edges}


def test_invalid_workflows_are_refused(template):
    assert "loop" in save_workflow(None, "x", "", {"a": node(template)}, [edge("a", "a")], "admin")[1]
    assert "doesn't exist" in save_workflow(None, "x", "", {"a": node(999999)}, [], "admin")[1]
    assert save_workflow(999999, "x", "", {"a": node(template)}, [], "admin") == (None, "Workflow not found")
    assert start_workflow(999999, "admin") == (None, "Workflow not found")


def test_steps_run_one_after_the_other(template):
    _, run_id = start({"a": node(template), "b": node(template)}, [edge("a", "b")])
    assert step_statuses(run_id) == {"a": "running", "b": "waiting"}
    finish(run_id, "a")
    assert step_statuses(run_id) == {"a": "completed", "b": "running"}
    assert run_status(run_id) == "running"
    finish(run_id, "b")
    assert run_status(run_id) == "completed"


def test_failure_runs_the_rollback(template):
    _, run_id = start({"update": node(template), "check": node(template), "rollback": node(template)},
                      [edge("update", "check"), edge("update", "rollback", "failure")])
    finish(run_id, "update", "failed")
    assert step_statuses(run_id) == {"update": "failed", "check": "skipped", "rollback": "running"}
    finish(run_id, "rollback")
    assert run_status(run_id) == "completed"


def test_deleted_template(template):
    nodes, edges = {"a": node(template), "b": node(template)}, [edge("a", "b")]
    workflow_id, run_id = start(nodes, edges)
    execute("DELETE FROM playbook_templates WHERE template_id = %s", (template,))
    # The running workflow fails at the next step, a new run is refused
    finish(run_id, "a")
    assert step_statuses(run_id)["b"] == "failed" and run_status(run_id) == "failed"
    assert "was deleted" in start_workflow(workflow_id, "admin")[1]


def test_cancel(template):
    _, run_id = start({"a": node(template), "b": node(template)}, [edge("a", "b", "always")])
    assert cancel_workflow_run(run_id)
    advance_workflows()
    assert step_statuses(run_id) == {"a": "cancelled", "b": "cancelled"}
    assert run_status(run_id) == "cancelled"
    rows, _ = execute("SELECT status, run_payload FROM history_jobs WHERE job_id = %s", (job_of(run_id, "a"),))
    assert rows[0] == ("cancelled", None)
    assert not cancel_workflow_run(run_id)


def test_values_reach_the_next_step(template):
    # A required survey field without default value gets its value from the first step
    _, second = execute("INSERT INTO playbook_templates (name, playbook_path, job_type, target) "
                        "VALUES ('wf second', 'wf_second.yml', 'ansible', 'localhost')")
    execute("INSERT INTO template_fields (template_id, var_name, label, field_type, required) "
            "VALUES (%s, 'version', 'Version', 'text', 1)", (second,))
    script = Path(SCRIPTS_DIR) / "wf_step.py"
    script.write_text("import json, os\n"
                      "with open(os.environ['NETPAC_OUTPUT_FILE'], 'w') as f:\n"
                      "    json.dump({'version': '17.9', 'api_token': 'hidden'}, f)\n")
    try:
        _, run_id = start({"a": node(template), "b": node(second)}, [edge("a", "b")])
        execute_script_background(job_of(run_id, "a"), "wf_step.py", "", "{}", False, "", "", "", workflow_vars={})
        advance_workflows()
    finally:
        script.unlink()
    assert step_statuses(run_id) == {"a": "completed", "b": "running"}
    rows, _ = execute("SELECT variables, run_payload FROM history_jobs WHERE job_id = %s", (job_of(run_id, "b"),))
    variables = json.loads(rows[0][0])
    assert variables["workflow_vars"] == {"version": "17.9", "api_token": "********"}
    assert variables["workflow_run"] == run_id
    assert decode_payload(rows[0][1])["workflow_vars"] == {"version": "17.9", "api_token": "hidden"}
    cancel_workflow_run(run_id)
    execute("DELETE FROM playbook_templates WHERE template_id = %s", (second,))


def test_invalid_values_fail_the_step(template):
    script = Path(SCRIPTS_DIR) / "wf_step.py"
    script.write_text("import os\nopen(os.environ['NETPAC_OUTPUT_FILE'], 'w').write('no json')\n")
    try:
        _, run_id = start({"a": node(template)}, [])
        execute_script_background(job_of(run_id, "a"), "wf_step.py", "", "{}", False, "", "", "", workflow_vars={})
        advance_workflows()
    finally:
        script.unlink()
    assert run_status(run_id) == "failed"
    rows, _ = execute("SELECT output FROM history_jobs WHERE job_id = %s", (job_of(run_id, "a"),))
    assert "not valid JSON" in rows[0][0]


def test_old_runs_are_deleted(template):
    _, run_id = start({"a": node(template)}, [])
    finish(run_id, "a")
    _, active = start({"a": node(template)}, [])
    execute("UPDATE workflow_runs SET started_at = NOW() - INTERVAL 60 DAY, "
            "finished_at = IF(run_id = %s, NULL, NOW() - INTERVAL 60 DAY) WHERE run_id IN (%s, %s)", (active, run_id, active))
    rows, _ = execute("SELECT value FROM app_settings WHERE name = %s", (HISTORY_RETENTION_SETTING,))
    set_app_setting(HISTORY_RETENTION_SETTING, 30)
    try:
        cleanup_job_history()
    finally:
        set_app_setting(HISTORY_RETENTION_SETTING, rows[0][0] if rows else 180)
    assert execute("SELECT run_id FROM workflow_runs WHERE run_id IN (%s, %s)", (run_id, active))[0] == ((active,),)
    assert step_statuses(run_id) == {}
    cancel_workflow_run(active)


def notification_rule(name, workflows, job_type="all", **statuses):
    """Adds a rule; statuses: completed=1, failed=1, …"""

    flags = {status: statuses.get(status, 0) for status in ("completed", "failed", "timeout", "cancelled", "approval")}
    return execute("INSERT INTO notification_rules (name, channel, target, job_type, workflows, on_completed, on_failed, "
                   "on_timeout, on_cancelled, on_approval, is_active) "
                   "VALUES (%s, 'email', 'ops@example.com', %s, %s, %s, %s, %s, %s, %s, 1)",
                   (name, job_type, workflows, *flags.values()))[1]


@pytest.fixture
def sent(monkeypatch):
    """Collects (rule id, subject, text) instead of sending; messages are built in the same thread."""

    messages = []

    def send(cfg, channel, target, subject, body, html_body, txn_id):
        messages.append((int(txn_id.rsplit("-", 1)[1]), subject, body))

    monkeypatch.setattr(notifications, "send_notification", send)
    monkeypatch.setattr("netpacapp.services.workflows.notify_approval_needed", notifications._notify_approval_needed_worker)
    monkeypatch.setattr("netpacapp.services.workflows.notify_workflow_finished", notifications._notify_workflow_finished_worker)
    yield messages
    execute("DELETE FROM notification_rules")


def test_one_message_at_the_end_of_a_workflow(template, sent):
    everything = notification_rule("workflows", 1, completed=1)
    jobs_only = notification_rule("jobs", 0, completed=1)
    notification_rule("only failures", 1, "none", failed=1, timeout=1, cancelled=1)
    _, run_id = start({"a": node(template, "Backup"), "b": node(template, "Check")}, [edge("a", "b")])
    for key in ("a", "b"):
        finish(run_id, key)
        notifications._notify_job_finished_worker(job_of(run_id, key))
    assert [rule for rule, _, _ in sent].count(everything) == 1
    assert [rule for rule, _, _ in sent].count(jobs_only) == 2 and len(sent) == 3
    subject, body = next(message[1:] for message in sent if message[0] == everything)
    assert "completed" in subject and "workflow wf" in subject and f"#{run_id}" in subject
    assert body.index("Backup: completed") < body.index("Check: completed")
    # Only once per run
    notifications._notify_workflow_finished_worker(run_id)
    assert len(sent) == 3


def test_handled_failure_is_still_reported(template, sent):
    failures = notification_rule("failures", 1, failed=1)
    _, run_id = start({"a": node(template, "Update"), "b": node(template, "Rollback")}, [edge("a", "b", "failure")])
    finish(run_id, "a", "failed")
    assert sent == []
    finish(run_id, "b")
    assert run_status(run_id) == "completed"
    assert [message[0] for message in sent] == [failures]
    assert "completed with 1 failed step(s)" in sent[0][1] and "Update: failed" in sent[0][2]


def test_workflow_notify_statuses():
    statuses = notifications.workflow_notify_statuses
    assert statuses("completed", ["completed", "skipped"]) == ["completed"]
    assert statuses("completed", ["failed", "completed"]) == ["completed", "failed"]
    assert statuses("failed", ["timeout", "skipped"]) == ["failed", "timeout"]


APPROVAL_EDGES = [edge("ask", "update"), edge("ask", "stop", "failure")]


def ask(template, hours=0):
    """Starts a workflow that asks first; returns the run id."""

    run_id = start({"ask": approval(hours), "update": node(template), "stop": node(template)}, APPROVAL_EDGES)[1]
    assert step_statuses(run_id) == {"ask": "approval", "update": "waiting", "stop": "waiting"}
    assert run_status(run_id) == "running"
    return run_id


def message_of(run_id, key):
    return execute("SELECT message FROM workflow_run_nodes WHERE run_id = %s AND node_key = %s", (run_id, key))[0][0][0]


def test_approved_step_continues(template):
    run_id = ask(template)
    assert decide_approval(run_id, "update", True, "olga") is None
    assert decide_approval(run_id, "ask", True, "olga", "looks good") == "Go?"
    # Only the first decision counts
    assert decide_approval(run_id, "ask", False, "admin") is None
    advance_workflows()
    assert step_statuses(run_id) == {"ask": "completed", "update": "running", "stop": "skipped"}
    assert message_of(run_id, "ask") == "Approved by olga: looks good"
    finish(run_id, "update")
    assert run_status(run_id) == "completed"


def test_rejected_step_follows_the_failure_connection(template):
    run_id = ask(template)
    assert decide_approval(run_id, "ask", False, "olga") == "Go?"
    advance_workflows()
    assert step_statuses(run_id) == {"ask": "failed", "update": "skipped", "stop": "running"}
    assert message_of(run_id, "ask") == "Rejected by olga"


def test_rejection_without_connection_fails_the_run(template):
    run_id = start({"ask": approval(), "update": node(template)}, [edge("ask", "update")])[1]
    decide_approval(run_id, "ask", False, "olga")
    advance_workflows()
    assert run_status(run_id) == "failed" and step_statuses(run_id)["update"] == "skipped"


def test_approval_time_limit(template):
    run_id, unlimited = ask(template, hours=2), ask(template)
    for hours, expected in ((1, "approval"), (3, "timeout")):
        for waiting in (run_id, unlimited):
            execute(f"UPDATE workflow_run_nodes SET approval_since = NOW() - INTERVAL {hours} HOUR "
                    "WHERE run_id = %s AND node_key = 'ask'", (waiting,))
        advance_workflows()
        assert step_statuses(run_id)["ask"] == expected
    assert step_statuses(run_id)["stop"] == "running" and "2 hour" in message_of(run_id, "ask")
    assert decide_approval(run_id, "ask", True, "olga") is None
    assert step_statuses(unlimited)["ask"] == "approval"


def test_cancel_while_waiting_for_approval(template):
    run_id = ask(template)
    assert cancel_workflow_run(run_id)
    assert set(step_statuses(run_id).values()) == {"cancelled"}
    assert decide_approval(run_id, "ask", True, "olga") is None


def test_values_pass_through_an_approval(template):
    run_id = start({"a": node(template), "ask": approval(), "b": node(template)}, [edge("a", "ask"), edge("ask", "b")])[1]
    execute("UPDATE workflow_run_nodes SET outputs = %s WHERE run_id = %s AND node_key = 'a'",
            (encode_payload({"version": "17.9"}), run_id))
    finish(run_id, "a")
    decide_approval(run_id, "ask", True, "olga")
    advance_workflows()
    variables = execute("SELECT variables FROM history_jobs WHERE job_id = %s", (job_of(run_id, "b"),))[0][0][0]
    assert json.loads(variables)["workflow_vars"] == {"version": "17.9"}


def test_approval_notification(template, sent):
    wanted = notification_rule("approvals", 1, "none", approval=1)
    notification_rule("no workflows", 0, approval=1)
    notification_rule("failures", 1, failed=1)
    run_id = ask(template)
    advance_workflows()
    assert [message[0] for message in sent] == [wanted]
    assert "approval needed" in sent[0][1] and f"#{run_id}" in sent[0][1] and "Check <it>" in sent[0][2]
    cfg = {"base_url": "https://netpac.example.com/"}
    _, text, html = notifications.build_approval_notification(cfg, 7, "wf", "admin", "Go?", "Check <it>", 24)
    assert "https://netpac.example.com/workflows/runs/7" in text and "24 hour" in text
    assert "Check &lt;it&gt;" in html and "<it>" not in html
