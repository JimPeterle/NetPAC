"""Workflows: saving graphs, starting and cancelling runs, approvals, and the executor step that starts the next jobs."""

import json

import pymysql

from netpacapp.core.db import get_db
from netpacapp.core.logs import exec_logger, sanitize_log
from netpacapp.core.redaction import REDACTED_VALUE, SENSITIVE_VAR_RE
from netpacapp.services.job_queue import decode_payload, insert_job
from netpacapp.services.job_runner import JOB_CANCELLED_NOTE
from netpacapp.services.notifications import notify_approval_needed, notify_job_finished, notify_workflow_finished
from netpacapp.services.templates import build_template_job
from netpacapp.services.workflow_rules import FINAL_STATUSES, check_graph, collect_inputs, next_steps, run_result

MAX_COMMENT_LENGTH = 500


def save_workflow(workflow_id, name, description, nodes, edges, user_id):
    """Creates (workflow_id None) or replaces a workflow; returns (workflow id, error).

    nodes: {key: {"name", "template_id", "run_if", "x", "y"}}, edges: [{"from", "to", "on"}]. An approval step has
    "kind": "approval", "instructions" and "timeout_hours" (0: waits without limit) instead of a template.
    """

    if not name:
        return None, "Name is required"
    error = check_graph(nodes, edges)
    if error:
        return None, error

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("SELECT template_id FROM playbook_templates")
        templates = {row[0] for row in cur.fetchall()}
        for node in nodes.values():
            if node.get("kind") != "approval" and node["template_id"] not in templates:
                conn.rollback()
                return None, f"The template of step '{node['name']}' doesn't exist"
        if workflow_id is None:
            cur.execute("INSERT INTO workflows (name, description, created_by) VALUES (%s, %s, %s)",
                        (name, description, user_id))
            workflow_id = cur.lastrowid
        else:
            cur.execute("SELECT workflow_id FROM workflows WHERE workflow_id = %s FOR UPDATE", (workflow_id,))
            if not cur.fetchone():
                conn.rollback()
                return None, "Workflow not found"
            cur.execute("UPDATE workflows SET name = %s, description = %s, updated_at = NOW() WHERE workflow_id = %s",
                        (name, description, workflow_id))
            cur.execute("DELETE FROM workflow_nodes WHERE workflow_id = %s", (workflow_id,))
            cur.execute("DELETE FROM workflow_edges WHERE workflow_id = %s", (workflow_id,))
        for key, node in nodes.items():
            cur.execute("""
                INSERT INTO workflow_nodes
                    (workflow_id, node_key, name, kind, template_id, instructions, timeout_hours, run_if, pos_x, pos_y)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (workflow_id, key, node["name"], node.get("kind", "template"), node["template_id"],
                  node.get("instructions", ""), node.get("timeout_hours", 0), node["run_if"], node["x"], node["y"]))
        for edge in edges:
            cur.execute("INSERT INTO workflow_edges (workflow_id, from_key, to_key, run_on) VALUES (%s, %s, %s, %s)",
                        (workflow_id, edge["from"], edge["to"], edge["on"]))
        conn.commit()
        return workflow_id, None
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()


def load_workflow(cur, workflow_id):
    """Returns a workflow with its nodes and edges (same form as save_workflow), or None."""

    cur.execute("SELECT name, description FROM workflows WHERE workflow_id = %s", (workflow_id,))
    row = cur.fetchone()
    if not row:
        return None
    workflow = {"workflow_id": workflow_id, "name": row[0], "description": row[1] or ""}
    cur.execute("""
        SELECT node_key, name, kind, template_id, instructions, timeout_hours, run_if, pos_x, pos_y
        FROM workflow_nodes WHERE workflow_id = %s ORDER BY node_key
    """, (workflow_id,))
    workflow["nodes"] = {r[0]: {"name": r[1], "kind": r[2], "template_id": r[3], "instructions": r[4] or "",
                                "timeout_hours": r[5], "run_if": r[6], "x": r[7], "y": r[8]}
                         for r in cur.fetchall()}
    cur.execute("SELECT from_key, to_key, run_on FROM workflow_edges WHERE workflow_id = %s ORDER BY from_key, to_key",
                (workflow_id,))
    workflow["edges"] = [{"from": r[0], "to": r[1], "on": r[2]} for r in cur.fetchall()]
    return workflow


def delete_workflow(workflow_id):
    """Deletes a workflow and its schedules (its runs stay); returns (name or None, ids of the deleted schedules)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM workflows WHERE workflow_id = %s", (workflow_id,))
        row = cur.fetchone()
        if not row:
            return None, []
        conn.begin()
        cur.execute("SELECT job_id FROM schedule_jobs WHERE workflow_id = %s", (workflow_id,))
        schedule_ids = [r[0] for r in cur.fetchall()]
        cur.execute("DELETE FROM schedule_jobs WHERE workflow_id = %s", (workflow_id,))
        cur.execute("DELETE FROM workflows WHERE workflow_id = %s", (workflow_id,))
        conn.commit()
        return row[0], schedule_ids
    finally:
        cur.close()
        conn.close()


# A running workflow that waits for a person is shown as 'approval' in the lists
SHOWN_STATUS = """CASE WHEN r.status = 'running' AND EXISTS
    (SELECT 1 FROM workflow_run_nodes a WHERE a.run_id = r.run_id AND a.status = 'approval') THEN 'approval' ELSE r.status END"""


def load_workflow_list(cur):
    """Returns all workflows with their number of steps, last run and schedules."""

    cur.execute(f"""
        SELECT w.workflow_id, w.name, w.description, w.created_by,
               (SELECT COUNT(*) FROM workflow_nodes n WHERE n.workflow_id = w.workflow_id),
               r.run_id, {SHOWN_STATUS}, r.started_at
        FROM workflows w
        LEFT JOIN workflow_runs r ON r.run_id = (SELECT MAX(l.run_id) FROM workflow_runs l WHERE l.workflow_id = w.workflow_id)
        ORDER BY w.name, w.workflow_id
    """)
    keys = ("workflow_id", "name", "description", "created_by", "steps", "run_id", "run_status", "run_started")
    workflows = [{**dict(zip(keys, row)), "schedules": []} for row in cur.fetchall()]
    cur.execute("SELECT workflow_id, schedule_expression, is_active FROM schedule_jobs WHERE workflow_id IS NOT NULL ORDER BY job_id")
    by_id = {workflow["workflow_id"]: workflow for workflow in workflows}
    for workflow_id, expression, is_active in cur.fetchall():
        if workflow_id in by_id:
            by_id[workflow_id]["schedules"].append({"expression": expression, "active": bool(is_active)})
    return workflows


def load_recent_runs(cur, limit=50):
    """Returns the newest workflow runs."""

    cur.execute(f"""
        SELECT r.run_id, r.workflow_id, r.name, r.user_id, {SHOWN_STATUS}, r.started_at, r.finished_at
        FROM workflow_runs r ORDER BY r.run_id DESC LIMIT %s
    """, (limit,))
    keys = ("run_id", "workflow_id", "name", "user_id", "status", "started_at", "finished_at")
    return [dict(zip(keys, row)) for row in cur.fetchall()]


def load_run(cur, run_id):
    """Returns a run with its graph, the status of each step and the values it passed on, or None."""

    cur.execute("SELECT workflow_id, name, user_id, status, edges, started_at, finished_at FROM workflow_runs WHERE run_id = %s",
                (run_id,))
    row = cur.fetchone()
    if not row:
        return None
    run = {"run_id": run_id, "workflow_id": row[0], "name": row[1], "user_id": row[2], "status": row[3],
           "edges": json.loads(row[4]), "started_at": row[5], "finished_at": row[6], "nodes": {}}
    cur.execute("""
        SELECT n.node_key, n.name, n.template_id, n.run_if, n.pos_x, n.pos_y, n.status, n.job_id, n.message, n.outputs,
               j.job_id, j.status, j.duration, n.kind, n.instructions, n.timeout_hours, n.approval_since
        FROM workflow_run_nodes n LEFT JOIN history_jobs j ON j.job_id = n.job_id
        WHERE n.run_id = %s ORDER BY n.node_key
    """, (run_id,))
    for r in cur.fetchall():
        # A started step is 'queued' until the executor has a free slot for its job
        status = "queued" if r[6] == "running" and r[11] == "planned" else r[6]
        try:
            values = decode_payload(r[9])
        except Exception:
            # stored with another encryption key
            values = {}
        run["nodes"][r[0]] = {
            "name": r[1], "template_id": r[2], "run_if": r[3], "x": r[4], "y": r[5], "status": status, "job_id": r[10],
            "message": r[8], "duration": r[12], "kind": r[13], "instructions": r[14] or "", "timeout_hours": r[15],
            "approval_since": r[16].strftime("%Y-%m-%d %H:%M:%S") if r[16] else None,
            "values": {k: (REDACTED_VALUE if SENSITIVE_VAR_RE.search(k) else v) for k, v in values.items()}}
    return run


def load_step_templates(cur):
    """Returns the templates a step can start, for the graph: {template id: name, type, file and target}."""

    cur.execute("""
        SELECT template_id, name, COALESCE(job_type, 'ansible'), playbook_path, target, description
        FROM playbook_templates ORDER BY name
    """)
    return {r[0]: {"name": r[1], "type": r[2], "file": r[3], "target": r[4] or "", "description": r[5] or ""}
            for r in cur.fetchall()}


def start_problem(cur, workflow):
    """Returns why a loaded workflow can't be started, or None."""

    nodes, edges = workflow["nodes"], workflow["edges"]
    error = check_graph(nodes, edges)
    if error:
        return error
    # Later steps can get missing survey values from earlier ones, so only the first steps are checked completely
    with_input = {edge["to"] for edge in edges}
    for key, node in nodes.items():
        if node["kind"] == "approval":
            continue
        if node["template_id"] is None:
            return f"The template of step '{node['name']}' was deleted"
        if key not in with_input:
            _, error = build_template_job(cur, node["template_id"])
            if error:
                return f"Step '{node['name']}': {error}"
    return None


def workflow_is_running(cur, workflow_id):
    """True while a run of the workflow has not ended (schedules wait for it)."""

    cur.execute("SELECT COUNT(*) FROM workflow_runs WHERE workflow_id = %s AND status = 'running'", (workflow_id,))
    return cur.fetchone()[0] > 0


def start_workflow(workflow_id, user_id):
    """Creates a run of a workflow; the executor starts its steps. Returns (run id, error)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        workflow = load_workflow(cur, workflow_id)
        if not workflow:
            return None, "Workflow not found"
        error = start_problem(cur, workflow)
        if error:
            return None, error
        nodes, edges = workflow["nodes"], workflow["edges"]

        # The run keeps its own copy of the graph: editing the workflow doesn't change a run
        cur.execute("INSERT INTO workflow_runs (workflow_id, name, user_id, edges) VALUES (%s, %s, %s, %s)",
                    (workflow_id, workflow["name"], user_id, json.dumps(edges)))
        run_id = cur.lastrowid
        for key, node in nodes.items():
            cur.execute("""
                INSERT INTO workflow_run_nodes
                    (run_id, node_key, name, kind, template_id, instructions, timeout_hours, run_if, pos_x, pos_y)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (run_id, key, node["name"], node["kind"], node["template_id"], node["instructions"],
                  node["timeout_hours"], node["run_if"], node["x"], node["y"]))
        conn.commit()
        return run_id, None
    finally:
        # closing without commit discards an unfinished run
        cur.close()
        conn.close()


def cancel_workflow_run(run_id):
    """Cancels a running workflow with its queued and running jobs; returns False if it is not running."""

    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        cur.execute("SELECT run_id FROM workflow_runs WHERE run_id = %s AND status = 'running' FOR UPDATE", (run_id,))
        if not cur.fetchone():
            conn.rollback()
            return False
        # Only locking reads here: a snapshot would make MariaDB 11.8 refuse the update of a job that just wrote output
        cur.execute("SELECT job_id FROM workflow_run_nodes WHERE run_id = %s AND status = 'running' FOR UPDATE", (run_id,))
        cancelled = []
        for (job_id,) in cur.fetchall():
            # status is set last: MariaDB evaluates the assignments from left to right
            cur.execute("""
                UPDATE history_jobs
                SET duration = IF(status = 'planned', 0, TIMESTAMPDIFF(SECOND, started_at, NOW())),
                    run_payload = IF(status = 'planned', NULL, run_payload),
                    finished_at = NOW(), output = CONCAT(COALESCE(output, ''), %s), status = 'cancelled'
                WHERE job_id = %s AND status IN ('planned', 'running')
            """, (JOB_CANCELLED_NOTE, job_id))
            if cur.rowcount == 1:
                cancelled.append(job_id)
        cur.execute("UPDATE workflow_run_nodes SET status = 'cancelled' "
                    "WHERE run_id = %s AND status IN ('waiting', 'running', 'approval')", (run_id,))
        cur.execute("UPDATE workflow_runs SET status = 'cancelled', finished_at = NOW() WHERE run_id = %s", (run_id,))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    for job_id in cancelled:
        notify_job_finished(job_id)
    notify_workflow_finished(run_id)
    return True


def decide_approval(run_id, key, approved, user_id, comment=""):
    """Approves or rejects a waiting step; returns its name, or None if it isn't waiting (any more).

    An approved step counts as completed, a rejected one as failed; the executor then starts the next steps.
    """

    status, word = ("completed", "Approved") if approved else ("failed", "Rejected")
    message = f"{word} by {user_id}" + (f": {comment[:MAX_COMMENT_LENGTH]}" if comment else "")
    conn = get_db()
    cur = conn.cursor()
    try:
        conn.begin()
        # Same lock as advance_run() and cancel: only one of decision, deadline and cancel wins
        cur.execute("SELECT run_id FROM workflow_runs WHERE run_id = %s AND status = 'running' FOR UPDATE", (run_id,))
        if not cur.fetchone():
            return None
        cur.execute("SELECT name FROM workflow_run_nodes WHERE run_id = %s AND node_key = %s AND status = 'approval' FOR UPDATE",
                    (run_id, key))
        row = cur.fetchone()
        if not row:
            return None
        cur.execute("UPDATE workflow_run_nodes SET status = %s, message = %s WHERE run_id = %s AND node_key = %s",
                    (status, message, run_id, key))
        conn.commit()
        return row[0]
    finally:
        # closing without commit releases the lock
        cur.close()
        conn.close()


def step_job(cur, template_id, inputs, run_id, run_name):
    """Builds the job of a step from its template and the values of earlier steps; returns (job, error)."""

    job, error = build_template_job(cur, template_id, given=inputs)
    if error:
        return None, error
    hidden = [name for name in inputs if SENSITIVE_VAR_RE.search(name)]
    variables = {**json.loads(job["variables"]), "workflow": run_name, "workflow_run": run_id}
    if inputs:
        variables["workflow_vars"] = {k: (REDACTED_VALUE if k in hidden else v) for k, v in inputs.items()}
    if hidden and job["job_type"] == "ansible":
        variables["redacted_fields"] = sorted({*variables.get("redacted_fields", []), *hidden})
    job["variables"] = json.dumps(variables)
    job["payload"]["workflow_vars"] = inputs
    return job, None


def start_step(cur, run_id, run_name, user_id, key, node, inputs):
    """Queues the job of a step or asks for its approval; returns the new status of the step."""

    if node["kind"] == "approval":
        cur.execute("UPDATE workflow_run_nodes SET status = 'approval', approval_since = NOW() "
                    "WHERE run_id = %s AND node_key = %s", (run_id, key))
        exec_logger.info(f"Workflow run #{run_id} waits for approval of step '{sanitize_log(node['name'])}'")
        return "approval"
    try:
        job, error = step_job(cur, node["template_id"], inputs, run_id, run_name)
    except pymysql.MySQLError:
        raise
    except Exception as e:
        job, error = None, f"The job could not be prepared ({type(e).__name__})"
    if error:
        cur.execute("UPDATE workflow_run_nodes SET status = 'failed', message = %s WHERE run_id = %s AND node_key = %s",
                    (error, run_id, key))
        exec_logger.warning(f"Workflow run #{run_id}, step '{sanitize_log(node['name'])}' failed: {sanitize_log(error)}")
        return "failed"
    job_id = insert_job(cur, job["script_name"], user_id, job["target"], job["variables"], job["secrets_json"],
                        job["job_type"], job["payload"])
    cur.execute("UPDATE workflow_run_nodes SET status = 'running', job_id = %s WHERE run_id = %s AND node_key = %s",
                (job_id, run_id, key))
    exec_logger.info(f"Workflow run #{run_id}, step '{sanitize_log(node['name'])}' queued as job #{job_id}")
    return "running"


def advance_run(conn, cur, run_id):
    """Takes over the results of finished jobs and queues the steps that can start now (one transaction)."""

    conn.begin()
    # The lock keeps a cancel in the web interface from overlapping with starting the next steps
    cur.execute("SELECT name, user_id, edges FROM workflow_runs WHERE run_id = %s AND status = 'running' FOR UPDATE", (run_id,))
    row = cur.fetchone()
    if not row:
        conn.rollback()
        return
    run_name, user_id, edges = row[0], row[1], json.loads(row[2])

    cur.execute("""
        SELECT n.node_key, n.name, n.template_id, n.run_if, n.status, n.outputs, j.status, n.kind, n.timeout_hours,
               TIMESTAMPDIFF(SECOND, n.approval_since, NOW())
        FROM workflow_run_nodes n LEFT JOIN history_jobs j ON j.job_id = n.job_id
        WHERE n.run_id = %s ORDER BY n.node_key
    """, (run_id,))
    nodes, statuses, outputs = {}, {}, {}
    for key, name, template_id, run_if, status, raw_outputs, job_status, kind, timeout_hours, waited in cur.fetchall():
        if status == "running" and (job_status is None or job_status in FINAL_STATUSES):
            status = job_status or "failed"
            cur.execute("UPDATE workflow_run_nodes SET status = %s, message = %s WHERE run_id = %s AND node_key = %s",
                        (status, None if job_status else "The job no longer exists", run_id, key))
        elif status == "approval" and timeout_hours and waited >= timeout_hours * 3600:
            status = "timeout"
            cur.execute("UPDATE workflow_run_nodes SET status = %s, message = %s WHERE run_id = %s AND node_key = %s",
                        (status, f"No decision within {timeout_hours} hour(s)", run_id, key))
        nodes[key] = {"name": name, "kind": kind, "template_id": template_id, "run_if": run_if}
        statuses[key] = status
        outputs[key] = raw_outputs

    asked = []
    while True:
        start, skip = next_steps(nodes, edges, statuses)
        if not start and not skip:
            break
        for key in skip:
            cur.execute("UPDATE workflow_run_nodes SET status = 'skipped' WHERE run_id = %s AND node_key = %s", (run_id, key))
            statuses[key] = "skipped"
        if start:
            values = {key: decode_payload(raw) for key, raw in outputs.items()}
        for key in start:
            inputs = collect_inputs(nodes, edges, key, values)
            statuses[key] = start_step(cur, run_id, run_name, user_id, key, nodes[key], inputs)
            if statuses[key] == "approval":
                asked.append(key)

    result = run_result(edges, statuses)
    if result:
        cur.execute("UPDATE workflow_runs SET status = %s, finished_at = NOW() WHERE run_id = %s", (result, run_id))
    conn.commit()
    for key in asked:
        notify_approval_needed(run_id, key)
    if result:
        exec_logger.info(f"Workflow run #{run_id} ('{sanitize_log(run_name)}') finished: {result}")
        notify_workflow_finished(run_id)


def advance_workflows():
    """Continues all running workflows (called in every round of the executor)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT run_id FROM workflow_runs WHERE status = 'running' ORDER BY run_id")
        for (run_id,) in cur.fetchall():
            try:
                advance_run(conn, cur, run_id)
            except Exception as e:
                # e.g. the database was gone for a moment; the next round tries again
                conn.rollback()
                exec_logger.error(f"Workflow run #{run_id} could not be continued: {e}")
    finally:
        cur.close()
        conn.close()
