import pytest

from netpacapp.services.workflow_rules import (MAX_WORKFLOW_NODES, check_graph, collect_inputs, next_steps, parse_graph, run_result,
                                               topological_order)


def steps(*keys, **run_if):
    return {key: {"run_if": run_if.get(key, "any")} for key in keys}


def edge(text):
    """'a>b' on success, 'a!b' on failure, 'a*b' always."""

    for sign, condition in ((">", "success"), ("!", "failure"), ("*", "always")):
        if sign in text:
            start, end = text.split(sign)
            return {"from": start, "to": end, "on": condition}


def edges(*texts):
    return [edge(text) for text in texts]


def simulate(nodes, connections, results):
    """Runs a workflow in which every started step ends at once; returns the final statuses."""

    statuses = {key: "waiting" for key in nodes}
    while True:
        start, skip = next_steps(nodes, connections, statuses)
        if not start and not skip:
            return statuses
        statuses.update({key: "skipped" for key in skip})
        statuses.update({key: results.get(key, "completed") for key in start})


def test_valid_graph():
    assert check_graph(steps("a", "b", "c"), edges("a>b", "a!c")) is None


@pytest.mark.parametrize("nodes, connections, problem", [
    ({}, [], "no steps"),
    (steps("a", "b"), edges("a>b", "b>a"), "loop"),
    (steps("a"), edges("a>a"), "loop"),
    (steps("a"), edges("a>x"), "doesn't exist"),
    (steps("a", "b"), edges("a>b", "a!b"), "only be connected once"),
    (steps("a", "b"), [{"from": "a", "to": "b", "on": "maybe"}], "condition"),
    (steps("a b"), [], "step id"),
    ({"a": {"run_if": "some"}}, [], "several inputs"),
    (steps(*(f"n{i}" for i in range(MAX_WORKFLOW_NODES + 1))), [], "At most"),
])
def test_invalid_graph(nodes, connections, problem):
    assert problem in check_graph(nodes, connections)


def test_steps_without_input_start_together():
    nodes = steps("a", "b", "c")
    assert next_steps(nodes, edges("a>c"), dict.fromkeys(nodes, "waiting")) == (["a", "b"], [])


def test_step_waits_for_all_predecessors():
    nodes, connections = steps("a", "b", "c"), edges("a>c", "b>c")
    assert next_steps(nodes, connections, {"a": "completed", "b": "running", "c": "waiting"}) == ([], [])
    assert next_steps(nodes, connections, {"a": "completed", "b": "completed", "c": "waiting"}) == (["c"], [])


@pytest.mark.parametrize("status", ["failed", "timeout", "cancelled"])
def test_failure_starts_the_rollback_only(status):
    nodes, connections = steps("update", "check", "rollback"), edges("update>check", "update!rollback")
    result = simulate(nodes, connections, {"update": status})
    assert result == {"update": status, "check": "skipped", "rollback": "completed"}


def test_success_skips_the_rollback():
    result = simulate(steps("update", "rollback"), edges("update!rollback"), {})
    assert result["rollback"] == "skipped"


def test_everything_after_a_skipped_step_is_skipped():
    result = simulate(steps("a", "b", "c", "d"), edges("a>b", "b>c", "c*d"), {"a": "failed"})
    assert [result[key] for key in "bcd"] == ["skipped"] * 3


def test_run_if_any_and_all():
    connections = edges("a>c", "b>c")
    assert simulate(steps("a", "b", "c"), connections, {"a": "failed"})["c"] == "completed"
    assert simulate(steps("a", "b", "c", c="all"), connections, {"a": "failed"})["c"] == "skipped"
    assert simulate(steps("a", "b", "c", c="all"), connections, {})["c"] == "completed"


def test_run_result():
    assert run_result([], {"a": "completed", "b": "running"}) is None
    assert run_result([], {"a": "completed", "b": "skipped"}) == "completed"
    assert run_result(edges("a>b"), {"a": "failed", "b": "skipped"}) == "failed"
    # Only a failure connection handles the error; 'always' (e.g. a report) doesn't hide it
    assert run_result(edges("a!b"), {"a": "failed", "b": "completed"}) == "completed"
    assert run_result(edges("a*b"), {"a": "failed", "b": "completed"}) == "failed"
    assert run_result(edges("a!b"), {"a": "failed", "b": "failed"}) == "failed"


def test_inputs_come_from_all_steps_before_and_the_later_one_wins():
    nodes, connections = steps("z", "b", "c", "other"), edges("z>b", "b>c")
    outputs = {"z": {"version": "1", "site": "x"}, "b": {"version": "2"}, "other": {"secret": "no"}}
    assert topological_order(nodes, connections).index("z") < topological_order(nodes, connections).index("b")
    assert collect_inputs(nodes, connections, "c", outputs) == {"version": "2", "site": "x"}
    assert collect_inputs(nodes, connections, "z", outputs) == {}


def editor_data(**changes):
    """What the graph editor sends for a workflow with one step."""

    return {"name": " Update ", "description": "", "edges": [],
            "nodes": [{"key": "n1", "name": "Backup", "template_id": 3, "run_if": "any", "x": 20, "y": -40}], **changes}


def test_graph_from_the_editor():
    workflow, error = parse_graph(editor_data())
    assert error is None and workflow["name"] == "Update" and workflow["edges"] == []
    assert workflow["nodes"] == {"n1": {"name": "Backup", "kind": "template", "template_id": 3, "instructions": "",
                                        "timeout_hours": 0, "run_if": "any", "x": 20, "y": -40}}


NODE = editor_data()["nodes"][0]


@pytest.mark.parametrize("data, problem", [
    (None, "could not be read"),
    ([], "could not be read"),
    (editor_data(nodes={}), "could not be read"),
    (editor_data(name="  "), "needs a name"),
    (editor_data(nodes=[]), "no steps"),
    (editor_data(nodes=["n1"]), "A step"),
    (editor_data(nodes=[NODE, NODE]), "A step"),
    (editor_data(nodes=[{**NODE, "key": ["n1"]}]), "A step"),
    (editor_data(nodes=[{**NODE, "x": "left"}]), "A step"),
    (editor_data(nodes=[{**NODE, "x": float("inf")}]), "A step"),
    (editor_data(nodes=[{**NODE, "y": 10 ** 12}]), "A step"),
    (editor_data(nodes=[{**NODE, "name": ""}]), "needs a name"),
    (editor_data(nodes=[{**NODE, "run_if": ["any"]}]), "several inputs"),
    (editor_data(edges=[{"from": "n1", "to": ["n1"], "on": "success"}]), "A connection"),
    (editor_data(edges=[{"from": "n1", "to": "n1", "on": "success"}]), "loop"),
])
def test_invalid_data_from_the_editor(data, problem):
    workflow, error = parse_graph(data)
    assert workflow is None and problem in error


def approval_data(**changes):
    return editor_data(nodes=[{"key": "n1", "name": "Go?", "kind": "approval", "template_id": None, "run_if": "any",
                               "x": 0, "y": 0, **changes}], edges=[])


def test_parse_approval_step():
    workflow, error = parse_graph(approval_data(instructions=" Check it ", timeout_hours="24", template_id=3))
    assert error is None
    node = workflow["nodes"]["n1"]
    assert (node["kind"], node["template_id"], node["instructions"], node["timeout_hours"]) == ("approval", None, "Check it", 24)
    assert "at most" in parse_graph(approval_data(timeout_hours=-1))[1]
    assert "at most" in parse_graph(approval_data(timeout_hours=10**6))[1]
    assert "could not be read" in parse_graph(approval_data(timeout_hours="soon"))[1]
    assert "Invalid kind" in parse_graph(approval_data(kind="other"))[1]


def test_waiting_approval_keeps_the_run_open():
    nodes = {"a": {"run_if": "any"}, "b": {"run_if": "any"}}
    edges = [{"from": "a", "to": "b", "on": "success"}]
    statuses = {"a": "approval", "b": "waiting"}
    assert next_steps(nodes, edges, statuses) == ([], []) and run_result(edges, statuses) is None
