"""Workflow graphs without database: checking a graph, which steps start next, and the result of a run.

nodes: {key: {"run_if": "any" | "all", ...}}; edges: list of {"from", "to", "on"} with on = success | failure | always.
"""

import re

EDGE_CONDITIONS = ("success", "failure", "always")

RUN_IF_MODES = ("any", "all")

MAX_WORKFLOW_NODES = 50

MAX_NAME_LENGTH = 255

MAX_DESCRIPTION_LENGTH = 2000

MAX_POSITION = 1_000_000

# A template step runs a job, an approval step waits until a person approves or rejects it
NODE_KINDS = ("template", "approval")

MAX_INSTRUCTIONS_LENGTH = 2000

MAX_APPROVAL_HOURS = 24 * 365

NODE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,36}\Z")

FINAL_STATUSES = ("completed", "failed", "timeout", "cancelled", "skipped")

# A cancelled or timed out job counts as a failed step
FAILED_STATUSES = ("failed", "timeout", "cancelled")


def parse_graph(data):
    """Reads the JSON the graph editor sends; returns (workflow, error), workflow with name, description, nodes, edges."""

    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list) or not isinstance(data.get("edges"), list):
        return None, "The workflow could not be read"
    name = str(data.get("name") or "").strip()[:MAX_NAME_LENGTH]
    if not name:
        return None, "The workflow needs a name"

    nodes, edges = {}, []
    for item in data["nodes"]:
        try:
            key, position = item["key"], {axis: int(item[axis]) for axis in ("x", "y")}
            if not isinstance(key, str) or key in nodes or max(map(abs, position.values())) > MAX_POSITION:
                raise ValueError
            kind = item.get("kind", "template")
            is_approval = kind == "approval"
            nodes[key] = {"name": str(item.get("name") or "").strip()[:MAX_NAME_LENGTH], "kind": kind,
                          "template_id": None if is_approval else int(item["template_id"] or 0),
                          "instructions": str(item.get("instructions") or "").strip()[:MAX_INSTRUCTIONS_LENGTH] if is_approval else "",
                          "timeout_hours": int(item.get("timeout_hours") or 0) if is_approval else 0,
                          "run_if": item.get("run_if"), **position}
        except (KeyError, TypeError, ValueError, OverflowError, AttributeError):
            return None, "A step could not be read"
        if not nodes[key]["name"]:
            return None, "Every step needs a name"
    for item in data["edges"]:
        if not isinstance(item, dict) or not all(isinstance(item.get(part), str) for part in ("from", "to", "on")):
            return None, "A connection could not be read"
        edges.append({part: item[part] for part in ("from", "to", "on")})

    error = check_graph(nodes, edges)
    if error:
        return None, error
    description = str(data.get("description") or "").strip()[:MAX_DESCRIPTION_LENGTH]
    return {"name": name, "description": description, "nodes": nodes, "edges": edges}, None


def topological_order(nodes, edges):
    """Returns the node keys with every step after its predecessors, or None if the graph has a loop."""

    open_inputs = {key: 0 for key in nodes}
    for edge in edges:
        open_inputs[edge["to"]] += 1
    ready = [key for key in nodes if open_inputs[key] == 0]
    order = []
    while ready:
        key = ready.pop(0)
        order.append(key)
        for edge in edges:
            if edge["from"] == key:
                open_inputs[edge["to"]] -= 1
                if open_inputs[edge["to"]] == 0:
                    ready.append(edge["to"])
    return order if len(order) == len(nodes) else None


def check_graph(nodes, edges):
    """Returns why a graph can't be used, or None if it is valid."""

    if not nodes:
        return "The workflow has no steps"
    if len(nodes) > MAX_WORKFLOW_NODES:
        return f"At most {MAX_WORKFLOW_NODES} steps are allowed"
    for key, node in nodes.items():
        if not isinstance(key, str) or not NODE_KEY_RE.match(key):
            return "Invalid step id"
        if node.get("run_if") not in RUN_IF_MODES:
            return "Invalid setting for a step with several inputs"
        if node.get("kind", "template") not in NODE_KINDS:
            return "Invalid kind of step"
        if not 0 <= node.get("timeout_hours", 0) <= MAX_APPROVAL_HOURS:
            return f"An approval can wait at most {MAX_APPROVAL_HOURS} hours"
    seen = set()
    for edge in edges:
        pair = (edge["from"], edge["to"])
        if edge["from"] not in nodes or edge["to"] not in nodes:
            return "A connection leads to a step that doesn't exist"
        if edge["on"] not in EDGE_CONDITIONS:
            return "Invalid condition of a connection"
        if pair in seen:
            return "Two steps can only be connected once"
        seen.add(pair)
    if topological_order(nodes, edges) is None:
        return "The workflow must not contain a loop"
    return None


def edge_matches(edge, status):
    """True if a connection is followed after its first step ended with this status (never after a skipped step)."""

    if status == "completed":
        return edge["on"] in ("success", "always")
    if status in FAILED_STATUSES:
        return edge["on"] in ("failure", "always")
    return False


def next_steps(nodes, edges, statuses):
    """Returns (steps to start, steps to skip) for the current {key: status}.

    A step waits until all its predecessors have ended. It then runs if one of its connections matches
    (run_if 'any') or all of them ('all'); otherwise it is skipped.
    """

    start, skip = [], []
    for key, node in nodes.items():
        if statuses[key] != "waiting":
            continue
        inputs = [edge for edge in edges if edge["to"] == key]
        if any(statuses[edge["from"]] not in FINAL_STATUSES for edge in inputs):
            continue
        matches = [edge_matches(edge, statuses[edge["from"]]) for edge in inputs]
        runs = not inputs or (all(matches) if node["run_if"] == "all" else any(matches))
        (start if runs else skip).append(key)
    return start, skip


def run_result(edges, statuses):
    """Returns the status of a run, or None while steps are open.

    A failed step makes the run fail, unless a 'failure' connection handles it.
    """

    if any(status not in FINAL_STATUSES for status in statuses.values()):
        return None
    handled = {edge["from"] for edge in edges if edge["on"] == "failure"}
    failed = any(status in FAILED_STATUSES and key not in handled for key, status in statuses.items())
    return "failed" if failed else "completed"


def predecessors(edges, key):
    """Returns the keys of all steps before a step (direct and indirect)."""

    found, todo = set(), [key]
    while todo:
        current = todo.pop()
        for edge in edges:
            if edge["to"] == current and edge["from"] not in found:
                found.add(edge["from"])
                todo.append(edge["from"])
    return found


def collect_inputs(nodes, edges, key, outputs):
    """Merges the values of all steps before a step ({key: values}); a later step overwrites an earlier one."""

    before = predecessors(edges, key)
    values = {}
    for node_key in topological_order(nodes, edges):
        if node_key in before:
            values.update(outputs.get(node_key) or {})
    return values
