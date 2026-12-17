"""Finds the Flask routes in the source code (netpac.py and the blueprints), without importing the app."""

import ast
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent / "app"


def python_files():
    """All Python files of the application (without static files)."""

    return [p for p in APP_DIR.rglob("*.py") if "static" not in p.parts and "__pycache__" not in p.parts]


def blueprint_names(tree):
    """Maps variable names to blueprint names (bp = Blueprint("health", __name__) → {"bp": "health"})."""

    names = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and ast.unparse(node.value.func) == "Blueprint" and node.value.args):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names[target.id] = ast.literal_eval(node.value.args[0])
    return names


def find_routes():
    """Returns one dict per route function: endpoint, paths, methods, decorator names and file."""

    routes = []
    for path in python_files():
        tree = ast.parse(path.read_text())
        blueprints = blueprint_names(tree)
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            route_calls = [d for d in node.decorator_list if isinstance(d, ast.Call)
                           and isinstance(d.func, ast.Attribute) and d.func.attr == "route"
                           and isinstance(d.func.value, ast.Name)
                           and (d.func.value.id == "app" or d.func.value.id in blueprints)]
            if not route_calls:
                continue
            owner = route_calls[0].func.value.id
            given = [k for c in route_calls for k in c.keywords if k.arg == "endpoint"]
            name = ast.literal_eval(given[0].value) if given else node.name
            endpoint = name if owner == "app" else f"{blueprints[owner]}.{name}"
            methods = set()
            for call in route_calls:
                listed = [k for k in call.keywords if k.arg == "methods"]
                methods.update(ast.literal_eval(listed[0].value) if listed else ["GET"])
            routes.append({
                "endpoint": endpoint,
                "paths": [ast.literal_eval(c.args[0]) for c in route_calls],
                "methods": methods,
                "decorators": {ast.unparse(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list},
                "file": path.relative_to(APP_DIR).as_posix(),
            })
    return routes
