"""Static checks of the code structure; no database needed.

They protect moving code between modules: every url_for() still names a route, the entry points of the
services still find what they import, and the background services don't load the web application.
"""

import ast
import importlib.util
import re
import sys
from pathlib import Path

import pytest

from route_scan import find_routes

APP_DIR = Path(__file__).resolve().parent.parent / "app"
TEMPLATES_DIR = APP_DIR / "templates"
ENTRY_POINTS = ["netpac_executor.py", "netpac_scheduler.py"]
WEB_PACKAGES = {"flask", "flask_login", "flask_wtf", "flask_limiter", "flask_bcrypt", "werkzeug"}
# url_for('x') and safe_back_url('x') (its fallback page) both name an endpoint
URL_FOR_RE = re.compile(r"""(?:url_for|safe_back_url)\(\s*(?:fallback=)?['"]([A-Za-z_][\w.]*)['"]""")


def python_files():
    """All Python files of the application (without static files)."""

    return [p for p in APP_DIR.rglob("*.py") if "static" not in p.parts and "__pycache__" not in p.parts]


def module_path(name):
    """Returns the file of a project module ('a.b' → app/a/b.py or app/a/b/__init__.py), or None."""

    base = APP_DIR.joinpath(*name.split("."))
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def module_name(path):
    """Returns the module name of a project file."""

    parts = list(path.relative_to(APP_DIR).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def imports_of(path):
    """Returns the absolute names of all modules a file imports (also imports inside functions)."""

    tree = ast.parse(path.read_text())
    package = module_name(path).rpartition(".")[0] if path.name != "__init__.py" else module_name(path)
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".") if package else []
                parts = parts[:len(parts) - node.level + 1]
                base = ".".join(parts + ([node.module] if node.module else []))
            else:
                base = node.module
            names.add(base)
            # "from package import module" imports the module too
            names.update(f"{base}.{alias.name}" for alias in node.names if module_path(f"{base}.{alias.name}"))
    return names


def reachable_modules(entry):
    """Follows the project imports of a file; returns (project modules, external top-level packages)."""

    seen, external, todo = set(), set(), [entry]
    while todo:
        path = todo.pop()
        for name in imports_of(path):
            found = module_path(name)
            if found is None:
                external.add(name.split(".")[0])
                continue
            # importing a.b.c also runs a/__init__.py and a/b/__init__.py
            parts = name.split(".")
            for i in range(1, len(parts) + 1):
                parent = module_path(".".join(parts[:i]))
                if parent and parent not in seen:
                    seen.add(parent)
                    todo.append(parent)
    return {module_name(p) for p in seen}, external


def defined_names(path):
    """Names a module defines or imports at top level."""

    names = set()
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                names.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((alias.asname or alias.name).split(".")[0] for alias in node.names)
    return names


def route_endpoints():
    """Endpoint names of all Flask routes ("health.index" for blueprints), plus the static files."""

    return {"static"} | {route["endpoint"] for route in find_routes()}


def url_for_names():
    """(file, endpoint) for every url_for('…') in templates and Python code."""

    found = []
    for path in list(TEMPLATES_DIR.rglob("*.html")) + python_files():
        for name in URL_FOR_RE.findall(path.read_text()):
            found.append((path.relative_to(APP_DIR).as_posix(), name))
    return found


ENDPOINTS = route_endpoints()


def test_routes_were_found():
    assert len(ENDPOINTS) > 100


@pytest.mark.parametrize("file, endpoint", sorted(set(url_for_names())))
def test_url_for_names_a_route(file, endpoint):
    assert endpoint in ENDPOINTS, f"{file}: url_for('{endpoint}') names no route"


REQUEST_ENDPOINT_RE = re.compile(r"request\.endpoint\s+(?:==|!=|not in|in)\s+(\[[^\]]*\]|\([^)]*\)|'[^']*'|\"[^\"]*\")")
QUOTED_RE = re.compile(r"""['"]([A-Za-z_][\w.]*)['"]""")


def request_endpoint_names():
    """(file, endpoint) for every name compared with request.endpoint (active menu entries, skipped checks)."""

    found = []
    for path in list(TEMPLATES_DIR.rglob("*.html")) + python_files():
        for compared in REQUEST_ENDPOINT_RE.findall(path.read_text()):
            found += [(path.relative_to(APP_DIR).as_posix(), name) for name in QUOTED_RE.findall(compared)]
    return found


def test_request_endpoint_comparisons_were_found():
    assert len(request_endpoint_names()) > 10


def test_request_endpoint_comparison_with_unknown_name_is_found():
    template = "{% if request.endpoint in ['static', 'audit_log_page'] %}active{% endif %}"
    compared = [name for match in REQUEST_ENDPOINT_RE.findall(template) for name in QUOTED_RE.findall(match)]
    assert compared == ["static", "audit_log_page"] and "static" in ENDPOINTS and "audit_log_page" not in ENDPOINTS


@pytest.mark.parametrize("file, endpoint", sorted(set(request_endpoint_names())))
def test_request_endpoint_comparison_names_a_route(file, endpoint):
    # A renamed endpoint would silently break the active menu entry or a skipped check
    assert endpoint in ENDPOINTS, f"{file}: request.endpoint is compared with '{endpoint}', which names no route"


TESTS_DIR = Path(__file__).resolve().parent


def netpac_attributes_in_tests():
    """(test file, name) for every netpac.<name> in the tests; the database tests only run on GitHub Actions."""

    found = set()
    for path in TESTS_DIR.glob("test_*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "netpac":
                found.add((path.name, node.attr))
    return sorted(found)


@pytest.mark.parametrize("file, name", netpac_attributes_in_tests())
def test_names_tests_use_from_netpac_exist(file, name):
    # Moving code out of netpac.py removes its imports too; this finds it without a database
    assert name in defined_names(APP_DIR / "netpac.py"), f"{file} uses netpac.{name}, which netpac.py no longer has"


@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_entry_point_imports_exist(entry):
    tree = ast.parse((APP_DIR / entry).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            path = module_path(node.module)
            if path is None:
                continue
            missing = {alias.name for alias in node.names} - defined_names(path) - \
                {alias.name for alias in node.names if module_path(f"{node.module}.{alias.name}")}
            assert not missing, f"{entry}: {node.module} doesn't define {sorted(missing)}"


@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_background_services_dont_load_the_web_application(entry):
    modules, external = reachable_modules(APP_DIR / entry)
    assert "netpac" not in modules, f"{entry} imports netpac.py (the web application)"
    assert not external & WEB_PACKAGES, f"{entry} loads {sorted(external & WEB_PACKAGES)}"


def test_services_package_has_no_web_code():
    # netpacapp/web is the web interface; core and services are shared with the background services
    paths = [path for folder in ("core", "services") for path in (APP_DIR / "netpacapp" / folder).rglob("*.py")]
    assert paths
    for path in paths:
        _, external = reachable_modules(path)
        assert not external & WEB_PACKAGES, f"{path.relative_to(APP_DIR)} loads {sorted(external & WEB_PACKAGES)}"
        assert "netpac" not in {m.split(".")[0] for m in imports_of(path)}, f"{path.relative_to(APP_DIR)} imports netpac"


def test_web_package_does_not_import_netpac():
    # netpac.py builds on netpacapp/web (create_app, extensions); the other way round would be an import cycle
    paths = list((APP_DIR / "netpacapp" / "web").rglob("*.py"))
    assert paths
    for path in paths:
        assert "netpac" not in {m.split(".")[0] for m in imports_of(path)}, f"{path.relative_to(APP_DIR)} imports netpac"


SUBMODULE_PACKAGES = {"urllib", "email", "xml", "concurrent", "importlib", "logging", "http"}


def is_submodule(name):
    """True if name is a module of its own (urllib.parse), not an attribute (logging.getLogger)."""

    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def missing_submodule_imports(text):
    """Returns 'pkg.sub' that a module uses without 'import pkg.sub'.

    "import urllib" doesn't load urllib.parse: such code works only while another module happens to import it
    first, and breaks when the import order changes (it did once while moving code out of netpac.py).
    """

    tree = ast.parse(text)
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    missing = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in SUBMODULE_PACKAGES:
            package = node.value.id
            if package not in imported and not any(name.startswith(package + ".") for name in imported):
                continue  # a local name, not the package
            full = f"{package}.{node.attr}"
            if full not in imported and is_submodule(full):
                missing.add(full)
    return missing


def test_missing_submodule_import_is_found():
    assert missing_submodule_imports("import urllib.error\nurl = urllib.parse.quote_plus('a')\n") == {"urllib.parse"}
    assert missing_submodule_imports("import urllib\nimport urllib.parse\nurllib.parse.quote('a')\n") == set()
    assert missing_submodule_imports("import logging\nlogging.getLogger().info('x')\n") == set()


@pytest.mark.parametrize("path", python_files(), ids=lambda p: p.relative_to(APP_DIR).as_posix())
def test_submodules_are_imported_where_they_are_used(path):
    missing = missing_submodule_imports(path.read_text())
    assert not missing, f"{path.relative_to(APP_DIR)} uses {sorted(missing)} without importing it"


def test_project_modules_compile():
    for path in python_files():
        compile(path.read_text(), str(path), "exec")
    assert sys.version_info >= (3, 10)


def test_setup_script_finds_the_application():
    text = (APP_DIR.parent / "maintenance" / "setup.sh").read_text(encoding="utf-8")
    checked = re.search(r'if \[ ! -f "([^"$]+)" \]', text).group(1)
    assert (APP_DIR.parent / checked).is_file()
