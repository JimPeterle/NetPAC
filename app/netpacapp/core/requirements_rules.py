"""Which requirement files of a Git repository are installed after a sync, where, and with which ansible-galaxy calls.

Like AWX: roles/requirements.yml, collections/requirements.yml and a requirements.yml at the top (roles and
collections in one file). Every repository gets its own folders (repos/.requirements/git-<name>), so it can't
change the collections that playbooks of other repositories use. A file is installed again only when it changed.
"""

import hashlib
import json
import os

import yaml

REQUIREMENT_FILES = ("collections/requirements.yml", "collections/requirements.yaml", "roles/requirements.yml",
                     "roles/requirements.yaml", "requirements.yml", "requirements.yaml")

MARKER_FILE = "installed.json"


def install_dirs(state_dir):
    """(collections folder, roles folder) of a repository's requirements."""

    return os.path.join(state_dir, "collections"), os.path.join(state_dir, "roles")


def file_hash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load_marker(state_dir):
    """The hashes of the files at their last good install: {path: sha256}."""

    try:
        with open(os.path.join(state_dir, MARKER_FILE)) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_marker(state_dir, hashes):
    with open(os.path.join(state_dir, MARKER_FILE), "w") as f:
        json.dump(hashes, f)


def sections(rel, path):
    """Which kinds a file lists: 'collections', 'roles' or both. The folder decides, a file at the top is read."""

    if rel.startswith("collections/"):
        return ["collections"]
    if rel.startswith("roles/"):
        return ["roles"]
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError, RecursionError):
        # ansible-galaxy reports the error itself
        return ["collections", "roles"]
    if isinstance(data, list):
        return ["roles"]  # the old format: a list of roles
    if isinstance(data, dict):
        return [kind for kind in ("collections", "roles") if data.get(kind)]
    return []


def galaxy_calls(rel, path, state_dir):
    """The ansible-galaxy argument lists for one file, each into the repository's own folder."""

    collections_dir, roles_dir = install_dirs(state_dir)
    calls = []
    for kind in sections(rel, path):
        if kind == "collections":
            calls.append(["collection", "install", "-r", path, "-p", collections_dir])
        else:
            calls.append(["role", "install", "-r", path, "-p", roles_dir])
    return calls


def pending_requirements(git_dir, state_dir):
    """Returns [(path, galaxy calls, hash, changed)] for the requirement files of a checkout.

    Files that are links or point out of the checkout are left out.
    """

    marker = load_marker(state_dir)
    base = os.path.realpath(git_dir)
    found = []
    for rel in REQUIREMENT_FILES:
        path = os.path.join(git_dir, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        if not os.path.realpath(path).startswith(base + os.sep):
            continue
        digest = file_hash(path)
        found.append((rel, galaxy_calls(rel, path, state_dir), digest, marker.get(rel) != digest))
    return found


def ansible_paths(state_dir, collections_path, roles_path):
    """Environment for a playbook of the repository: its own folders first, then the usual ones."""

    collections_dir, roles_dir = install_dirs(state_dir)
    env = {}
    if os.path.isdir(collections_dir):
        env["ANSIBLE_COLLECTIONS_PATH"] = ":".join(part for part in (collections_dir, collections_path) if part)
    if os.path.isdir(roles_dir):
        env["ANSIBLE_ROLES_PATH"] = ":".join(part for part in (roles_dir, roles_path) if part)
    return env
