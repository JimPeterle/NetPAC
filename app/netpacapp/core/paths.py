"""Safe paths inside the script, playbook and Git folders."""

import os

from netpacapp.core.config import GIT_DIR


def is_safe_path(target: str, base_dir: str) -> bool:
    """Returns True if a path stays inside base_dir (symlinks resolved)."""

    base_dir = os.path.realpath(base_dir)
    target = os.path.realpath(target)
    return target == base_dir or target.startswith(base_dir + os.sep)


def resolve_repo_path(subpath, local_dir):
    """Maps a UI path (local or git/...) to (base_dir, real path); real path is None if unsafe."""

    if subpath == "git" or subpath.startswith("git/"):
        base_dir = os.path.realpath(GIT_DIR)
        rel_path = subpath[len("git"):].lstrip("/")
    else:
        base_dir = os.path.realpath(local_dir)
        rel_path = subpath

    target = os.path.realpath(os.path.join(base_dir, rel_path))
    if target == base_dir:
        return base_dir, base_dir
    if not target.startswith(base_dir + os.sep):
        return base_dir, None
    if is_in_git_metadata(target, base_dir):
        return base_dir, None
    return base_dir, target


def is_in_git_metadata(path, base_dir):
    """Returns True if a path lies inside a .git folder."""

    return ".git" in os.path.relpath(path, base_dir).split(os.sep)
