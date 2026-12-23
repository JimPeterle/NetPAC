"""Safe paths inside the script and playbook folders and the Git checkouts."""

import os
import re

# One checkout per repository: repos/git-<name>; kept here (not in config) so the path rules load without the log
REPOS_ROOT = "/var/lib/netpac/repos"

# Holds the name of the repository the old prefix 'git/' stands for (written when the old checkout was moved)
LEGACY_ALIAS_FILE = ".legacy-git"

REPO_PREFIX = "git-"

REPO_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\Z")


def is_safe_path(target: str, base_dir: str) -> bool:
    """Returns True if a path stays inside base_dir (symlinks resolved)."""

    base_dir = os.path.realpath(base_dir)
    target = os.path.realpath(target)
    return target == base_dir or target.startswith(base_dir + os.sep)


def is_repo_folder_name(name):
    """True for the folder name of a repository checkout ('git-roles')."""

    return name.startswith(REPO_PREFIX) and bool(REPO_NAME_RE.match(name[len(REPO_PREFIX):]))


def inside(root, *parts):
    """root joined with parts; raises ValueError if the result is not below root (e.g. through '..')."""

    root = os.path.normpath(root)
    path = os.path.normpath(os.path.join(root, *parts))
    if not path.startswith(root + os.sep):
        raise ValueError(f"{path} is outside of {root}")
    return path


def repo_dir(name):
    """The checkout folder of a repository by its name ('roles' → /var/lib/netpac/repos/git-roles)."""

    return inside(REPOS_ROOT, REPO_PREFIX + name)


def suggest_repo_name(repo_url, taken=()):
    """A name from the last part of the URL ('…/ansible-roles.git' → 'ansible-roles'), unique among taken."""

    last = (repo_url or "").rstrip("/").rsplit("/", 1)[-1]
    if last.endswith(".git"):
        last = last[:-4]
    name = re.sub(r"[^a-z0-9]+", "-", last.lower()).strip("-")[:40].strip("-") or "repo"
    candidate, number = name, 2
    while candidate in taken:
        suffix = f"-{number}"
        candidate = name[:40 - len(suffix)].strip("-") + suffix
        number += 1
    return candidate


def legacy_repo_name():
    """The repository that older paths starting with 'git/' point to, or None."""

    try:
        with open(os.path.join(REPOS_ROOT, LEGACY_ALIAS_FILE)) as f:
            name = f.read().strip()
    except OSError:
        return None
    return name if REPO_NAME_RE.match(name) else None


def repo_folders():
    """The checkouts that exist as [(folder name, path)], sorted."""

    try:
        names = os.listdir(REPOS_ROOT)
    except OSError:
        return []
    folders = []
    for name in names:
        path = os.path.join(REPOS_ROOT, name)
        if is_repo_folder_name(name) and os.path.isdir(path) and not os.path.islink(path):
            folders.append((name, path))
    return sorted(folders)


def repo_base(first_part):
    """The checkout a path starts in ('git-roles' or the old 'git'), or None for the local folder."""

    if first_part == "git":
        # older paths (history, reruns): 'git' stands for the repository the old checkout was moved to
        name = legacy_repo_name()
        first_part = REPO_PREFIX + name if name else ""
    if not is_repo_folder_name(first_part):
        return None
    base = inside(REPOS_ROOT, first_part)
    return base if os.path.isdir(base) else None


REQUIREMENTS_FOLDER = ".requirements"


def requirements_dir(folder):
    """Where the requirements of a repository are installed ('git-roles' → repos/.requirements/git-roles)."""

    return inside(REPOS_ROOT, REQUIREMENTS_FOLDER, folder)


def repo_folder_of(subpath):
    """The checkout folder ('git-roles') a UI path belongs to, also for old 'git/…' paths; None for local files."""

    first = subpath.partition("/")[0]
    if first == "git":
        name = legacy_repo_name()
        first = REPO_PREFIX + name if name else ""
    return first if is_repo_folder_name(first) and repo_base(first) else None


def resolve_repo_path(subpath, local_dir):
    """Maps a UI path (local, git-<name>/... or the old git/...) to (base_dir, real path); real path is None if unsafe."""

    first, _, rest = subpath.partition("/")
    checkout = repo_base(first)
    if checkout:
        base_dir = os.path.realpath(checkout)
        rel_path = rest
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
