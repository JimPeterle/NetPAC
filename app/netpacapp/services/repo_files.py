"""Lists the files of the scripts and playbooks folders and of the Git checkouts (no symlinks out, no .git)."""

import os
from datetime import datetime

from netpacapp.core.paths import is_in_git_metadata, is_safe_path, repo_folders, resolve_repo_path


def is_listable(path, base_dir):
    """Returns True if a file may be shown in lists (no symlink out of the folder or into .git)."""

    real = os.path.realpath(path)
    return is_safe_path(real, base_dir) and not is_in_git_metadata(real, os.path.realpath(base_dir))


def list_repo_files(local_dir, extensions):
    """Lists all matching files of a folder and of the Git checkouts (prefixed 'git-<name>/')."""

    result = []
    roots = [(local_dir, "")] + [(path, name + "/") for name, path in repo_folders()]

    for base, prefix in roots:
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d != '.git']
            for file in files:
                full_path = os.path.join(root, file)
                if file.endswith(extensions) and is_listable(full_path, base):
                    result.append(prefix + os.path.relpath(full_path, base))
    return sorted(result)


def file_entry(full_path, name, path, extensions=None):
    """Returns name, path and details (item count or size, last change) of a file or folder."""

    is_dir = os.path.isdir(full_path)
    entry = {"name": name, "path": path, "is_dir": is_dir, "count": None, "size": None, "modified": None}
    try:
        entry["modified"] = datetime.fromtimestamp(os.stat(full_path).st_mtime)
        if is_dir:
            entry["count"] = len([n for n in os.listdir(full_path)
                                  if n != '.git' and (extensions is None or n.endswith(extensions)
                                                      or os.path.isdir(os.path.join(full_path, n)))])
        else:
            entry["size"] = os.path.getsize(full_path)
    except OSError:
        # the file vanished or can't be read, it is listed without details
        pass
    return entry


def sort_entries(entries):
    """Sorts folders first, then files, each alphabetically."""

    return sorted(entries, key=lambda e: (not e["is_dir"], e["name"].lower()))


def repo_file_entries(local_dir, extensions):
    """Like list_repo_files(), but with details for each file (for the search lists)."""

    entries = []
    for rel in list_repo_files(local_dir, extensions):
        full = resolve_repo_path(rel, local_dir)[1]
        if full:
            entries.append(file_entry(full, rel, rel))
    return entries


def list_dir_entries(target, subpath, base_dir, extensions):
    """Lists the folders and the files with the given extensions of one folder for the file browser."""

    entries = []
    for name in (os.listdir(target) if os.path.isdir(target) else []):
        full = os.path.join(target, name)
        if name == '.git' or not is_listable(full, base_dir):
            continue
        if not os.path.isdir(full) and not name.endswith(extensions):
            continue
        entries.append(file_entry(full, name, os.path.join(subpath, name) if subpath else name, extensions))
    return sort_entries(entries)


def repo_folder_entries(extensions=None):
    """The Git checkouts as folder entries for the top level of the file lists."""

    return [dict(file_entry(path, name, name, extensions), repo=True) for name, path in repo_folders()]

