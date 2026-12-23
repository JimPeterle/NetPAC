"""Which requirement files of a checkout are installed after a Git sync, and where."""

import os

from netpacapp.core.requirements_rules import ansible_paths, install_dirs, load_marker, pending_requirements, save_marker


def checkout(tmp_path):
    git_dir, state_dir = tmp_path / "git-roles", tmp_path / "state"
    (git_dir / ".git").mkdir(parents=True)
    state_dir.mkdir()
    return git_dir, state_dir


def test_requirement_files_are_installed_into_the_repositorys_folders(tmp_path):
    git_dir, state_dir = checkout(tmp_path)
    (git_dir / "collections").mkdir()
    (git_dir / "roles").mkdir()
    (git_dir / "collections" / "requirements.yml").write_text("collections: [cisco.ios]\n")
    (git_dir / "roles" / "requirements.yml").write_text("- src: geerlingguy.ntp\n")
    collections_dir, roles_dir = install_dirs(str(state_dir))
    found = pending_requirements(str(git_dir), str(state_dir))
    assert [(rel, calls, changed) for rel, calls, _, changed in found] == [
        ("collections/requirements.yml",
         [["collection", "install", "-r", str(git_dir / "collections/requirements.yml"), "-p", collections_dir]], True),
        ("roles/requirements.yml", [["role", "install", "-r", str(git_dir / "roles/requirements.yml"), "-p", roles_dir]], True),
    ]

    save_marker(str(state_dir), {rel: digest for rel, _, digest, _ in found})
    assert [changed for *_, changed in pending_requirements(str(git_dir), str(state_dir))] == [False, False]
    (git_dir / "roles" / "requirements.yml").write_text("- src: geerlingguy.ntp\n  version: 3.0.0\n")
    assert [changed for *_, changed in pending_requirements(str(git_dir), str(state_dir))] == [False, True]


def test_a_file_at_the_top_installs_what_it_lists(tmp_path):
    git_dir, state_dir = checkout(tmp_path)
    top = git_dir / "requirements.yml"

    def kinds():
        return [call[0] for call in pending_requirements(str(git_dir), str(state_dir))[0][1]]

    top.write_text("collections: [cisco.ios]\nroles: [{src: geerlingguy.ntp}]\n")
    assert kinds() == ["collection", "role"]
    top.write_text("collections: [cisco.ios]\n")
    assert kinds() == ["collection"]
    top.write_text("- src: geerlingguy.ntp\n")
    assert kinds() == ["role"]
    top.write_text("# nothing yet\n")
    assert kinds() == []


def test_links_out_of_the_checkout_are_ignored(tmp_path):
    git_dir, state_dir = checkout(tmp_path)
    outside = tmp_path / "outside.yml"
    outside.write_text("collections: []\n")
    (git_dir / "requirements.yml").symlink_to(outside)
    assert pending_requirements(str(git_dir), str(state_dir)) == []


def test_a_broken_marker_counts_as_empty(tmp_path):
    (tmp_path / "installed.json").write_text("not json")
    assert load_marker(str(tmp_path)) == {}


def test_playbooks_of_the_repository_use_its_folders_first(tmp_path):
    assert ansible_paths(str(tmp_path), "/c", "/r") == {}
    collections_dir, roles_dir = install_dirs(str(tmp_path))
    os.makedirs(collections_dir)
    assert ansible_paths(str(tmp_path), "/c", "/r") == {"ANSIBLE_COLLECTIONS_PATH": f"{collections_dir}:/c"}
    os.makedirs(roles_dir)
    assert ansible_paths(str(tmp_path), "/c", "/r")["ANSIBLE_ROLES_PATH"] == f"{roles_dir}:/r"
