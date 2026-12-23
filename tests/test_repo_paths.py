"""Paths of several Git repositories: folder names, names from URLs and the alias of the old 'git/' paths."""

import os

import pytest

from netpacapp.core import paths


@pytest.fixture
def repos(tmp_path, monkeypatch):
    root = tmp_path / "repos"
    root.mkdir()
    monkeypatch.setattr(paths, "REPOS_ROOT", str(root))
    for name in ("git-roles", "git-team-b"):
        (root / name / "site").mkdir(parents=True)
        (root / name / "site" / "play.yml").write_text("- hosts: all\n")
        (root / name / ".git").mkdir()
    local = tmp_path / "playbooks"
    local.mkdir()
    (local / "local.yml").write_text("")
    return root, local


@pytest.mark.parametrize("url, name", [
    ("https://gitlab.com/netz/ansible-roles.git", "ansible-roles"),
    ("https://gitlab.com/netz/Ansible_Roles/", "ansible-roles"),
    ("https://git.example.com/a.git", "a"),
    ("https://git.example.com/---.git", "repo"),
    ("https://git.example.com/" + "x" * 60, "x" * 40),
])
def test_names_come_from_the_url(url, name):
    assert paths.suggest_repo_name(url) == name


def test_suggested_names_are_unique():
    assert paths.suggest_repo_name("https://h/roles.git", {"roles"}) == "roles-2"
    assert paths.suggest_repo_name("https://h/roles.git", {"roles", "roles-2"}) == "roles-3"
    assert len(paths.suggest_repo_name("https://h/" + "y" * 40, {"y" * 40})) == 40


@pytest.mark.parametrize("name, ok", [("git-roles", True), ("git-a", True), ("git", False), ("git-", False),
                                      ("git--x", False), ("git-Roles", False), ("git-x-", False), ("roles", False)])
def test_repo_folder_names(name, ok):
    assert paths.is_repo_folder_name(name) is ok


def test_every_checkout_is_listed(repos):
    root, _ = repos
    (root / "not-a-repo").mkdir()
    (root / "git-link").symlink_to(root / "git-roles")
    assert [name for name, _ in paths.repo_folders()] == ["git-roles", "git-team-b"]


def test_paths_resolve_into_their_checkout(repos):
    root, local = repos
    assert paths.resolve_repo_path("git-roles/site/play.yml", str(local)) == \
        (str(root / "git-roles"), str(root / "git-roles" / "site" / "play.yml"))
    assert paths.resolve_repo_path("local.yml", str(local))[1] == str(local / "local.yml")
    assert paths.resolve_repo_path("git-unknown/x.yml", str(local))[1] == str(local / "git-unknown" / "x.yml")


def test_paths_stay_inside_their_checkout(repos):
    _, local = repos
    assert paths.resolve_repo_path("git-roles/../git-team-b/site/play.yml", str(local))[1] is None
    assert paths.resolve_repo_path("git-roles/.git/config", str(local))[1] is None


def test_old_git_paths_use_the_alias(repos):
    root, local = repos
    assert paths.resolve_repo_path("git/site/play.yml", str(local))[1] == str(local / "git" / "site" / "play.yml")
    (root / paths.LEGACY_ALIAS_FILE).write_text("roles\n")
    assert paths.legacy_repo_name() == "roles"
    assert paths.resolve_repo_path("git/site/play.yml", str(local))[1] == str(root / "git-roles" / "site" / "play.yml")
    (root / paths.LEGACY_ALIAS_FILE).write_text("../etc\n")
    assert paths.legacy_repo_name() is None
    os.remove(root / paths.LEGACY_ALIAS_FILE)


def test_the_repository_of_a_path(repos):
    root, _ = repos
    assert paths.repo_folder_of("git-roles/site/play.yml") == "git-roles"
    assert paths.repo_folder_of("git-unknown/x.yml") is None
    assert paths.repo_folder_of("local.yml") is None
    assert paths.repo_folder_of("git/site/play.yml") is None
    (root / paths.LEGACY_ALIAS_FILE).write_text("team-b\n")
    assert paths.repo_folder_of("git/site/play.yml") == "git-team-b"
    assert paths.requirements_dir("git-roles") == str(root / ".requirements" / "git-roles")
    (root / ".requirements").mkdir()
    assert [name for name, _ in paths.repo_folders()] == ["git-roles", "git-team-b"]



def test_repository_folders_stay_below_their_root(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "REPOS_ROOT", str(tmp_path))
    assert paths.inside(str(tmp_path), "git-roles") == str(tmp_path / "git-roles")
    assert paths.repo_dir("roles") == str(tmp_path / "git-roles")
    for parts in (("..",), ("../etc",), ("a/../../b",), ("",), (".",)):
        with pytest.raises(ValueError):
            paths.inside(str(tmp_path), *parts)
    with pytest.raises(ValueError):
        paths.requirements_dir("../../etc")
