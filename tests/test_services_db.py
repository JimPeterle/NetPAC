"""Git sync, job output, executor and schedules (runs on GitHub Actions together with test_pages.py)."""

import os
import subprocess
import sys
import time
from datetime import datetime, timedelta

import pytest

if os.environ.get("NETPAC_TEST_PAGES") != "1":
    pytest.skip("needs a database and config/secret.env (runs on GitHub Actions)", allow_module_level=True)

from netpacapp.core.config import SCRIPTS_DIR
from netpacapp.core.db import get_db, run_startup_migrations
from netpacapp.core import paths
from netpacapp.services import executor, git_jobs, git_repos, git_sync, job_runner, scheduling, update_jobs
from netpacapp.services.git_sync import build_git_env, sync_repository
from netpacapp.services.job_runner import EXECUTOR_JOBS, stream_job_output


def execute(sql, params=None):
    """Runs one statement and returns (rows, last id)."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall(), cur.lastrowid
    finally:
        conn.close()


@pytest.fixture(scope="module", autouse=True)
def migrated():
    run_startup_migrations()


# --------------------
#   Git sync
# --------------------
def git(folder, *args):
    subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args], cwd=folder, check=True,
                   capture_output=True)


def commit(folder, text, *args):
    (folder / "play.yml").write_text(text)
    git(folder, "add", ".")
    git(folder, "commit", "-m", text, *args)


@pytest.fixture
def repo(tmp_path):
    """A repository with the branches main and dev; returns (repository, folder for the checkout)."""

    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init")
    git(upstream, "checkout", "-b", "main")
    commit(upstream, "stable")
    git(upstream, "checkout", "-b", "dev")
    (upstream / "only_dev.yml").write_text("x")
    commit(upstream, "experimental")
    git(upstream, "checkout", "main")
    return upstream, tmp_path / "checkout"


def sync(repo, branch):
    return sync_repository(str(repo[0]), branch, str(repo[1]), build_git_env(""))


def test_sync_follows_the_chosen_branch(repo):
    checkout = repo[1]
    for branch, content, dev_file in (("main", "stable", False), ("dev", "experimental", True), ("main", "stable", False)):
        assert sync(repo, branch)[0]
        assert (checkout / "play.yml").read_text() == content
        assert (checkout / "only_dev.yml").exists() == dev_file


def test_sync_after_a_force_push(repo):
    assert sync(repo, "main")[0]
    commit(repo[0], "rewritten", "--amend")
    assert sync(repo, "main") == (True, "")
    assert (repo[1] / "play.yml").read_text() == "rewritten"


def test_sync_keeps_files_changed_on_the_server(repo):
    assert sync(repo, "main")[0]
    (repo[1] / "own.yml").write_text("own")
    (repo[1] / "play.yml").write_text("edited")
    assert sync(repo, "main")[0]
    commit(repo[0], "new version")
    ok, error = sync(repo, "main")
    assert not ok and "play.yml" in error
    assert (repo[1] / "play.yml").read_text() == "edited" and (repo[1] / "own.yml").read_text() == "own"


def test_sync_recovers_from_a_conflict_of_an_older_version(repo):
    assert sync(repo, "main")[0]
    commit(repo[0], "theirs")
    commit(repo[1], "ours")
    with pytest.raises(subprocess.CalledProcessError):
        git(repo[1], "pull", "--no-rebase", "origin", "main")
    assert sync(repo, "main") == (True, "")
    assert (repo[1] / "play.yml").read_text() == "theirs"


def test_sync_of_a_missing_branch_fails(repo):
    assert sync(repo, "main")[0]
    ok, error = sync(repo, "nope")
    assert not ok and "nope" in error
    assert (repo[1] / "play.yml").read_text() == "stable"


@pytest.fixture
def repos_root(tmp_path, monkeypatch):
    """An empty folder for the checkouts; the rows of git_repos are removed afterwards."""

    root = tmp_path / "repos"
    root.mkdir()
    monkeypatch.setattr(paths, "REPOS_ROOT", str(root))
    yield root
    execute("DELETE FROM git_repos")
    execute("DELETE FROM history_jobs WHERE job_type = 'git'")


def add_repo(name, url, branch="main", auto=0, requirements=False):
    execute("INSERT INTO git_repos (name, repo_url, branch, auto_sync_minutes, install_requirements) VALUES (%s, %s, %s, %s, %s)",
            (name, url, branch, auto, requirements))


def run_git_job(name):
    """Queues the sync of a repository and runs it like the executor does; returns (status, output, job type)."""

    conn = get_db()
    try:
        with conn.cursor() as cur:
            job_id, new = git_jobs.queue_git_sync(cur, "admin", "manual", name)
        conn.commit()
    finally:
        conn.close()
    assert new
    git_jobs.run_git_sync_job(job_id, name)
    return execute("SELECT status, output, job_type FROM history_jobs WHERE job_id = %s", (job_id,))[0][0]


def test_git_sync_job_shows_what_changed(repos_root, repo):
    add_repo("roles", str(repo[0]))
    status, output, job_type = run_git_job("roles")
    assert (status, job_type) == ("completed", "git")
    assert "Repository cloned" in output and f"Repository: {repo[0]}" in output and "Folder: git-roles" in output
    assert (repos_root / "git-roles" / "play.yml").read_text() == "stable"

    status, output, _ = run_git_job("roles")
    assert status == "completed" and "Already up to date" in output

    commit(repo[0], "new interface names")
    status, output, _ = run_git_job("roles")
    assert status == "completed" and "1 new commit(s)" in output and "new interface names" in output

    execute("UPDATE git_repos SET branch = 'nope' WHERE name = 'roles'")
    status, output, _ = run_git_job("roles")
    assert status == "failed" and "ERROR: Git sync failed" in output

    status, output, _ = run_git_job("gone")
    assert status == "failed" and "'gone' no longer exists" in output


def test_requirements_are_installed_for_the_repository_only(repos_root, repo, monkeypatch):
    (repo[0] / "collections").mkdir()
    (repo[0] / "collections" / "requirements.yml").write_text("collections: [cisco.ios]\n")
    commit(repo[0], "requirements")
    calls, results = [], [0]
    real_run_tool = git_jobs.run_tool

    def fake_run_tool(program, args, **kwargs):
        if program != git_jobs.ANSIBLE_GALAXY:
            return real_run_tool(program, args, **kwargs)
        calls.append((args, kwargs["env"].get("GIT_CONFIG_KEY_0")))
        return subprocess.CompletedProcess(args, results[0], "Installing cisco.ios\n", "" if not results[0] else "no network\n")

    monkeypatch.setattr(git_jobs, "run_tool", fake_run_tool)
    add_repo("roles", str(repo[0]))
    assert "Requirements" not in run_git_job("roles")[1] and calls == []

    execute("UPDATE git_repos SET install_requirements = 1")
    results[0] = 1
    status, output, _ = run_git_job("roles")
    assert status == "failed" and "ERROR: collections/requirements.yml (collections) could not be installed" in output
    assert "no network" in output
    results[0] = 0
    status, output, _ = run_git_job("roles")
    assert status == "completed" and "collections/requirements.yml: installed" in output
    status, output, _ = run_git_job("roles")
    assert status == "completed" and "unchanged, not installed again" in output

    state = repos_root / ".requirements" / "git-roles"
    assert [args for args, _ in calls] == [["collection", "install", "-r", str(repos_root / "git-roles" / "collections" /
                                            "requirements.yml"), "-p", str(state / "collections")]] * 2
    assert calls[0][1] is None  # the local test repository has no token
    assert (state / "installed.json").exists()


def test_the_token_only_goes_to_the_repositorys_server():
    env = git_sync.build_galaxy_env("secret", "https://gitlab.example.com:8443/net/roles.git")
    assert env["GIT_CONFIG_KEY_0"] == "http.https://gitlab.example.com:8443/.extraHeader"
    assert env["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")
    assert "GIT_CONFIG_KEY_0" not in git_sync.build_galaxy_env("", "https://gitlab.example.com/net/roles.git")
    assert "GIT_CONFIG_KEY_0" not in git_sync.build_galaxy_env("secret", "http://gitlab.example.com/net/roles.git")
    assert git_sync.build_galaxy_env("", "")["GIT_ALLOW_PROTOCOL"] == "https:ssh", "no file:// or ext:: from requirements.yml"


def test_two_repositories_sync_side_by_side(repos_root, repo):
    add_repo("roles", str(repo[0]))
    add_repo("team-b", str(repo[0]), branch="dev")
    assert run_git_job("roles")[0] == run_git_job("team-b")[0] == "completed"
    assert not (repos_root / "git-roles" / "only_dev.yml").exists()
    assert (repos_root / "git-team-b" / "only_dev.yml").exists()
    assert [name for name, _ in paths.repo_folders()] == ["git-roles", "git-team-b"]
    last = git_jobs.last_git_syncs()
    assert set(last) == {"roles", "team-b"} and last["roles"]["status"] == "completed"


def test_only_one_sync_of_a_repository_waits_at_a_time(repos_root):
    add_repo("roles", "https://git.example.com/roles.git")
    add_repo("team-b", "https://git.example.com/team-b.git")
    conn = get_db()
    try:
        with conn.cursor() as cur:
            first = git_jobs.queue_git_sync(cur, "admin", "manual", "roles")
            second = git_jobs.queue_git_sync(cur, "admin", "automatic", "roles")
            other = git_jobs.queue_git_sync(cur, "admin", "manual", "team-b")
            every = git_jobs.queue_all_syncs(cur, "admin", "manual")
        conn.commit()
    finally:
        conn.close()
    assert first[1] and second == (first[0], False)
    assert other[1] and other[0] != first[0]
    assert every == [("roles", first[0], False), ("team-b", other[0], False)]
    assert execute("SELECT script_name FROM history_jobs WHERE job_id = %s", (other[0],))[0][0] == ("Git sync: team-b",)


def test_automatic_sync_waits_for_its_interval(repos_root):
    add_repo("roles", "https://git.example.com/roles.git", auto=60)
    add_repo("team-b", "https://git.example.com/team-b.git", auto=0)
    jobs = git_jobs.queue_auto_sync()
    assert len(jobs) == 1 and git_jobs.queue_auto_sync() == []
    job_id = jobs[0]
    assert execute("SELECT user_id, variables, script_name FROM history_jobs WHERE job_id = %s", (job_id,))[0][0] == \
        ("scheduler", '{"trigger": "automatic"}', "Git sync: roles")
    execute("UPDATE history_jobs SET status = 'completed', started_at = NOW() - INTERVAL 30 MINUTE WHERE job_id = %s", (job_id,))
    assert git_jobs.queue_auto_sync() == []
    execute("UPDATE history_jobs SET started_at = NOW() - INTERVAL 61 MINUTE WHERE job_id = %s", (job_id,))
    assert git_jobs.queue_auto_sync() not in ([], [job_id])
    execute("DELETE FROM history_jobs WHERE job_type = 'git'")
    execute("UPDATE git_repos SET auto_sync_minutes = 0")
    assert git_jobs.queue_auto_sync() == []


def test_the_old_repository_moves_to_its_new_folder(repos_root, repo, tmp_path, monkeypatch):
    old = tmp_path / "git"
    old.mkdir()
    git(tmp_path, "clone", "--branch", "main", str(repo[0]), str(old))
    config = tmp_path / "git_config.json"
    config.write_text('{"repo_url": "https://git.example.com/net/Ansible-Roles.git", "branch": "main", '
                      '"token_encrypted": "", "auto_sync_minutes": 15}')
    monkeypatch.setattr(git_repos, "GIT_DIR", str(old))
    monkeypatch.setattr(git_repos, "GIT_CONFIG_FILE", str(config))
    monkeypatch.setattr(git_sync, "GIT_CONFIG_FILE", str(config))
    execute("INSERT INTO playbook_templates (name, playbook_path) VALUES ('move-test', 'git/play.yml')")
    try:
        git_repos.migrate_git_layout()
        assert list(execute("SELECT name, repo_url, auto_sync_minutes FROM git_repos")[0]) == \
            [("ansible-roles", "https://git.example.com/net/Ansible-Roles.git", 15)]
        assert (repos_root / "git-ansible-roles" / "play.yml").read_text() == "stable"
        assert (repos_root / "git-ansible-roles" / ".git").is_dir()
        assert old.is_dir() and os.listdir(old) == []
        assert list(execute("SELECT playbook_path FROM playbook_templates WHERE name = 'move-test'")[0]) == \
            [("git-ansible-roles/play.yml",)]
        assert not config.exists() and (tmp_path / "git_config.json.migrated").exists()
        assert paths.resolve_repo_path("git/play.yml", str(tmp_path))[1] == str(repos_root / "git-ansible-roles" / "play.yml")
        # a second start changes nothing
        git_repos.migrate_git_layout()
        assert len(execute("SELECT name FROM git_repos")[0]) == 1
    finally:
        execute("DELETE FROM playbook_templates WHERE name = 'move-test'")


def test_update_job_shows_each_item_and_the_failures(monkeypatch):
    codes = {"good": "pass", "bad": "import sys; sys.exit('no such package')", "other": "pass"}
    monkeypatch.setattr(update_jobs, "update_steps", lambda task: (
        [(name, "1.0 → 2.0") for name in codes], sys.executable, lambda name: ["-c", codes[name]], "package(s)"))
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job_id, new = update_jobs.queue_update_job(cur, "admin", "pip")
            again = update_jobs.queue_update_job(cur, "admin", "pip")
        conn.commit()
        assert new and again == (job_id, False)
        update_jobs.run_update_job(job_id, "pip")
        status, output, name = execute("SELECT status, output, script_name FROM history_jobs WHERE job_id = %s", (job_id,))[0][0]
        assert (status, name) == ("failed", "Update Python packages")
        assert "[1/3] good 1.0 → 2.0 … ok" in output and "[2/3] bad 1.0 → 2.0 … FAILED" in output
        assert "no such package" in output and "[3/3] other" in output and "2 of 3 updated, 1 failed" in output
    finally:
        conn.close()
        execute("DELETE FROM history_jobs WHERE job_type = 'system'")


def test_cancelled_update_job_stops_before_the_next_item(monkeypatch):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job_id, _ = update_jobs.queue_update_job(cur, "admin", "galaxy")
        conn.commit()
    finally:
        conn.close()

    def cancel_after_first(name):
        execute("UPDATE history_jobs SET status = 'cancelled' WHERE job_id = %s", (job_id,))
        return ["-c", "pass"]

    monkeypatch.setattr(update_jobs, "update_steps", lambda task: (
        [("a.one", "1.0"), ("a.two", "1.0")], sys.executable, cancel_after_first, "collection(s)"))
    try:
        update_jobs.run_update_job(job_id, "galaxy")
        status, output = execute("SELECT status, output FROM history_jobs WHERE job_id = %s", (job_id,))[0][0]
        assert status == "cancelled" and "[1/2] a.one" in output and "a.two" not in output and "cancelled" in output
    finally:
        execute("DELETE FROM history_jobs WHERE job_type = 'system'")


def test_only_old_lock_files_are_removed(repo):
    assert sync(repo, "main")[0]
    lock = repo[1] / ".git" / "index.lock"
    lock.write_text("")
    assert not sync(repo, "main")[0] and lock.exists()
    old = time.time() - 3600
    os.utime(lock, (old, old))
    assert sync(repo, "main")[0] and not lock.exists()


# --------------------
#   Job output
# --------------------
def start_python(code, **kwargs):
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1,
                            start_new_session=True, **kwargs)


def test_jobs_accept_output_that_is_not_utf8(monkeypatch):
    path = os.path.join(SCRIPTS_DIR, "latin1_test.py")
    with open(path, "w") as f:
        f.write("import sys\nsys.stdout.buffer.write(b'Stra\\xdfe\\n')\n")
    monkeypatch.setattr(job_runner, "notify_job_finished", lambda job_id: None)
    _, job_id = execute("INSERT INTO history_jobs (script_name, user_id, target, status, started_at, job_type) "
                        "VALUES ('latin1_test.py', 'admin', '', 'running', NOW(), 'python')")
    try:
        job_runner.execute_script_background(job_id, "latin1_test.py", "", "{}", False, "", "", "")
        status, output = execute("SELECT status, output FROM history_jobs WHERE job_id = %s", (job_id,))[0][0]
        assert status == "completed" and "Stra\ufffde" in output
    finally:
        os.remove(path)
        execute("DELETE FROM history_jobs WHERE job_id = %s", (job_id,))


def test_process_is_stopped_when_reading_fails():
    process = start_python("import sys, time; sys.stdout.buffer.write(b'\\xdf\\n'); sys.stdout.flush(); time.sleep(60)",
                           text=True, encoding="utf-8")
    try:
        with pytest.raises(UnicodeDecodeError):
            stream_job_output(process, -1, lambda text: None)
        assert process.poll() is not None
    finally:
        EXECUTOR_JOBS.pop(-1, None)
        process.kill()


# --------------------
#   Executor
# --------------------
def test_one_job_that_cant_start_does_not_block_the_others(monkeypatch):
    # jobs left over by other tests would take the free slots
    execute("UPDATE history_jobs SET status = 'cancelled' WHERE status IN ('planned', 'running')")
    ids = [execute("INSERT INTO history_jobs (script_name, user_id, target, variables, status, started_at, job_type) "
                   "VALUES (%s, 'admin', '', '{}', 'planned', NOW(), 'python')", (f"start_{i}.py",))[1] for i in range(2)]
    tried = []

    def broken(job_id):
        tried.append(job_id)
        raise RuntimeError("database gone")

    monkeypatch.setattr(executor, "start_claimed_job", broken)
    monkeypatch.setattr(executor, "notify_job_finished", lambda job_id: None)
    try:
        executor.claim_next_jobs()
        assert set(ids) <= set(tried)
        assert not set(ids) & set(EXECUTOR_JOBS)
        executor.reap_stale_jobs()
        for job_id in ids:
            assert execute("SELECT status FROM history_jobs WHERE job_id = %s", (job_id,))[0][0][0] == "failed"
    finally:
        for job_id in ids:
            execute("DELETE FROM history_jobs WHERE job_id = %s", (job_id,))


# --------------------
#   Schedules
# --------------------
def next_weekdays(expression, count):
    """The weekdays of the next runs of a schedule."""

    trigger = scheduling.CronTrigger(timezone="UTC", **scheduling.parse_schedule(expression))
    run, days = datetime(2026, 12, 13, tzinfo=trigger.timezone), []  # a Sunday
    for _ in range(count):
        run = trigger.get_next_fire_time(None, run)
        days.append(run.strftime("%a"))
        run += timedelta(minutes=1)
    return days


def test_schedules_run_on_the_weekday_of_the_form():
    assert next_weekdays("0 3 * * 0", 2) == ["Sun", "Sun"]
    assert next_weekdays("0 3 * * 1", 1) == ["Mon"]
    assert next_weekdays("0 3 * * 1-5", 6) == ["Mon", "Tue", "Wed", "Thu", "Fri", "Mon"]


def test_run_missed_during_a_restart_is_caught_up():
    now = time.time()
    minute = now - now % 60
    assert scheduling.due_run_time("* * * * *", minute).timestamp() == minute
    assert scheduling.due_run_time("* * * * *", minute - 600) is None, "too late"
    assert scheduling.due_run_time("* * * * *", minute + 60) is None, "not due yet"
    assert scheduling.due_run_time("* * * * *", None) is None
    other_day = (datetime.now().weekday() + 4) % 7
    assert scheduling.due_run_time(f"* * * * {other_day}", minute) is None, "the schedule no longer runs on this day"


def test_registered_schedules_may_start_late():
    due = datetime.now(scheduling.scheduler.timezone).replace(microsecond=0) + timedelta(days=1)
    scheduling.register_schedule_job(987654, "x.py", "admin", "", "{}", "{}", False, "python", "0 3 * * 1", due=due)
    try:
        job = scheduling.scheduler.get_job("987654")
        assert job.misfire_grace_time == scheduling.SCHEDULE_GRACE_SECONDS and job.coalesce
        assert job.next_run_time == due
    finally:
        scheduling.scheduler.remove_job("987654")


def test_schedules_of_the_same_script_are_both_queued():
    schedules = []
    for target, variables in (("", '{"variable1": "a"}'), ("", '{"variable1": "A"}'), ("r1", "{}")):
        _, job_id = execute("INSERT INTO schedule_jobs (script_name, user_id, target, variables, is_active, "
                            "schedule_expression, job_type) VALUES ('twice.py', 'admin', %s, %s, 1, '0 3 * * *', 'python')",
                            (target, variables))
        schedules.append((job_id, target, variables))
    try:
        # the second round finds the jobs of the first one still queued
        for _ in range(2):
            for job_id, target, variables in schedules:
                scheduling.trigger_schedule_job(job_id, "twice.py", "admin", target, variables, "{}")
        queued = execute("SELECT target, variables FROM history_jobs WHERE script_name = 'twice.py' ORDER BY job_id")[0]
        assert list(queued) == [(target, variables) for _, target, variables in schedules]
    finally:
        execute("DELETE FROM history_jobs WHERE script_name = 'twice.py'")
        execute("DELETE FROM schedule_jobs WHERE script_name = 'twice.py'")


def test_skipped_schedule_is_recorded(monkeypatch):
    class BusyLock:
        """A database whose lock is taken."""

        def cursor(self):
            return self

        def execute(self, sql, params=None):
            assert "_LOCK" in sql, "nothing may be queued without the lock"

        def fetchone(self):
            return (0,)

        def close(self):
            pass

    entries = []
    monkeypatch.setattr(scheduling, "get_db", BusyLock)
    monkeypatch.setattr(scheduling, "audit", lambda action, *args, **kwargs: entries.append(action))
    scheduling.trigger_schedule_job(1, "x" * 200, "admin", "", "{}", "{}")
    assert entries == ["schedule.skipped"]
    assert len(scheduling.schedule_lock_name("x" * 200)) <= 64
