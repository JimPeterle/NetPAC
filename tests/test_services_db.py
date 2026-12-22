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
from netpacapp.services import executor, git_jobs, job_runner, scheduling, update_jobs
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


def run_git_job(monkeypatch, repo, branch="main"):
    """Queues a Git sync job for the test repository and runs it like the executor does; returns (status, output)."""

    monkeypatch.setattr(git_jobs, "GIT_DIR", str(repo[1]))
    monkeypatch.setattr(git_jobs, "load_git_config", lambda: {"repo_url": str(repo[0]), "branch": branch})
    conn = get_db()
    try:
        with conn.cursor() as cur:
            job_id, new = git_jobs.queue_git_sync(cur, "admin", "manual")
        conn.commit()
    finally:
        conn.close()
    assert new
    git_jobs.run_git_sync_job(job_id)
    return execute("SELECT status, output, job_type FROM history_jobs WHERE job_id = %s", (job_id,))[0][0]


def test_git_sync_job_shows_what_changed(monkeypatch, repo):
    try:
        status, output, job_type = run_git_job(monkeypatch, repo)
        assert (status, job_type) == ("completed", "git")
        assert "Repository cloned" in output and f"Repository: {repo[0]}" in output

        status, output, _ = run_git_job(monkeypatch, repo)
        assert status == "completed" and "Already up to date" in output

        commit(repo[0], "new interface names")
        status, output, _ = run_git_job(monkeypatch, repo)
        assert status == "completed" and "1 new commit(s)" in output and "new interface names" in output

        status, output, _ = run_git_job(monkeypatch, repo, branch="nope")
        assert status == "failed" and "ERROR: Git sync failed" in output
    finally:
        execute("DELETE FROM history_jobs WHERE job_type = 'git'")


def test_only_one_git_sync_waits_at_a_time():
    conn = get_db()
    try:
        with conn.cursor() as cur:
            first = git_jobs.queue_git_sync(cur, "admin", "manual")
            second = git_jobs.queue_git_sync(cur, "admin", "automatic")
        conn.commit()
        assert first[1] and second == (first[0], False)
    finally:
        conn.close()
        execute("DELETE FROM history_jobs WHERE job_type = 'git'")


def test_automatic_sync_waits_for_its_interval(monkeypatch):
    config = {"repo_url": "https://git.example.com/a.git", "branch": "main", "auto_sync_minutes": 60}
    monkeypatch.setattr(git_jobs, "load_git_config", lambda: config)
    try:
        job_id = git_jobs.queue_auto_sync()
        assert job_id and git_jobs.queue_auto_sync() is None
        assert execute("SELECT user_id, variables FROM history_jobs WHERE job_id = %s", (job_id,))[0][0] == \
            ("scheduler", '{"trigger": "automatic"}')
        execute("UPDATE history_jobs SET status = 'completed', started_at = NOW() - INTERVAL 30 MINUTE WHERE job_id = %s", (job_id,))
        assert git_jobs.queue_auto_sync() is None
        execute("UPDATE history_jobs SET started_at = NOW() - INTERVAL 61 MINUTE WHERE job_id = %s", (job_id,))
        assert git_jobs.queue_auto_sync() not in (None, job_id)
        execute("DELETE FROM history_jobs WHERE job_type = 'git'")
        config["auto_sync_minutes"] = 0
        assert git_jobs.queue_auto_sync() is None
    finally:
        execute("DELETE FROM history_jobs WHERE job_type = 'git'")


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
