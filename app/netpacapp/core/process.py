"""Runs NetPAC's own tools (git, pip, ansible-galaxy) with a time limit."""

import os
import signal
import subprocess
import time

TERMINATE_SECONDS = 5

# Web requests end after 300 seconds (gunicorn and nginx); tools started by a page must be done before
PAGE_TOOL_SECONDS = 240
LIST_SECONDS = 60


def signal_group(process, signum):
    """Sends a signal to a process and its child processes."""

    try:
        os.killpg(process.pid, signum)
    except ProcessLookupError:
        # already ended
        pass


def run_tool(args, env=None, timeout=PAGE_TOOL_SECONDS, cwd=None):
    """Runs a program and returns a CompletedProcess; after the time limit it is stopped and counts as failed.

    It is asked to stop first (SIGTERM), so git can remove its lock files; subprocess.run() would kill it.
    """

    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", errors="replace", env=env, cwd=cwd, start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        signal_group(process, signal.SIGTERM)
        try:
            stdout, stderr = process.communicate(timeout=TERMINATE_SECONDS)
        except subprocess.TimeoutExpired:
            signal_group(process, signal.SIGKILL)
            stdout, stderr = process.communicate()
        message = f"{stderr.strip()}\nStopped: not finished within {round(timeout)} seconds".strip()
        return subprocess.CompletedProcess(args, process.returncode or -signal.SIGTERM, stdout, message)
    except BaseException:
        signal_group(process, signal.SIGKILL)
        process.wait()
        raise


def run_for_each(names, command, env=None, seconds=PAGE_TOOL_SECONDS):
    """Runs command(name) for every name within a common time limit.

    Returns (names that worked, {name: error}, names not started because the time was over).
    """

    done, failed = [], {}
    deadline = time.monotonic() + seconds
    for index, name in enumerate(names):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return done, failed, list(names[index:])
        result = run_tool(command(name), env=env, timeout=remaining)
        if result.returncode == 0:
            done.append(name)
        else:
            failed[name] = result.stderr
    return done, failed, []
