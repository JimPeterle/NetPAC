import os
import sys
import time

import pytest

from netpacapp.core import process
from netpacapp.core.process import run_for_each, run_tool


def python(code):
    return ["-c", code]


def test_result_of_a_tool():
    result = run_tool(sys.executable, python("import sys; print('out'); sys.stderr.buffer.write(b'Stra\\xdfe'); sys.exit(3)"))
    assert (result.returncode, result.stdout) == (3, "out\n") and result.stderr == "Stra\ufffde"


def test_missing_tool():
    with pytest.raises(FileNotFoundError):
        run_tool("/nonexistent/tool", [])


def test_tool_can_clean_up_at_the_time_limit(tmp_path):
    lock = tmp_path / "index.lock"
    lock.write_text("")
    code = (f"import os, signal, sys, time\ndef stop(*a):\n    os.remove({str(lock)!r}); sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, stop); print('ready', flush=True); time.sleep(60)")
    result = run_tool(sys.executable, python(code), timeout=2)
    assert result.returncode != 0 and "not finished within 2 seconds" in result.stderr
    assert result.stdout == "ready\n" and not lock.exists()


def test_tool_that_ignores_the_signal_is_killed_with_its_children(monkeypatch):
    monkeypatch.setattr(process, "TERMINATE_SECONDS", 1)
    ignore = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    code = (f"{ignore}import subprocess, sys; p = subprocess.Popen([sys.executable, '-c', {ignore + 'time.sleep(60)'!r}]); "
            "print(p.pid, flush=True); time.sleep(60)")
    started = time.monotonic()
    result = run_tool(sys.executable, python(code), timeout=2)
    assert result.returncode != 0 and time.monotonic() - started < 20
    child = int(result.stdout)
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("the child process is still running")


def test_run_for_each_reports_failures():
    codes = {"good": "pass", "bad": "import sys; sys.exit('no such package')", "other": "pass"}
    done, failed, skipped = run_for_each(list(codes), sys.executable, lambda name: python(codes[name]))
    assert done == ["good", "other"] and failed == {"bad": "no such package\n"} and skipped == []


def test_run_for_each_stops_at_the_time_limit():
    done, failed, skipped = run_for_each(["slow", "next"], sys.executable, lambda name: python("import time; time.sleep(60)"), seconds=1)
    assert done == [] and list(failed) == ["slow"] and skipped == ["next"]
