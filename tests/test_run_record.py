"""
A node's record of how its previous run ended (qrdx/node/run_record.py): a run killed or crashed
from outside left nothing in its own log, so the public testnet's restarts could not be told
apart from its endpoints. Each case here is a real process ending that way.
"""

import json
import os
import signal
import subprocess
import sys
import textwrap

import pytest

from qrdx.node import run_record

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


def _run(tmp_path, body: str) -> int:
    """A process that starts a record in ``tmp_path`` and then ends as ``body`` makes it."""
    code = textwrap.dedent(f"""
        import os, signal, sys, time
        from qrdx.node import run_record
        run_record.begin({str(tmp_path / "node.db")!r}, "test")
        run_record.heartbeat()
    """) + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=120).returncode


def _verdict(tmp_path):
    out = run_record.begin(str(tmp_path / "node.db"), "test")
    return out, run_record.summary()["unclean_exits"]


def test_a_first_start_has_no_previous_run(tmp_path):
    assert _verdict(tmp_path) == (None, 0)
    record = json.loads((tmp_path / "node.run.json").read_text())
    assert record["pid"] == os.getpid() and "stopped" not in record


def test_a_shutdown_is_clean(tmp_path):
    assert _run(tmp_path, 'run_record.stopped("clean", "shut down")') == 0
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "clean" and prev["detail"] == "shut down" and unclean == 0


def test_an_uncaught_exception_is_recorded(tmp_path):
    assert _run(tmp_path, 'raise RuntimeError("database disk image is malformed")') != 0
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "exception" and "malformed" in prev["detail"] and unclean == 1


def test_a_kill_leaves_no_word_but_the_record_says_so(tmp_path):
    assert _run(tmp_path, "os.kill(os.getpid(), signal.SIGKILL)") == -signal.SIGKILL
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "killed" and "not near a limit" in prev["detail"] and unclean == 1


def test_a_native_crash_leaves_its_report(tmp_path):
    assert _run(tmp_path, "os.kill(os.getpid(), signal.SIGSEGV)") == -signal.SIGSEGV
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "crashed" and "Segmentation fault" in prev["detail"]
    assert (tmp_path / "node.crash.prev.log").read_text().count("Segmentation fault")
    assert unclean == 1


def test_an_abort_says_where_it_struck(tmp_path):
    """SIGABRT (a C library's assertion, the allocator finding its heap corrupted, a Rust panic
    that cannot unwind): the record names the Python frames that were running."""
    body = """
        def commit_block():
            os.abort()
        def import_block():
            commit_block()
        import_block()
    """
    assert _run(tmp_path, body) == -signal.SIGABRT
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "crashed" and prev["signal"] == "Aborted" and unclean == 1
    assert prev["where"][0].endswith(" commit_block") and prev["where"][1].endswith(" import_block")
    assert prev["detail"].startswith("Fatal Python error: Aborted, in ")
    assert "native_thread" not in prev


def test_an_abort_on_another_python_thread_names_that_thread(tmp_path):
    body = """
        import threading
        def sync_store():
            os.abort()
        threading.Thread(target=lambda: time.sleep(30), daemon=True).start()
        t = threading.Thread(target=sync_store)
        t.start()
        t.join()
    """
    assert _run(tmp_path, body) == -signal.SIGABRT
    prev, _ = _verdict(tmp_path)
    assert prev["where"][0].endswith(" sync_store")


def test_a_crash_site_on_a_native_thread():
    """A thread running no Python has no "Current thread" in the report."""
    report = (
        "Fatal Python error: Aborted\n\n"
        "Thread 0x00007f (most recent call first):\n"
        '  File "/app/qrdx/node/main.py", line 10 in serve\n'
    )
    site = run_record.crash_site(report)
    assert site == {"signal": "Aborted", "where": [], "native_thread": True}
    v = run_record.verdict({"started": 1, "heartbeat": 2}, report)
    assert "a thread running no Python" in v["detail"]


def test_frames_are_named_as_the_tree_names_them():
    report = (
        "Fatal Python error: Segmentation fault\n\n"
        "Current thread 0x01 (most recent call first):\n"
        '  File "/usr/local/lib/python3.12/site-packages/uvloop/__init__.py", line 3 in run\n'
        '  File "/app/qrdx/store.py", line 120 in commit\n'
        '  File "/usr/local/lib/python3.12/asyncio/events.py", line 88 in _run\n'
        "\nExtension modules: x (total: 1)\n"
    )
    assert run_record.crash_site(report)["where"] == [
        "uvloop/__init__.py:3 run", "qrdx/store.py:120 commit", "events.py:88 _run",
    ]


def test_memory_near_the_limit_points_at_the_oom_killer():
    gib = 2**30
    prev = {"pid": 7, "started": 100.0, "heartbeat": 700.0, "anon_bytes": int(1.9 * gib),
            "peak_anon_bytes": int(1.95 * gib), "memory_limit_bytes": 2 * gib}
    out = run_record.verdict(prev)
    assert out["how"] == "killed" and "OOM killer" in out["detail"] and out["uptime_s"] == 600
    prev["peak_anon_bytes"] = prev["anon_bytes"] = gib // 2
    assert "not near a limit" in run_record.verdict(prev)["detail"]


def test_unclean_exits_add_up_across_restarts(tmp_path):
    for _ in range(2):
        assert _run(tmp_path, "os.kill(os.getpid(), signal.SIGKILL)") == -signal.SIGKILL
    assert _run(tmp_path, 'run_record.stopped("clean")') == 0
    prev, unclean = _verdict(tmp_path)
    assert prev["how"] == "clean" and unclean == 2


def test_nodes_sharing_a_directory_keep_their_own_records(tmp_path):
    """Several nodes' databases in one directory (the test harnesses, testnet.sh): each reads
    only its own previous run — a running neighbour is no killed predecessor."""
    code = textwrap.dedent(f"""
        from qrdx.node import run_record
        run_record.begin({str(tmp_path / "node0.db")!r}, "test")
        run_record.stopped("clean", "shut down")
    """)
    assert subprocess.run([sys.executable, "-c", code], timeout=120).returncode == 0
    assert run_record.begin(str(tmp_path / "node1.db"), "test") is None   # its first start
    prev = run_record.begin(str(tmp_path / "node0.db"), "test")
    assert prev["how"] == "clean"
