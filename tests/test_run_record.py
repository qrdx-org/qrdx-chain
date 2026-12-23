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
        "uvloop/__init__.py:3 run",
        "qrdx/store.py:120 commit",
        "events.py:88 _run",
    ]


def _native_report_available() -> bool:
    try:
        import qrdx_native
    except ImportError:
        return False
    return hasattr(qrdx_native, "crash_reporter")


native_report = pytest.mark.skipif(
    not _native_report_available(), reason="the native module's crash report (src/crash.rs)"
)


@native_report
def test_an_abort_on_a_native_thread_names_the_thread_and_its_stack(tmp_path):
    """The public testnet's node aborted on a thread running no Python (2026-12-23): its crash
    log could not say which thread, nor what it was doing. The native report can."""
    body = """
        import ctypes
        libc = ctypes.CDLL(None)
        t = ctypes.c_ulong()   # (a thread of C alone, calling abort)
        libc.pthread_create(ctypes.byref(t), None, ctypes.cast(libc.abort, ctypes.c_void_p), None)
        time.sleep(30)
    """
    assert _run(tmp_path, body) == -signal.SIGABRT
    prev, _ = _verdict(tmp_path)
    assert (
        prev["how"] == "crashed" and prev["native_thread"] and prev["thread"] == "an unnamed thread"
    )
    assert "abort (libc.so.6)" in prev["native_stack"]
    assert prev["detail"].startswith(
        "Fatal Python error: Aborted on an unnamed thread (native code)"
    )
    log = (tmp_path / "node.crash.prev.log").read_text()
    assert log.startswith("Native report: SIGABRT") and "Fatal Python error: Aborted" in log


@native_report
def test_an_assertion_says_what_failed(tmp_path):
    """An abort's reason — a failed assertion (MDBX's panics are assertions) or glibc's heap
    check — went to stderr alone, where a container's log rotates it away."""
    body = """
        import ctypes
        ctypes.CDLL(None).__assert_fail(b"page->flags & P_LEAF", b"mdbx.c", 4242, b"page_check")
    """
    assert _run(tmp_path, body) == -signal.SIGABRT
    prev, _ = _verdict(tmp_path)
    assert (
        "mdbx.c:4242: page_check: Assertion `page->flags & P_LEAF' failed." in prev["abort_message"]
    )
    assert prev["thread"] == "the main thread" and "native_thread" not in prev
    assert "Assertion `page->flags & P_LEAF' failed." in prev["detail"]


@native_report
def test_a_rust_panic_before_a_crash_is_reported(tmp_path):
    """A Rust panic that cannot unwind aborts; one that can still says what went wrong first."""
    body = """
        import qrdx_native
        try:   # (a persona of 16 bytes at most: Rust panics)
            qrdx_native.blake2b_person(b"", b"x" * 17)
        except BaseException:
            pass
        os.abort()
    """
    assert _run(tmp_path, body) == -signal.SIGABRT
    prev, _ = _verdict(tmp_path)
    panic = prev["rust_panic"]
    assert panic.startswith("thread '") and "assertion failed: persona.len() <= length" in panic
    assert (
        "blake2-0.10.6/src/lib.rs" in panic and "/registry/" not in panic and "1 this run" in panic
    )


@native_report
def test_the_modules_frames_are_named_from_its_symbol_table():
    """glibc names only the functions a library exports; the module's own — Rust's and MDBX's —
    are named at the next start from the module file, if it is still the one that crashed."""
    import qrdx_native._native as module

    path = os.path.realpath(module.__file__)
    lib = os.path.basename(path)
    functions = {name: at for at, _, name in run_record._elf_functions(path)}
    if not {"env_sync", "mdbx_env_sync_ex"} <= functions.keys():
        pytest.skip("MDBX's sync functions were inlined away in this build")
    st = os.stat(path)
    report = (
        "Native report: SIGSEGV on thread 'qrdx-store-sync' (thread id 9 of process 1)\n"
        "Native stack, innermost first:\n"
        f"  {path}(+0x{functions['env_sync'] + 4:x})[0x7f0000001000]\n"
        f"  {path}(+0x{functions['mdbx_env_sync_ex'] + 4:x})[0x7f0000002000]\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(start_thread+0x2f3)[0x7f0000003000]\n\n"
        "Fatal Python error: Segmentation fault\n\n"
        "Thread 0x01 (most recent call first):\n"
        '  File "/app/qrdx/node/main.py", line 10 in serve\n'
    )
    same = {"path": path, "size": st.st_size, "mtime": st.st_mtime}
    v = run_record.verdict({"started": 1, "heartbeat": 2, "native_module": same}, report)
    assert v["where"] == [
        f"env_sync ({lib})",
        f"mdbx_env_sync_ex ({lib})",
        "start_thread (libc.so.6)",
    ]
    assert v["detail"] == (
        f"Fatal Python error: Segmentation fault on native thread 'qrdx-store-sync', in env_sync ({lib})"
    )
    rebuilt = dict(same, size=st.st_size + 1)  # (not the file that crashed: offsets stay offsets)
    assert (
        run_record.crash_site(report, rebuilt)["where"][0]
        == f"{lib}+0x{functions['env_sync'] + 4:x}"
    )


def test_an_aborts_site_is_where_it_was_decided_not_how_it_was_carried_out():
    report = (
        "Native report: SIGABRT on thread 'qrdx-net' (thread id 9 of process 1)\n"
        "Abort message: python: malloc.c:4302: _int_free: Assertion `chunk' failed.\n"
        "Native stack, innermost first:\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(+0x8aeec)[0x1]\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(gsignal+0x12)[0x2]\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(abort+0xd3)[0x3]\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(__assert_fail+0x42)[0x4]\n"
        "  /lib/x86_64-linux-gnu/libc.so.6(free+0x73)[0x5]\n"
        "  /usr/lib/libfoo.so(+0x99)[0x6]\n"
        "[0x7]\n"
    )
    site = run_record.crash_site(report)
    assert site["signal"] == "SIGABRT" and site["thread"] == "qrdx-net" and site["native_thread"]
    assert site["where"] == ["free (libc.so.6)", "libfoo.so+0x99"]
    assert site["native_stack"][0] == "libc.so.6+0x8aeec" and len(site["native_stack"]) == 6


def test_rust_symbols_read_as_paths():
    demangle = run_record._demangle
    assert demangle("_ZN4core3ptr13drop_in_place17h0123456789abcdefE") == "core::ptr::drop_in_place"
    assert (
        demangle(
            "_ZN11qrdx_native5store5Inner6commit28_$u7b$$u7b$closure$u7d$$u7d$17h0123456789abcdefE"
        )
        == "qrdx_native::store::Inner::commit::{{closure}}"
    )
    assert demangle("mdbx_env_sync_ex") == "mdbx_env_sync_ex"


def test_memory_near_the_limit_points_at_the_oom_killer():
    gib = 2**30
    prev = {
        "pid": 7,
        "started": 100.0,
        "heartbeat": 700.0,
        "anon_bytes": int(1.9 * gib),
        "peak_anon_bytes": int(1.95 * gib),
        "memory_limit_bytes": 2 * gib,
    }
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
    assert run_record.begin(str(tmp_path / "node1.db"), "test") is None  # its first start
    prev = run_record.begin(str(tmp_path / "node0.db"), "test")
    assert prev["how"] == "clean"
