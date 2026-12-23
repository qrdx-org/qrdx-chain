"""
How this node's previous run ended, recorded by the run itself (docs/RUNBOOK.md, "A node that
restarts on its own").

A node killed from outside — the kernel's OOM killer, ``docker kill``, a crash in native code,
the host stopping — leaves nothing in its own log: the next start looked like any other, and
the public testnet restarted every 8–53 minutes for days with no cause anyone could read off
the node (docs/KNOWN_ISSUES.md). Now each run keeps a record beside the node's database, named
after it (qrdx.db: qrdx.run.json — several nodes' databases may share a directory):

  <db>.run.json   when it started, its last heartbeat (every 30 s: its memory, the container's
              memory limit and peak), and — once it stops on its own — how: ``clean`` (a
              shutdown), ``exception`` (an uncaught Python error, with it) or ``exit``.
  <db>.crash.log  faulthandler's report of a fatal signal (a segfault, an abort): which thread
              was where. Kept as <db>.crash.prev.log by the next start.

The next start reads them. A record with no ``stopped`` means the process was killed or crashed
without a word: its last heartbeat says when, its memory against the limit says whether memory
was why, and the crash report says whether native code crashed. The verdict is logged at startup
and served on /healthz ("previous_run") and /metrics (qrdx_previous_run_*), so it can be read
from outside, without the host's logs. Node-local, never consensus.
"""

from __future__ import annotations

import atexit
import faulthandler
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional

from ..logger import get_logger

logger = get_logger(__name__)

RECORD = ".run.json"
CRASH = ".crash.log"
PREVIOUS_CRASH = ".crash.prev.log"
HEARTBEAT_SECONDS = 30.0
# Memory this close to the limit at the last heartbeat: the likeliest killer is the OOM killer.
NEAR_LIMIT = 0.85

_base: Optional[str] = None  # the database's path without its extension
_record: Dict[str, Any] = {}
_previous: Optional[Dict[str, Any]] = None
_crash_file = None
_hooked = False


def _path(suffix: str) -> str:
    return (_base or "qrdx") + suffix


def _write() -> None:
    if _base is None:
        return
    tmp = _path(RECORD + ".tmp")
    try:
        with open(tmp, "w") as fh:
            json.dump(_record, fh)
        os.replace(tmp, _path(RECORD))
    except OSError as e:
        logger.debug(f"[run-record] cannot write {RECORD}: {e}")


def _read_int(path: str) -> Optional[int]:
    try:
        with open(path) as fh:
            text = fh.read().strip()
        return int(text) if text.isdigit() else None
    except (OSError, ValueError):
        return None


def memory() -> Dict[str, Optional[int]]:
    """This process's resident memory and the anonymous part of it (the database is mapped
    into memory: its pages count as resident, but the kernel reclaims them before it kills),
    and the container's (cgroup) memory limit and peak."""
    resident = anon = None
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                key, _, value = line.partition(":")
                if key in ("VmRSS", "RssAnon"):
                    kib = int(value.split()[0]) * 1024
                    if key == "VmRSS":
                        resident = kib
                    else:
                        anon = kib
    except (OSError, ValueError, IndexError):
        pass
    limit = _read_int("/sys/fs/cgroup/memory.max") or _read_int(
        "/sys/fs/cgroup/memory/memory.limit_in_bytes"
    )
    if limit is not None and limit >= 1 << 60:  # cgroup v1's "no limit"
        limit = None
    peak = _read_int("/sys/fs/cgroup/memory.peak") or _read_int(
        "/sys/fs/cgroup/memory/memory.max_usage_in_bytes"
    )
    return {
        "resident_bytes": resident,
        "anon_bytes": anon,
        "memory_limit_bytes": limit,
        "cgroup_peak_bytes": peak,
    }


_FRAME = re.compile(r'^\s*File "(?P<path>.+)", line (?P<line>\d+) in (?P<func>.+)$')
_SITE_DEPTH = 6  # frames kept: the innermost, and enough callers to say what it was doing


def _short(path: str) -> str:
    """A frame's file, as the source tree or the package names it."""
    for marker in ("/site-packages/", "/dist-packages/"):
        if marker in path:
            return path.split(marker, 1)[1]
    for marker in ("/qrdx/", "/integration_tests/", "/scripts/"):
        if marker in path:
            return marker.strip("/") + "/" + path.split(marker, 1)[1]
    return path.rsplit("/", 1)[-1]


def crash_site(crash: str) -> Dict[str, Any]:
    """Where a fatal signal struck, from faulthandler's report (the crash log): the signal, and
    the frames of the thread it struck, innermost first. A thread running no Python — the
    native module's own (the transport, the store's sync, its worker pool) or a C library's —
    has no "Current thread" in the report: ``native_thread`` says so. A Python thread that was
    inside a native call shows the Python frame that made the call."""
    lines = crash.splitlines()
    first = next((line.strip() for line in lines if line.strip()), "")
    signal = first.split("Fatal Python error:", 1)[-1].strip() if first else ""
    frames: List[str] = []
    current = False
    for line in lines:
        if line.startswith("Current thread "):
            current = True
            continue
        if not current:
            continue
        m = _FRAME.match(line)
        if m is None:
            if frames or not line.strip() or not line.startswith(" "):
                break
            continue
        if len(frames) < _SITE_DEPTH:
            frames.append(f"{_short(m['path'])}:{m['line']} {m['func'].strip()}")
    out: Dict[str, Any] = {"signal": signal, "where": frames}
    if first and not current:
        out["native_thread"] = True
    return out


def verdict(previous: Optional[Dict[str, Any]], crash: str = "") -> Optional[Dict[str, Any]]:
    """What a previous run's record (and its crash log) say about how it ended; None for a
    first start."""
    if not previous:
        return None
    started = float(previous.get("started") or 0)
    beat = float(previous.get("heartbeat") or started)
    out: Dict[str, Any] = {
        "pid": previous.get("pid"),
        "version": previous.get("version"),
        "uptime_s": round(max(0.0, beat - started), 1),
        "last_heartbeat": beat,
        "peak_resident_bytes": previous.get("peak_resident_bytes"),
        "peak_anon_bytes": previous.get("peak_anon_bytes"),
        "memory_limit_bytes": previous.get("memory_limit_bytes"),
    }
    stopped = previous.get("stopped")
    if stopped:
        out["how"] = stopped.get("how", "exit")
        out["detail"] = stopped.get("detail", "")
        out["uptime_s"] = round(max(0.0, float(stopped.get("at") or beat) - started), 1)
        return out
    out["how"] = "killed"
    first = next((line.strip() for line in crash.splitlines() if line.strip()), "")
    limit = previous.get("memory_limit_bytes")
    anon = int(previous.get("peak_anon_bytes") or previous.get("anon_bytes") or 0)
    if first:
        out["how"] = "crashed"
        site = crash_site(crash)
        out.update(site)
        if site["where"]:
            out["detail"] = f"{first[:200]}, in {site['where'][0]}"
        elif site.get("native_thread"):
            out["detail"] = f"{first[:200]}, in a thread running no Python (native code)"
        else:
            out["detail"] = first[:300]
    elif limit and anon >= NEAR_LIMIT * int(limit):
        out["detail"] = (
            f"killed without a word, its own memory at {anon / 2**20:.0f} MiB of a "
            f"{int(limit) / 2**20:.0f} MiB limit: most likely the OOM killer"
        )
    else:
        out["detail"] = (
            "killed without a word (SIGKILL — `docker kill`, a restart policy, the OOM killer — "
            "or the host stopped); its memory was not near a limit at its last heartbeat"
        )
    return out


def begin(database: str, version: str = "") -> Optional[Dict[str, Any]]:
    """At startup: read how the previous run of the node with this ``database`` ended, start
    this run's record beside it, and send fatal signals' reports to its crash log. Returns the
    previous run's verdict (None on a first start)."""
    global _base, _record, _previous, _crash_file, _hooked
    _base = os.path.splitext(os.path.abspath(database))[0]
    os.makedirs(os.path.dirname(_base) or ".", exist_ok=True)
    previous: Optional[Dict[str, Any]] = None
    try:
        with open(_path(RECORD)) as fh:
            previous = json.load(fh)
    except (OSError, ValueError):
        previous = None
    crash = ""
    try:
        if os.path.getsize(_path(CRASH)) > 0:
            os.replace(_path(CRASH), _path(PREVIOUS_CRASH))
            with open(_path(PREVIOUS_CRASH), errors="replace") as fh:
                crash = fh.read()
    except OSError:
        pass
    _previous = verdict(previous, crash)
    unclean = int((previous or {}).get("unclean_exits") or 0)
    if _previous and _previous["how"] in ("killed", "crashed", "exception"):
        unclean += 1
    now = time.time()
    mem = memory()
    _record = {
        "pid": os.getpid(),
        "version": version,
        "started": now,
        "heartbeat": now,
        **mem,
        "peak_resident_bytes": mem.get("resident_bytes"),
        "peak_anon_bytes": mem.get("anon_bytes"),
        "unclean_exits": unclean,
    }
    _write()
    try:
        crash_file = open(_path(CRASH), "w")
        faulthandler.enable(file=crash_file, all_threads=True)
        if _crash_file is not None:
            _crash_file.close()
        _crash_file = crash_file
    except OSError as e:
        logger.debug(f"[run-record] no crash log: {e}")
    if not _hooked:  # (once a process: a test may start several nodes' records)
        _hooked = True
        atexit.register(stopped, "exit", "the interpreter exited")
        previous_hook = sys.excepthook

        def hook(kind, value, tb):  # an uncaught error on the main thread ends the process
            stopped("exception", f"{kind.__name__}: {value}"[:500])
            previous_hook(kind, value, tb)

        sys.excepthook = hook
    if _previous is not None:
        line = (
            f"[startup] previous run (pid {_previous['pid']}, up {_previous['uptime_s']:.0f}s) "
            f"ended: {_previous['how']}"
            + (f" — {_previous['detail']}" if _previous.get("detail") else "")
        )
        if _previous["how"] == "clean":
            logger.info(line)
        else:
            logger.warning(line + f" ({unclean} unclean exit(s) recorded)")
            if crash:  # (whole: the struck thread may be anywhere in it)
                logger.warning(f"[startup] crash report of the previous run:\n{crash[:64000]}")
    return _previous


def heartbeat() -> None:
    """Every HEARTBEAT_SECONDS: this run is alive, and its memory."""
    if _base is None or "stopped" in _record:
        return
    mem = memory()
    _record.update(mem, heartbeat=time.time())
    for key, peak in (("resident_bytes", "peak_resident_bytes"), ("anon_bytes", "peak_anon_bytes")):
        _record[peak] = max(int(_record.get(peak) or 0), int(mem.get(key) or 0))
    _write()


async def heartbeat_loop() -> None:
    import asyncio

    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        heartbeat()


def stopped(how: str, detail: str = "") -> None:
    """This run ends on its own (the first word counts: a shutdown's ``clean`` is not
    overwritten by the interpreter's exit after it)."""
    if _base is None or "stopped" in _record:
        return
    heartbeat()
    _record["stopped"] = {"how": how, "at": time.time(), "detail": detail}
    _write()


def summary() -> Dict[str, Any]:
    """For /healthz and /metrics: how the previous run ended, and how many ended uncleanly."""
    return {"previous_run": _previous, "unclean_exits": int(_record.get("unclean_exits") or 0)}
