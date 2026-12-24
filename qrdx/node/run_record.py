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
  <db>.crash.log  the report of a fatal signal (a segfault, an abort): the native module's
              (native/qrdx-native/src/crash.rs: the struck thread's name, an abort's message,
              the last Rust panic, the native stack), then faulthandler's (every Python thread's
              stack). Kept as <db>.crash.prev.log by the next start, which names the native
              module's frames from its symbol table.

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
import struct
import sys
import time
from bisect import bisect_right
from typing import Any, Dict, List, Optional, Tuple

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


_NATIVE = re.compile(
    r"^Native report: (?P<signal>\S+) on thread '(?P<thread>[^']*)' \((?P<how>[^)]*)\)"
)
_NATIVE_FRAME = re.compile(
    r"^\s+(?P<obj>[^(\[]*)(?:\((?P<sym>[^()]*?)(?:(?P<sign>[+-])0x(?P<off>[0-9a-fA-F]+))?\))?"
    r"\[0x(?P<addr>[0-9a-fA-F]+)\]\s*$"
)
_PANIC = re.compile(r"^Last Rust panic \((?P<when>[^)]*)\): (?P<text>.*)$")
_NATIVE_DEPTH = 24  # native frames kept
# How an abort is carried out, not where it was decided: left out of ``where``.
_ABORTING = re.compile(
    r"^(raise|abort|gsignal|pthread_kill|__pthread_kill\w*|__assert_fail\w*|__libc_message\w*|"
    r"malloc_printerr|__fortify_fail|__chk_fail|<?std::|<?core::|panic_abort::|rust_panic|__rust\w*)"
)
_RUST_ESCAPES = (
    ("$LT$", "<"),
    ("$GT$", ">"),
    ("$RF$", "&"),
    ("$BP$", "*"),
    ("$LP$", "("),
    ("$RP$", ")"),
    ("$C$", ","),
    ("$u20$", " "),
    ("$u22$", '"'),
    ("$u27$", "'"),
    ("$u2b$", "+"),
    ("$u3b$", ";"),
    ("$u5b$", "["),
    ("$u5d$", "]"),
    ("$u7b$", "{"),
    ("$u7d$", "}"),
    ("$u7e$", "~"),
)


def _demangle(name: str) -> str:
    """A Rust symbol's path (legacy mangling, rustc's default):
    ``_ZN4core3ptr13drop_in_place17h0123456789abcdefE`` is ``core::ptr::drop_in_place``."""
    if not (name.startswith("_ZN") and name.endswith("E")):
        return name
    parts, i, end = [], 3, len(name) - 1
    while i < end:
        j = i
        while j < end and name[j].isdigit():
            j += 1
        if j == i:
            return name
        n = int(name[i:j])
        parts.append(name[j : j + n])
        i = j + n
    if parts and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
        parts.pop()
    text = "::".join(p[1:] if p.startswith("_$") else p for p in parts)
    for escaped, char in _RUST_ESCAPES:
        text = text.replace(escaped, char)
    return text.replace("..", "::")


def _elf_functions(path: str) -> List[Tuple[int, int, str]]:
    """The functions in the symbol table of the ELF file at ``path`` (64-bit, little-endian;
    [] for anything else): (address, size, name), by address."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            return []
        (shoff,) = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
        sections = [
            struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)
        ]
        out = []
        for _, kind, _, _, offset, size, link, _, _, entsize in sections:
            if kind != 2 or not entsize:  # (SHT_SYMTAB)
                continue
            names = sections[link][4]
            for at in range(offset, offset + size, entsize):
                name, info, _, shndx, value, length = struct.unpack_from("<IBBHQQ", data, at)
                if info & 0xF == 2 and value and shndx:  # (a function, defined here)
                    end = data.index(b"\0", names + name)
                    out.append((value, length, data[names + name : end].decode("utf-8", "replace")))
        out.sort()
        return out
    except (OSError, ValueError, struct.error, IndexError):
        return []


def _same_module(module: Optional[Dict[str, Any]]) -> bool:
    """Whether the native module file a previous run recorded is the one on disk now (the
    previous run's frames can be named from it)."""
    if not module or not module.get("path"):
        return False
    try:
        st = os.stat(module["path"])
    except OSError:
        return False
    return st.st_size == module.get("size") and st.st_mtime == module.get("mtime")


def _native_frames(lines: List[str], module: Optional[Dict[str, Any]]) -> List[str]:
    """The native stack's frames, innermost first, as "function (library)": glibc names only
    the functions a library exports; the native module's own (Rust, and MDBX's C) are named
    from its symbol table when the file on disk is the one that crashed (``module``)."""
    path = module["path"] if module and _same_module(module) else None
    table = _elf_functions(path) if path else []
    starts = [t[0] for t in table]
    out: List[str] = []
    for n, line in enumerate(lines):
        m = _NATIVE_FRAME.match(line)
        if m is None:
            continue
        lib = (m["obj"] or "").rsplit("/", 1)[-1] or "?"
        name = m["sym"] or ""
        off = int(m["off"], 16) if m["off"] else None
        if off is not None and m["sign"] == "-":  # (before the symbol glibc found: unnamed)
            out.append(f"{_demangle(name) if name else lib}-0x{off:x} ({lib})")
            continue
        if not name and off is not None and table and m["obj"] == path:
            pc = off - 1 if n else off  # (a caller's frame is the address after its call)
            i = bisect_right(starts, pc) - 1
            if i >= 0 and (pc < table[i][0] + table[i][1] or not table[i][1]):
                name = table[i][2]
        if name:
            out.append(f"{_demangle(name)} ({lib})")
        else:
            out.append(f"{lib}+0x{off:x}" if off is not None else f"0x{m['addr']}")
        if len(out) >= _NATIVE_DEPTH:
            break
    return out


def _native_where(frames: List[str], abort: bool) -> List[str]:
    """The native frames that say where the signal struck: for an abort, from where it was
    decided (past raise, abort, the assertion and Rust's panic machinery, glibc's unnamed
    internals)."""
    i = 0
    while abort and i < len(frames):
        name, _, lib = frames[i].rpartition(" (")
        if name and not _ABORTING.match(name):
            break
        i += 1
    return frames[i : i + _SITE_DEPTH]


def _rust_path(text: str) -> str:
    """A Rust panic's source path as the crate names it (not cargo's registry)."""
    return re.sub(r"/\S*/registry/src/[^/]+/", "", text)


def crash_site(crash: str, module: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Where a fatal signal struck, from the crash log: the signal, and the frames of the
    thread it struck, innermost first. faulthandler reports Python threads: a thread running no
    Python — the native module's own (the transport, the store's flusher and MDBX's writer, the
    worker pool) or a C library's — has no "Current thread" in its report (``native_thread``).
    The native module's report (when it was installed) names that thread (``thread``), gives
    an abort's message (``abort_message``: a failed assertion's — MDBX's panics are
    assertions — or glibc's heap check's), the last Rust panic (``rust_panic``) and the native
    stack (``native_stack``; ``where`` for a native thread). ``module``: the native module
    file the crashed run recorded, to name its frames."""
    lines = crash.splitlines()
    fatal = next((line for line in lines if line.startswith("Fatal Python error:")), "")
    signal = fatal.split("Fatal Python error:", 1)[-1].strip()
    native: Optional[Dict[str, Any]] = None
    for i, line in enumerate(lines):
        m = _NATIVE.match(line)
        if m is None:
            continue
        native = {"signal": m["signal"], "how": m["how"], "lines": []}
        for later in lines[i + 1 :]:
            if not later.strip():
                break
            if later.startswith("Abort message: "):
                native["abort_message"] = later[len("Abort message: ") :].strip()
            elif later.startswith("Last Rust panic"):
                m2 = _PANIC.match(later)
                native["rust_panic"] = (
                    f"{_rust_path(m2['text'].strip())} ({m2['when']})" if m2 else later.strip()
                )
            elif later.startswith(" "):
                native["lines"].append(later)
        native["thread"] = m["thread"]
        break
    if not signal and native is not None:
        signal = native["signal"]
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
    if (fatal or native is not None) and not current:
        out["native_thread"] = True
    if native is not None:
        how = native["how"]
        out["thread"] = (
            "the main thread"
            if "main thread" in how
            else "an unnamed thread" if "unnamed" in how else native["thread"]
        )
        for key in ("abort_message", "rust_panic"):
            if native.get(key):
                out[key] = native[key]
        stack = _native_frames(native["lines"], module)
        out["native_stack"] = stack
        if not current:
            out["where"] = _native_where(stack, native["signal"] == "SIGABRT")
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
        site = crash_site(crash, previous.get("native_module"))
        out.update(site)
        detail = f"Fatal Python error: {site['signal']}" if site["signal"] else first[:200]
        thread = site.get("thread")
        if site.get("native_thread"):
            if thread is None:
                detail += ", in a thread running no Python (native code)"
            elif thread.startswith(("the ", "an ")):
                detail += f" on {thread} (native code)"
            else:
                detail += f" on native thread '{thread}'"
        if site.get("abort_message"):
            detail += f" ({site['abort_message'][:300]})"
        if site["where"]:
            detail += f", in {site['where'][0]}"
        out["detail"] = detail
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


def _native_report(crash_file: Any) -> Optional[Dict[str, Any]]:
    """Put the native module's report in front of faulthandler's (native/qrdx-native/src/
    crash.rs). Returns the module file's identity — the next start names the frames of its
    report from that file, if it is still the same — or None without the module."""
    try:
        import qrdx_native
        from qrdx_native import _native as module

        if not qrdx_native.crash_reporter(crash_file.fileno()):
            return None
        path = os.path.realpath(module.__file__)
        st = os.stat(path)
        return {"path": path, "size": st.st_size, "mtime": st.st_mtime}
    except (ImportError, AttributeError, OSError, ValueError) as e:
        logger.debug(f"[run-record] no native crash report: {e}")
        return None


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
        module = _native_report(crash_file)
        if _crash_file is not None:
            _crash_file.close()
        _crash_file = crash_file
        if module is not None:
            _record["native_module"] = module
            _write()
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
