"""
Where a node's memory goes, when asked (``QRDX_MEMORY_PROFILE=<minutes>``).

A node whose memory climbs until it is killed restarts with nothing in its own log (the public
testnet's restarts, docs/KNOWN_ISSUES.md). With the variable set, the node traces Python's
allocations (``tracemalloc``) from its start and, every ``<minutes>``, logs the allocation sites
that grew the most since the first report and the total traced. Off by default: tracing slows
allocation-heavy code noticeably.
"""

from __future__ import annotations

import asyncio
import os
import tracemalloc
from typing import Optional

from ..logger import get_logger

logger = get_logger(__name__)

ENV = "QRDX_MEMORY_PROFILE"
TOP = 15
FRAMES = 6


def interval_seconds(env: Optional[str] = None) -> float:
    """The report interval, or 0 when profiling is off."""
    raw = (os.environ.get(ENV, "") if env is None else env).strip()
    if not raw:
        return 0.0
    try:
        minutes = float(raw)
    except ValueError:
        logger.warning("%s=%r is not a number of minutes; memory profiling is off", ENV, raw)
        return 0.0
    return max(10.0, minutes * 60.0)


def start() -> bool:
    """Start tracing when the variable asks for it; True if it does."""
    if not interval_seconds():
        return False
    if not tracemalloc.is_tracing():
        tracemalloc.start(FRAMES)
    logger.warning("[memory] tracing allocations (%s): this slows the node", ENV)
    return True


def report(baseline: tracemalloc.Snapshot, top: int = TOP) -> str:
    """The sites that grew the most since ``baseline``, one a line."""
    now = tracemalloc.take_snapshot().filter_traces(
        (tracemalloc.Filter(False, tracemalloc.__file__),)
    )
    stats = now.compare_to(baseline, "traceback")
    current, peak = tracemalloc.get_traced_memory()
    lines = [f"[memory] traced {current / 2**20:.0f} MiB (peak {peak / 2**20:.0f} MiB); grew most:"]
    for stat in stats[:top]:
        if stat.size_diff <= 0:
            break
        frames = " ← ".join(
            f"{os.path.relpath(f.filename) if 'qrdx' in f.filename else os.path.basename(f.filename)}"
            f":{f.lineno}"
            for f in stat.traceback[:FRAMES]
        )
        lines.append(f"  +{stat.size_diff / 2**20:.1f} MiB (+{stat.count_diff} blocks) {frames}")
    return "\n".join(lines)


async def run() -> None:
    """Report every interval while the node runs."""
    every = interval_seconds()
    if not every or not tracemalloc.is_tracing():
        return
    await asyncio.sleep(min(60.0, every))
    baseline = tracemalloc.take_snapshot().filter_traces(
        (tracemalloc.Filter(False, tracemalloc.__file__),)
    )
    logger.warning("[memory] baseline taken; reports every %.0f s", every)
    while True:
        await asyncio.sleep(every)
        try:
            text = await asyncio.to_thread(report, baseline)
        except Exception as e:  # noqa: BLE001 — a diagnostic never stops the node
            logger.warning("[memory] report failed: %s", e)
            continue
        logger.warning(text)
