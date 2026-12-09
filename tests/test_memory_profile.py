"""QRDX_MEMORY_PROFILE (qrdx/node/memory_profile.py): off unless asked; when on, it names the
allocation sites that grew."""

import tracemalloc

from qrdx.node import memory_profile as mp


def test_it_is_off_unless_asked():
    assert mp.interval_seconds("") == 0 and mp.interval_seconds("nonsense") == 0
    assert mp.interval_seconds("5") == 300 and mp.interval_seconds("0.01") == 10


def test_a_report_names_what_grew():
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start(mp.FRAMES)
    try:
        baseline = tracemalloc.take_snapshot()
        held = [bytearray(64 * 1024) for _ in range(64)]          # 4 MiB, kept
        text = mp.report(baseline)
        assert "[memory] traced" in text and "test_memory_profile.py" in text
        assert held
    finally:
        if started:
            tracemalloc.stop()
