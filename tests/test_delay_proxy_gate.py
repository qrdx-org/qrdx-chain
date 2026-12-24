"""
The multi-host test's link can cut a partition (integration_tests/delay_proxy.py --deny-file):
a denied caller is refused, what it has open is closed, and emptying the file heals it.
"""

import asyncio

from integration_tests.delay_proxy import Gate, Link, serve


async def _echo_server():
    async def handle(reader, writer):
        while data := await reader.read(1024):
            writer.write(data)
            await writer.drain()
        writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def _roundtrip(port, payload=b"ping"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    return reader, writer, await asyncio.wait_for(reader.read(1024), 2)


async def test_a_denied_caller_is_cut_off_and_healed(tmp_path):
    echo = await _echo_server()
    target = echo.sockets[0].getsockname()[1]
    deny = tmp_path / "link.deny"
    deny.write_text("")
    gate = Gate(str(deny))
    gate.reload()
    proxy = await serve(f"127.0.0.1:0", f"127.0.0.1:{target}", Link(0.0, 0.0, None), gate)
    port = proxy.sockets[0].getsockname()[1]
    reader, writer, got = await _roundtrip(port)
    assert got == b"ping"

    deny.write_text("127.0.0.1\n")
    gate._mtime = None                                    # (the watcher's poll, now)
    gate.reload()
    # What was open is closed …
    assert await asyncio.wait_for(reader.read(1024), 2) == b""
    # … and a new connection is refused.
    r2, w2 = await asyncio.open_connection("127.0.0.1", port)
    assert await asyncio.wait_for(r2.read(1024), 2) == b""

    deny.write_text("")
    gate._mtime = None
    gate.reload()
    _r, w3, got = await _roundtrip(port, b"healed")
    assert got == b"healed"
    for w in (writer, w2, w3):
        w.close()
    proxy.close()
    echo.close()
