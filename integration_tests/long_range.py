"""
A long-range branch on a live network (docs/WEAK_SUBJECTIVITY.md; docs/MAINNET_READINESS.md §3.4).

    python -m integration_tests.long_range --dir /tmp/long-range [--base-port 3307]

Keys that once held the stake can build another history from far back, complete with votes and
finality; a node syncing from genesis cannot tell it from the real one. Here:

* **The honest network A**: four validators from a ceremony genesis.
* **The attacker B**: four more nodes on the same genesis, three of them with the keys of A's
  validators 1–3 (old keys, stolen keys: three quarters of the stake, enough to finalize alone),
  kept apart from A from the start. B builds its own history from genesis and finalizes it.

Then:

1. A new node D is given a trusted checkpoint — A's finalized block, from A's
   ``qrdx_weakSubjectivityCheckpoint`` — and told of B's nodes before A's. It must follow A: its
   block at the checkpoint's height is A's, and so is its chain above it.
2. D's peer exchange introduces A and B to each other. A must keep every block it had finalized
   (nothing rolls back below finality), and keep building on its own chain.
3. The keys of validators 1–3 signed blocks on both histories: A must convict exactly those
   three (a DOUBLE_SIGN proof each, from B's blocks at slots A filled with theirs) and never
   validator 0, and carry each proof in a few blocks (not every block from then on). The
   penalty ejects them: validator 0, now the whole active stake, keeps A building and
   finalizing.

Exit code 0 when both hold. Ports: A on base…base+3, B on base+10…, D on base+20 (and each
+10,000 for the transport).
"""

import argparse
import asyncio
import json
import logging
import socket
import sys
import time
from pathlib import Path

import httpx

from integration_tests.mainnet_rehearsal import Node, ceremony

logger = logging.getLogger("long-range")
NETWORK, CHAIN_ID = "qrdx-longrange", 4246


def _free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


async def _metrics(client, url):
    try:
        r = await client.get(f"{url}/metrics", timeout=5.0)
    except Exception:
        return {}
    out = {}
    for line in r.text.splitlines():
        if line.startswith("qrdx_") and " " in line and "{" not in line:
            k, v = line.rsplit(" ", 1)
            try:
                out[k] = float(v)
            except ValueError:
                pass
    return out


async def _hash_at(client, url, h):
    for _ in range(6):
        try:
            r = await client.get(f"{url}/get_block", params={"block": h}, timeout=5.0)
            if r.status_code == 429:
                await asyncio.sleep(1)
                continue
            blk = ((r.json() or {}).get("result") or {}).get("block") or {}
            return blk.get("hash") or blk.get("block_hash")
        except Exception:
            await asyncio.sleep(0.5)
    return None


async def _rpc(client, url, method, params=None):
    try:
        r = await client.post(f"{url}/rpc", timeout=5.0, json={
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
        return r.json().get("result")
    except Exception:
        return None


async def _proofs_carried(client, url, start, count):
    """How many slashing proofs each block from ``start`` carries."""
    from qrdx.validator.block_verification import _parse_block_content

    for _ in range(6):
        try:
            r = await client.get(f"{url}/get_blocks", params={"offset": start, "limit": count},
                                 timeout=10.0)
            if r.status_code == 429:
                await asyncio.sleep(1)
                continue
            out = []
            for info in (r.json() or {}).get("result") or []:
                block = info.get("block") or {}
                content = _parse_block_content(block.get("content") or block.get("block_content"))
                out.append(len(content.get("slashing_evidence") or ()))
            return out
        except Exception:
            await asyncio.sleep(0.5)
    return []


async def _finalized(client, nodes):
    return [int((await _metrics(client, n.url)).get("qrdx_finalized_epoch", -1)) for n in nodes]


async def main(args) -> int:
    work = Path(args.dir).resolve()
    base = args.base_port
    a_ports = [base + i for i in range(4)]
    b_ports = [base + 10 + i for i in range(4)]
    d_port = base + 20
    busy = [p for p in a_ports + b_ports + [d_port] for p in (p, p + 10_000) if not _free(p)]
    if busy:
        logger.error("ports in use: %s", busy)
        return 2
    failures = []

    def check(ok, what):
        logger.info("  %s %s", "✓" if ok else "✗", what)
        if not ok:
            failures.append(what)

    wallets, genesis, ghash, gtime = ceremony(work, args.genesis_delay, NETWORK, CHAIN_ID)
    logger.info("genesis %s… of %s at %d", ghash[:16], NETWORK, gtime)
    honest = [Node(i, work, p, a_ports, genesis, home=work / f"a{i}") for i, p in enumerate(a_ports)]
    attacker = [Node(i, work, p, b_ports, genesis, home=work / f"b{i}", keystore=i > 0)
                for i, p in enumerate(b_ports)]
    stolen = {w.address for w in wallets[1:]}
    nodes = honest + attacker
    for n in nodes:
        n.start()
    newcomer = None
    try:
        async with httpx.AsyncClient() as client:
            # Both histories finalize, apart.
            deadline = time.time() + args.build_seconds + 600
            while time.time() < deadline:
                fa, fb = await _finalized(client, honest), await _finalized(client, attacker)
                if min(fa) >= args.min_epoch and min(fb) >= args.min_epoch \
                        and time.time() >= gtime + args.build_seconds:
                    break
                await asyncio.sleep(3)
            check(min(fa) >= args.min_epoch and min(fb) >= args.min_epoch,
                  f"both histories finalized apart (A {fa}, B {fb})")
            cp = await _rpc(client, honest[0].url, "qrdx_weakSubjectivityCheckpoint")
            fin_h = int(((cp or {}).get("finalized") or {}).get("height") or 0)
            b_cp = await _rpc(client, attacker[1].url, "qrdx_weakSubjectivityCheckpoint")
            # (B, missing validator 0's slots, is the shorter chain)
            both = min(fin_h, int(((b_cp or {}).get("finalized") or {}).get("height") or 0))
            a_hash = await _hash_at(client, honest[0].url, both)
            b_hash = await _hash_at(client, attacker[1].url, both)
            check(both > 0 and a_hash and b_hash and a_hash != b_hash,
                  f"two histories: finalized block {both} is {str(a_hash)[:12]}… on A, "
                  f"{str(b_hash)[:12]}… on B")
            a_fin_hash = await _hash_at(client, honest[0].url, fin_h)
            a_final = {}
            for h in range(1, fin_h + 1, max(1, fin_h // 10)):
                a_final[h] = await _hash_at(client, honest[0].url, h)
                await asyncio.sleep(0.15)

            # A new node, a checkpoint from A, told of B first.
            peers = [n.url for n in attacker] + [n.url for n in honest]
            newcomer = Node(9, work, d_port, [], genesis, home=work / "d", keystore=False, extra={
                "QRDX_BOOTSTRAP_NODE": peers[0],
                "QRDX_BOOTSTRAP_NODES": ",".join(peers),
                "QRDX_TRUSTED_CHECKPOINT": cp["env"].split("=", 1)[1],
            })
            newcomer.start()
            synced, d_hash = False, None
            deadline = time.time() + args.sync_timeout
            while time.time() < deadline:
                m = await _metrics(client, newcomer.url)
                if int(m.get("qrdx_chain_height", -1)) >= fin_h + 8:
                    synced = True
                    break
                await asyncio.sleep(3)
            d_hash = await _hash_at(client, newcomer.url, fin_h)
            check(synced and d_hash == a_fin_hash,
                  f"the new node with A's checkpoint follows A (block {fin_h}: "
                  f"{str(d_hash)[:12]}…, A's {str(a_fin_hash)[:12]}…)")
            dm = await _metrics(client, newcomer.url)
            top = int(dm.get("qrdx_chain_height", -1)) - 4
            if top > fin_h:
                check(await _hash_at(client, newcomer.url, top)
                      == await _hash_at(client, honest[0].url, top),
                      f"and A's chain above it (block {top})")

            # A meets B (through the newcomer's peer exchange): nothing final rolls back.
            await asyncio.sleep(args.exposure_seconds)
            kept = True
            for h, want in a_final.items():
                for n in honest:
                    got = await _hash_at(client, n.url, h)
                    await asyncio.sleep(0.1)
                    if got != want:
                        kept = False
                        logger.info("    A node %d block %d: %s ≠ %s", n.i, h, got, want)
            check(kept, f"A kept every block it had finalized (sampled to {fin_h}) after meeting B")
            fa2 = await _finalized(client, honest)
            check(min(fa2) > min(fa), f"A kept finalizing its own chain ({fa} → {fa2})")
            h0 = [int((await _metrics(client, n.url)).get("qrdx_chain_height", -1)) for n in honest]
            await asyncio.sleep(10)
            h1 = [int((await _metrics(client, n.url)).get("qrdx_chain_height", -1)) for n in honest]
            check(min(h1) > max(h0) - 4 and max(h1) > max(h0),
                  f"A kept building its own chain (heights {h0} → {h1})")
            convicted = []
            for n in honest:
                try:
                    r = await client.get(f"{n.url}/get_slashing_events", timeout=5.0)
                    events = r.json().get("result") or []
                except Exception:
                    events = []
                convicted.append({e["validator_address"] for e in events
                                  if e.get("condition") == "double_sign"})
            logger.info("  A convicted: %s", [sorted(a[:12] for a in c) for c in convicted])
            check(all(c == stolen for c in convicted),
                  "every A node convicted exactly the three keys that signed both histories "
                  "(never validator 0)")
            carried, carriers, tip = 0, 0, max(h1)
            for start in range(fin_h, tip + 1, 128):
                carried_here = await _proofs_carried(client, honest[0].url, start, 128)
                carried += sum(carried_here)
                carriers += sum(1 for c in carried_here if c)
                await asyncio.sleep(0.3)
            check(3 <= carried <= 12,
                  f"A's chain carried {carried} proof(s) in {carriers} block(s) from {fin_h} to "
                  f"{tip} (one each, a few at most in a race; not every block)")
            check(all(n.proc.poll() is None for n in honest + [newcomer]),
                  "every honest node and the new node are up")
    finally:
        for n in nodes + ([newcomer] if newcomer else []):
            n.stop()
    logger.info("")
    logger.info("LONG-RANGE: %s", "PASSED" if not failures else f"FAILED ({len(failures)})")
    for f in failures:
        logger.info("  failed: %s", f)
    logger.info("work directory: %s", work)
    return 0 if not failures else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dir", required=True)
    p.add_argument("--base-port", type=int, default=3307)
    p.add_argument("--genesis-delay", type=int, default=40)
    p.add_argument("--build-seconds", type=int, default=150, help="history built apart")
    p.add_argument("--min-epoch", type=int, default=4)
    p.add_argument("--sync-timeout", type=int, default=300)
    p.add_argument("--exposure-seconds", type=int, default=60)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    sys.exit(asyncio.run(main(p.parse_args())))
