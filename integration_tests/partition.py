"""
Network partitions on a live network (docs/MAINNET_READINESS.md §3.4, "a partition").

    QRDX_NUM_VALIDATORS=4 python -m integration_tests.partition --image qrdx-node:check

Four validators and a full node, each in a container behind its own link
(integration_tests/multihost.py). The links cut the network (delay_proxy --deny-file) and heal
it, twice:

1. **A minority cut off:** validator 0 alone, the rest together. The rest hold 3/4 of the stake:
   their chain must keep finalizing. Validator 0 builds alone, finalizing nothing.
2. **An even split:** validators 0 and 1 against 2, 3 and the full node. Neither side holds
   2/3 of the stake: both build, neither finalizes.

After each heal, within a time limit: one chain again (every node the same block a few heights
below the tip), finality past where it stood before the cut, every validator signing, no node
down, and no slashing — the validators were honest throughout, on whichever side they were.

Run it from a tree whose testnet/ directory is free (a git worktree): the harness writes there.
"""

import argparse
import asyncio
import logging
import sys
import time

import httpx

logger = logging.getLogger("partition")


async def _metrics(client, url):
    try:
        r = await client.get(f"{url}/metrics", timeout=5.0)
    except Exception:
        return None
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
    for _ in range(5):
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


async def _snapshot(client, nodes):
    ms = [await _metrics(client, n.url) for n in nodes]
    return {
        "height": [int(m.get("qrdx_chain_height", -1)) if m else -1 for m in ms],
        "finalized": [int(m.get("qrdx_finalized_epoch", -1)) if m else -1 for m in ms],
        "signed": [m.get("qrdx_validator_last_signed_slot") if m else None for m in ms],
        "slashings": [m.get("qrdx_slashing_events", 0) if m else None for m in ms],
    }


async def _one_chain(client, nodes, depth=4):
    """Every node holds the same block ``depth`` below the lowest tip."""
    snap = await _snapshot(client, nodes)
    h = min(snap["height"]) - depth
    if h < 1:
        return False, h, set()
    hashes = set()
    for n in nodes:
        hashes.add(await _hash_at(client, n.url, h))
        await asyncio.sleep(0.15)
    return (len(hashes) == 1 and None not in hashes), h, hashes


async def _phase(name, client, hosts, nodes, specs, groups, args, check):
    before = await _snapshot(client, nodes)
    fin_before = min(before["finalized"])
    logger.info("── %s: cut %s (finalized %d)", name,
                " | ".join("{" + ",".join(str(s.node_id) for s in g) + "}" for g in groups),
                fin_before)
    hosts.partition(groups)
    await asyncio.sleep(args.split_seconds)
    during = await _snapshot(client, nodes)
    logger.info("   during: heights %s finalized %s", during["height"], during["finalized"])
    by_id = {s.node_id: i for i, s in enumerate(specs)}
    for g in groups:
        idx = [by_id[s.node_id] for s in g]
        grew = all(during["height"][i] > before["height"][i] for i in idx)
        check(grew, f"{name}: side {{{','.join(str(s.node_id) for s in g)}}} kept building blocks")
    if name.startswith("minority"):
        majority = [by_id[s.node_id] for s in groups[1]]
        check(min(during["finalized"][i] for i in majority) > fin_before,
              f"{name}: the side with 3/4 of the stake kept finalizing")
    else:
        check(max(during["finalized"]) <= fin_before + 1,
              f"{name}: neither side finalized alone ({during['finalized']})")

    hosts.heal(specs)
    healed_at = time.time()
    joined, h, hashes = False, -1, set()
    while time.time() - healed_at < args.heal_timeout:
        joined, h, hashes = await _one_chain(client, nodes)
        if joined:
            break
        await asyncio.sleep(3)
    took = time.time() - healed_at
    check(joined, f"{name}: one chain again {took:.0f} s after the heal (height {h}: {len(hashes)} "
                  f"block(s))")
    fin = -1
    while time.time() - healed_at < args.heal_timeout:
        after = await _snapshot(client, nodes)
        fin = min(after["finalized"])
        if fin > max(during["finalized"]):
            break
        await asyncio.sleep(3)
    check(fin > max(during["finalized"]),
          f"{name}: finality resumed on every node ({fin} > {max(during['finalized'])})")
    await asyncio.sleep(10)
    after = await _snapshot(client, nodes)
    signing = [i for i, s in enumerate(specs) if s.is_validator
               and after["signed"][i] is not None and during["signed"][i] is not None
               and after["signed"][i] > during["signed"][i]]
    check(len(signing) == sum(1 for s in specs if s.is_validator),
          f"{name}: every validator signs again (signed: {signing})")
    check(all(n.is_running for n in nodes), f"{name}: every node is up")
    check(all((x or 0) == 0 for x in after["slashings"]),
          f"{name}: nobody slashed (honest validators on either side) {after['slashings']}")


async def main(args) -> int:
    from integration_tests.multihost import ContainerHosts, default_mounts
    from integration_tests.orchestrator import TestnetOrchestrator

    hosts = ContainerHosts(image=args.image, cpus=args.cpus, delay_ms=args.delay_ms,
                           extra_mounts=default_mounts())
    orch = TestnetOrchestrator(force_regenerate=True, hosts=hosts)
    failures = []

    def check(ok, what):
        logger.info("  %s %s", "✓" if ok else "✗", what)
        if not ok:
            failures.append(what)

    try:
        await orch.setup()
        specs = orch.node_specs
        validators = [s for s in specs if s.is_validator]
        if len(validators) < 4:
            logger.error("needs 4 validators: QRDX_NUM_VALIDATORS=4")
            return 2
        await orch.start_all_nodes()
        if not await orch.wait_network_ready():
            check(False, "network became ready")
            return 1
        nodes = orch.node_processes
        async with httpx.AsyncClient() as client:
            for _ in range(120):
                snap = await _snapshot(client, nodes)
                if min(snap["finalized"]) >= 2:
                    break
                await asyncio.sleep(3)
            check(min(snap["finalized"]) >= 2, f"the network finalizes before any cut ({snap})")
            v0 = validators[0]
            rest = [s for s in specs if s is not v0]
            await _phase("minority cut off", client, hosts, nodes, specs, [[v0], rest], args, check)
            a = validators[:2]
            b = [s for s in specs if s not in a]
            await _phase("even split", client, hosts, nodes, specs, [a, b], args, check)
    finally:
        try:
            hosts.heal(orch.node_specs)
        except Exception:
            pass
        if not args.keep:
            await orch.stop_all_nodes()
    logger.info("")
    logger.info("PARTITIONS: %s", "PASSED" if not failures else f"FAILED ({len(failures)})")
    for f in failures:
        logger.info("  failed: %s", f)
    return 0 if not failures else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--image", default="qrdx-node:local", help="the node image")
    p.add_argument("--cpus", type=float, default=2.0)
    p.add_argument("--delay-ms", type=float, default=10.0)
    p.add_argument("--split-seconds", type=float, default=60.0, help="how long each cut lasts")
    p.add_argument("--heal-timeout", type=float, default=180.0)
    p.add_argument("--keep", action="store_true")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    sys.exit(asyncio.run(main(p.parse_args())))
