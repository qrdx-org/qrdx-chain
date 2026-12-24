"""
Mainnet rehearsal — the launch path end to end, on one host.

    python -m integration_tests.mainnet_rehearsal --dir /tmp/mainnet-rehearsal [--base-port 3307]

1. Four operators each create an encrypted validator keystore and sign a ceremony submission
   (docs/GENESIS_CEREMONY.md).
2. The coordinator builds qrdx-mainnet's genesis (chain id 762) from them with mainnet's default
   parameters, the system wallets and every QRDX of the supply allocated; every operator
   verifies it by rebuilding it.
3. Four validator nodes start from it under a real network's rules: encrypted keys only, the
   doppelganger wait, no environment overrides, rate limits on.
4. Checks: the chain starts at the genesis time and advances; every node agrees on every block
   hash; finality advances; a validator stopped mid-run is not missed by the others (the chain
   keeps finalizing on 3 of 4), and once restarted catches up and signs again. Its restart is
   timed: start to serving, and start to signing.

Exit code 0 when every check holds. Never uses the repository's testnet/ directory, and refuses
ports already in use.
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger("mainnet-rehearsal")
ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "rehearsal validator key"
N = 4


def _free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _inherited_env() -> dict:
    from qrdx import chain_spec as cs

    governed = {p.env for p in cs.PARAMS.values()} | set(cs.CONSENSUS_ENV_SWITCHES) | {
        "QRDX_CHAIN_ID", "QRDX_NETWORK_NAME", "QRDX_GENESIS_FILE", "QRDX_DISABLE_RATE_LIMIT"}
    return {k: v for k, v in os.environ.items() if k not in governed}


def ceremony(work: Path, genesis_delay: int, network: Optional[str] = None,
             chain_id: Optional[int] = None):
    """Keystores, submissions, the ceremony file and the genesis — and every operator's check.
    Mainnet's unless ``network`` / ``chain_id`` name another (non-dev) network."""
    from qrdx import chain_spec as cs
    from qrdx import genesis_ceremony as gc
    from qrdx.crypto.pq.dilithium import PQPrivateKey
    from qrdx.validator.keystore import write_keystore
    from qrdx.wallet_v2 import PQWallet

    network = network or cs.MAINNET_NETWORK_NAME
    chain_id = chain_id or cs.MAINNET_CHAIN_ID
    work.mkdir(parents=True, exist_ok=True)
    wallets, names = [], []
    for i in range(N):
        w = PQWallet(PQPrivateKey.generate())
        write_keystore(w, PASSWORD, work / f"validator{i}.json")
        sub = gc.submission(w, network, chain_id, "100000", operator=f"operator {i}")
        (work / f"submission{i}.json").write_text(json.dumps(sub, indent=2))
        wallets.append(w)
        names.append(f"submission{i}.json")
    controller = PQWallet(PQPrivateKey.generate())
    holder = PQWallet(PQPrivateKey.generate())
    rest = Decimal(10_000_000) - N * Decimal(100_000) - Decimal(14_000)
    cer = {
        "network": network,
        "chain_id": chain_id,
        "genesis_time": int(time.time()) + genesis_delay,
        "params": gc.example_ceremony(network, chain_id, 0)["params"],  # (as `ceremony init`)
        "allocations": {holder.address: str(rest)},
        "system_wallet_controller": controller.address,
        "validators": names,
    }
    (work / "ceremony.json").write_text(json.dumps(cer, indent=2))
    ceremony_doc, subs = gc.load_ceremony(work / "ceremony.json")
    creator, state, block = gc.build(ceremony_doc, subs)
    genesis = work / "genesis_config.json"
    gc.write(creator, state, block, genesis)
    for w in wallets:
        gc.verify(ceremony_doc, subs, genesis, w.address)
    return wallets, genesis, block.block_hash, state.genesis_time


class Node:
    def __init__(self, i, work, port, ports, genesis, home=None, keystore=True, extra=None):
        """Node ``i`` on ``port``, its peers on ``ports``. ``home``: its directory [work/node<i>];
        ``keystore``: run validator ``i`` (work/validator<i>.json) or, False, a full node;
        ``extra``: more environment."""
        self.i, self.port, self.url = i, port, f"http://127.0.0.1:{port}"
        home = Path(home) if home else work / f"node{i}"
        (home / "databases").mkdir(parents=True, exist_ok=True)
        self.log = home / "node.log"
        others = ",".join(f"http://127.0.0.1:{p}" for p in ports if p != port)
        self.env = {
            **_inherited_env(),
            "QRDX_NODE_HOST": "127.0.0.1",
            "QRDX_NODE_PORT": str(port),
            "QRDX_SELF_URL": self.url,
            "QRDX_DATABASE_PATH": str(home / "databases" / "qrdx.db"),
            "QRDX_NODE_KEY_DIR": str(home / "keys"),
            "QRDX_BOOTSTRAP_NODE": others.split(",")[0],
            "QRDX_BOOTSTRAP_NODES": others,
            "QRDX_GENESIS_FILE": str(genesis),
            "QRDX_VALIDATOR_ENABLED": "true",
            "QRDX_VALIDATOR_WALLET": str(work / f"validator{i}.json"),
            "QRDX_VALIDATOR_PASSWORD": PASSWORD,
            "QRDX_ORACLE_FEED": "static:BTC=60000,ETH=3000,SOL=150",
            "QRDX_RPC_ENABLED": "true",
            "LOG_LEVEL": "INFO",
            "PYTHONWARNINGS": "ignore",
            "QRDX_NATIVE_THREADS": str(max(2, (os.cpu_count() or 4) // N)),
        }
        if not keystore:
            self.env["QRDX_VALIDATOR_ENABLED"] = "false"
            for k in ("QRDX_VALIDATOR_WALLET", "QRDX_VALIDATOR_PASSWORD"):
                self.env.pop(k, None)
        self.env.update(extra or {})
        self.proc = None
        self.started = 0.0

    def start(self):
        self.started = time.time()
        fh = open(self.log, "a")
        self.proc = subprocess.Popen(
            [sys.executable, "-W", "ignore", "run_node.py"], cwd=ROOT, env=self.env,
            stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()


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


async def _block_hash(client, url, h):
    """The hash of the block at ``h`` on the node at ``url`` — paced and retried: rate limits
    are on (as on mainnet), and /get_block serves 8 a second."""
    for _ in range(6):
        try:
            r = await client.get(f"{url}/get_block", params={"block": h}, timeout=5.0)
            if r.status_code == 429:
                await asyncio.sleep(1.0)
                continue
            blk = ((r.json() or {}).get("result") or {}).get("block") or {}
            return blk.get("hash") or blk.get("block_hash")
        except Exception:
            await asyncio.sleep(0.5)
    return None


async def main(args) -> int:
    work = Path(args.dir).resolve()
    if ROOT / "testnet" in [work, *work.parents]:
        logger.error("refusing to run inside the repository's testnet/ directory")
        return 2
    ports = [args.base_port + i for i in range(N)]
    busy = [p for p in ports + [p + 10_000 for p in ports] if not _free(p)]
    if busy:
        logger.error("ports in use: %s", busy)
        return 2
    failures = []

    def check(ok, what):
        logger.info("  %s %s", "✓" if ok else "✗", what)
        if not ok:
            failures.append(what)

    wallets, genesis, ghash, gtime = ceremony(work, args.genesis_delay)
    logger.info("ceremony: qrdx-mainnet genesis %s… at %d, %d validators verified by each operator",
                ghash[:16], gtime, N)
    nodes = [Node(i, work, p, ports, genesis) for i, p in enumerate(ports)]
    for n in nodes:
        n.start()
    try:
        async with httpx.AsyncClient() as client:
            # 1. The chain starts and every node follows it.
            deadline = gtime + args.start_timeout
            heights = []
            while time.time() < deadline:
                ms = [await _metrics(client, n.url) for n in nodes]
                heights = [int(m.get("qrdx_chain_height", -1)) if m else -1 for m in ms]
                if min(heights) >= args.min_height:
                    break
                await asyncio.sleep(2)
            check(min(heights) >= args.min_height,
                  f"every node reached height {args.min_height} ({heights})")
            for n in nodes:
                check(n.proc.poll() is None, f"node {n.i} is running")
            spec = (await client.get(f"{nodes[0].url}/chain_spec", timeout=5.0)).json()
            check(spec["chain_id"] == 762 and spec["network"] == "qrdx-mainnet"
                  and not spec["dev"] and spec["genesis_block_hash"] == ghash,
                  "the nodes run qrdx-mainnet (762, not dev) from the ceremony's genesis")

            # 2. Finality, and agreement.
            fin = -1
            for _ in range(120):
                ms = [await _metrics(client, n.url) for n in nodes]
                fin = min(int(m.get("qrdx_finalized_epoch", -1)) if m else -1 for m in ms)
                if fin >= 2:
                    break
                await asyncio.sleep(2)
            check(fin >= 2, f"finality advanced on every node (finalized epoch {fin})")
            top = min(heights)
            disagree, unread = [], []
            for h in range(1, top + 1, max(1, top // 40)):
                hashes = set()
                for n in nodes:
                    hashes.add(await _block_hash(client, n.url, h))
                    await asyncio.sleep(0.15)
                if None in hashes:
                    unread.append(h)
                elif len(hashes) != 1:
                    disagree.append(h)
            check(not disagree and not unread,
                  f"every node agrees on every sampled block hash to {top}"
                  f"{f' (differ at {disagree[:5]})' if disagree else ''}"
                  f"{f' (unreadable at {unread[:5]})' if unread else ''}")

            # 3. A validator stops; the others go on; it comes back and signs.
            down = nodes[-1]
            m0 = await _metrics(client, nodes[0].url)
            fin_before = int(m0.get("qrdx_finalized_epoch", -1))
            down.stop()
            await asyncio.sleep(args.down_seconds)
            m1 = await _metrics(client, nodes[0].url)
            check(int(m1.get("qrdx_finalized_epoch", -1)) > fin_before,
                  f"with one of four validators down the others keep finalizing "
                  f"({fin_before} → {int(m1.get('qrdx_finalized_epoch', -1))})")
            down.start()
            serving = signing = None
            last_signed = None
            while time.time() - down.started < args.restart_timeout:
                m = await _metrics(client, down.url)
                if m is not None and serving is None:
                    serving = time.time() - down.started
                if m is not None:
                    slot = m.get("qrdx_validator_last_signed_slot")
                    listening = m.get("qrdx_validator_listening", 1)
                    if last_signed is None and slot is not None:
                        last_signed = slot
                    if listening == 0 and slot is not None and last_signed is not None \
                            and slot > last_signed:
                        signing = time.time() - down.started
                        break
                await asyncio.sleep(1)
            check(serving is not None, f"the restarted node serves again ({serving and round(serving, 1)} s)")
            check(signing is not None, f"the restarted validator signs again ({signing and round(signing, 1)} s)")
            ms = [await _metrics(client, n.url) for n in nodes]
            hs = [int(m.get("qrdx_chain_height", -1)) if m else -1 for m in ms]
            check(max(hs) - min(hs) <= 8, f"it caught up with the others ({hs})")
            logger.info("restart timing: serving after %s s, signing after %s s",
                        serving and round(serving, 1), signing and round(signing, 1))
    finally:
        for n in nodes:
            n.stop()
    logger.info("")
    logger.info("MAINNET REHEARSAL: %s", "PASSED" if not failures else f"FAILED ({len(failures)})")
    for f in failures:
        logger.info("  failed: %s", f)
    logger.info("work directory (logs, genesis, ceremony): %s", work)
    return 0 if not failures else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dir", required=True, help="Work directory (keystores, genesis, databases)")
    p.add_argument("--base-port", type=int, default=3307)
    p.add_argument("--genesis-delay", type=int, default=40, help="Seconds to the first slot")
    p.add_argument("--min-height", type=int, default=400)
    p.add_argument("--start-timeout", type=int, default=600)
    p.add_argument("--down-seconds", type=int, default=40)
    p.add_argument("--restart-timeout", type=int, default=300)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    sys.exit(asyncio.run(main(p.parse_args())))
