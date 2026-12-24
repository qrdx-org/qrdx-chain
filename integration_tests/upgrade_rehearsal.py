"""
Upgrade rehearsal — a scheduled protocol fork on a live multi-node testnet.

    python -m integration_tests.upgrade_rehearsal [--fork-height 40] [--past 30]
    python -m integration_tests.upgrade_rehearsal --fork books --fork-height 1200

``--fork books`` rehearses the public testnet's upgrade instead: ``perp_market_liquidity`` and a
shorter governance voting period (a fork's ``params``), on 250 ms slots with perps settled in
QRDX. Before the fork, naming a listed market in CREATE_MARKET fails as it always did; after it,
the same transaction seeds the market's book (the protocol quotes it), a proposal gets the new
voting period, and a governance listing opens its market with the proposer's liquidity.

``--fork usd`` rehearses the public testnet's switch to USD settlement (PERP_COLLATERAL_TOKEN,
docs/PERPS_CLEARINGHOUSE.md "Settling in USD"): two traders hold positions on QRDX margin; past
the fork perps still settle in QRDX until the USD token is deployed; then every node burns the
QRDX backing and issues the token in its place, positions untouched, and margin moves in the
token from then on.

``--fork stocks --fork-height 240 --past 5`` rehearses adding tokenized stocks (docs/TOKENIZED_STOCKS.md) to
a running network: before the fork a listing is refused; after it governance lists XTSLA, the
validators' votes price it, a trader buys from the pool, a resting order fills when the price
reaches it, the pool stops when the votes do, and a restarted validator rebuilds the same state.

What it does (docs/PROTOCOL_UPGRADES.md §8):

  1. Writes a testnet genesis whose chain spec schedules the ``randao`` fork (RANDAO proposer
     selection) at ``--fork-height``. Like every fork on a real network it needs on-chain
     approval: the validators propose and approve it through governance, and it executes at
     least GOV_FORK_APPROVAL_LEAD_BLOCKS before the fork.
  2. Starts every node on that spec — except the last (a full node), which is started on a
     STALE copy of the same genesis whose spec omits the fork: an operator who did not upgrade.
     Same genesis block, so the two kinds of node peer happily until the fork.
  3. Lets the chain run ``--past`` blocks beyond the fork, and checks:
       * the fork is approved on chain in time (the stale node records the approval too —
         approvals never depend on a node's own spec);
       * every upgraded node reports the fork scheduled, then active, and one shared fork id;
       * the upgraded nodes keep producing blocks across the fork and agree on every block
         hash around it;
       * the upgraded nodes refuse the stale node once they pass the fork (EIP-2124), and the
         stale node refuses them — instead of anyone silently following a different chain.

Exit code 0 when every check holds. Uses the larger-slot RANDAO configuration
(QRDX_SLOT_DURATION_MS=6000, QRDX_SLOTS_PER_EPOCH=4) unless the environment says otherwise — RANDAO on
a 3-validator, 2-second-slot testnet churns (docs/KNOWN_ISSUES.md, RANDAO entry), which would
blur the result.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time

import httpx

logger = logging.getLogger("upgrade-rehearsal")


async def _get(client, url, path):
    try:
        r = await client.get(f"{url}{path}", timeout=5.0)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None


async def _rpc(client, url, method, params=None):
    try:
        r = await client.post(f"{url}/rpc", timeout=5.0,
                              json={"jsonrpc": "2.0", "method": method, "params": params or [], "id": 1})
        return r.json().get("result")
    except Exception:
        return None


def _log_count(log_dir, needle):
    """Occurrences of ``needle`` in a node's logs. The console handler wraps long lines, so
    both are compared with all whitespace removed."""
    needle = re.sub(r"\s+", "", needle)
    total = 0
    try:
        for name in os.listdir(log_dir):
            with open(os.path.join(log_dir, name), errors="replace") as fh:
                total += re.sub(r"\s+", "", fh.read()).count(needle)
    except OSError:
        pass
    return total


async def _send(client, url, wallet, op, params):
    """Sign ``op`` with ``wallet`` and submit it to ``url``: its receipt, or None."""
    from qrdx.crypto.pq.dilithium import PQPrivateKey
    from qrdx.exchange import ExchangeTransaction
    from integration_tests.config import CHAIN_ID

    key = PQPrivateKey.from_hex(wallet["private_key"], wallet["public_key"])
    for _ in range(4):
        nonce = int(await _rpc(client, url, "exchange_getNonce", [wallet["address"]]))
        tx = ExchangeTransaction(chain_id=CHAIN_ID, op_type=op, sender=wallet["address"],
                                 nonce=nonce, params=params, gas_limit=2_000_000,
                                 gas_price=10 ** 9)
        tx.public_key = key.public_key.to_bytes()
        tx.signature = key.sign(tx.signing_bytes()).to_bytes()
        tx_hash = await _rpc(client, url, "exchange_sendTransaction", [tx.to_dict()])
        for _ in range(60):
            rec = await _rpc(client, url, "exchange_getTransactionReceipt", [tx_hash])
            if rec:
                if not rec["success"] and "Invalid nonce" in (rec.get("error") or ""):
                    break
                return rec
            await asyncio.sleep(1)
    return None


# The books fork's market: the integration testnet's genesis market (no liquidity vault).
BOOKS_BASE = "qBTC"


async def _books_before(client, urls, wallets, check):
    """Before the fork: the oracle prices the market, a trader deposits collateral, and naming
    the listed market in CREATE_MARKET fails as it always did."""
    from qrdx.exchange import ExchangeOpType
    from integration_tests.config import ORACLE_FEED_FILE

    ORACLE_FEED_FILE.write_text(json.dumps({BOOKS_BASE: "30000", "BTC": "30000"}))
    trader = wallets["Perp Trader"]
    rec = await _send(client, urls[0], trader, ExchangeOpType.PERP_DEPOSIT, {"amount": "60000"})
    check(bool(rec) and rec["success"], f"the trader deposits collateral ({rec and rec['error']})")
    rec = await _send(client, urls[0], trader, ExchangeOpType.CREATE_MARKET,
                      {"token": BOOKS_BASE, "liquidity": "20000"})
    check(bool(rec) and not rec["success"] and "no on-chain token" in (rec.get("error") or ""),
          f"before the fork, CREATE_MARKET naming {BOOKS_BASE} fails as before "
          f"({rec and rec.get('error')})")
    val0 = wallets["Validator 0"]
    rec = await _send(client, urls[0], val0, ExchangeOpType.PERP_DEPOSIT, {"amount": "30000"})
    check(bool(rec) and rec["success"], f"validator 0 deposits collateral ({rec and rec['error']})")


async def _books_after(client, urls, upgraded, wallets, check):
    """After the fork: the book is seeded and quoted, the voting period is the fork's, and a
    governance listing opens its market with the proposer's liquidity."""
    from qrdx.exchange import ExchangeOpType
    from integration_tests.genesis_generator import testnet_chain_spec

    spec_new = testnet_chain_spec(wallets)
    voting = spec_new.forks[-1]["params"]["GOV_VOTING_PERIOD_BLOCKS"]
    markets = await _rpc(client, urls[0], "perp_getMarkets") or []
    mid = next((m["market_id"] if "market_id" in m else m.get("id") for m in markets
                if m.get("base") == BOOKS_BASE), None)
    trader = wallets["Perp Trader"]
    rec = await _send(client, urls[0], trader, ExchangeOpType.CREATE_MARKET,
                      {"token": BOOKS_BASE, "liquidity": "20000"})
    check(bool(rec) and rec["success"] and rec["data"].get("liquidity_vault"),
          f"after the fork, the same CREATE_MARKET seeds the {BOOKS_BASE} book "
          f"({rec and (rec.get('error') or rec.get('data'))})")
    book = {}
    for _ in range(30):
        book = await _rpc(client, upgraded[-1], "perp_getOrderBook", [mid or f"{BOOKS_BASE}-USD-PERP"])
        if book and book.get("bids") and book.get("asks"):
            break
        await asyncio.sleep(1)
    check(bool(book and book.get("bids") and book.get("asks")),
          f"the protocol quotes the seeded book on every node "
          f"({len((book or {}).get('bids') or [])} bids, {len((book or {}).get('asks') or [])} asks)")

    status = await _rpc(client, urls[0], "governance_getStatus")
    check(bool(status) and status["params"]["GOV_VOTING_PERIOD_BLOCKS"] == voting,
          f"the voting period in force is the fork's ({status and status['params']})")
    val0 = wallets["Validator 0"]
    rec = await _send(client, urls[0], val0, ExchangeOpType.GOV_PROPOSE,
                      {"action": "list_market", "base_token": "AVAX", "liquidity": "15000",
                       "memo": "books rehearsal"})
    check(bool(rec) and rec["success"], f"a listing is proposed with liquidity ({rec and rec['error']})")
    if not (rec and rec["success"]):
        return
    pid = rec["data"]["proposal_id"]
    proposal = await _rpc(client, urls[0], "governance_getProposal", [pid])
    check(proposal["voting_ends"] - proposal["created_at"] == voting,
          f"the proposal votes for the fork's period ({proposal['voting_ends'] - proposal['created_at']} blocks)")
    for i in range(3):
        rec = await _send(client, urls[i], wallets[f"Validator {i}"], ExchangeOpType.GOV_VOTE,
                          {"proposal_id": pid, "support": True})
        check(bool(rec) and rec["success"], f"validator {i} votes for the listing ({rec and rec['error']})")
    proposal = await _rpc(client, urls[0], "governance_getProposal", [pid])
    for _ in range(120):
        st = await _rpc(client, urls[0], "governance_getStatus")
        if st and proposal.get("timelock_ends") and st["height"] >= proposal["timelock_ends"]:
            break
        await asyncio.sleep(1)
    rec = await _send(client, urls[0], val0, ExchangeOpType.GOV_EXECUTE, {"proposal_id": pid})
    vault = ((rec or {}).get("data") or {}).get("liquidity_vault")
    check(bool(rec) and rec["success"] and bool(vault),
          f"the listing executes with the proposer's liquidity ({rec and (rec.get('error') or rec.get('data'))})")
    for u in upgraded:
        found = [m for m in (await _rpc(client, u, "perp_getMarkets") or []) if m.get("base") == "AVAX"]
        check(bool(found) and found[0].get("liquidity_vault") == vault,
              f"{u}: AVAX is listed with its vault")


USD_MARKET = f"{BOOKS_BASE}-USD-PERP"


async def _balance(client, url, address):
    info = await _get(client, url, f"/get_address_info?address={address}")
    try:
        return float(info["result"]["balance"])
    except (TypeError, KeyError, ValueError):
        return None


async def _positions(client, url, address):
    """market id → position size (a float), as perp_getAccount reports them."""
    acct = await _rpc(client, url, "perp_getAccount", [address]) or {}
    return {mid: float(p["size"]) for mid, p in (acct.get("positions") or {}).items()}


async def _usd_before(client, urls, wallets, check):
    """Before the fork: QRDX margin and a position on each side."""
    from qrdx.exchange import ExchangeOpType
    from integration_tests.config import ORACLE_FEED_FILE

    ORACLE_FEED_FILE.write_text(json.dumps({BOOKS_BASE: "30000", "BTC": "30000"}))
    trader, val0 = wallets["Perp Trader"], wallets["Validator 0"]
    for who, amount in ((trader, "60000"), (val0, "30000")):
        rec = await _send(client, urls[0], who, ExchangeOpType.PERP_DEPOSIT, {"amount": amount})
        check(bool(rec) and rec["success"], f"{amount} QRDX deposited as margin ({rec and rec['error']})")
    for _ in range(60):  # the validators' votes price the market
        m = next((m for m in await _rpc(client, urls[0], "perp_getMarkets") or []
                  if m.get("market_id") == USD_MARKET), None)
        if m and float(m.get("oracle_price") or 0) > 0:
            break
        await asyncio.sleep(1)
    rec = await _send(client, urls[0], trader, ExchangeOpType.PERP_ORDER,
                      {"market_id": USD_MARKET, "side": "sell", "size": "1", "price": "30000"})
    check(bool(rec) and rec["success"], f"the trader offers 1 {BOOKS_BASE} ({rec and rec['error']})")
    rec = await _send(client, urls[0], val0, ExchangeOpType.PERP_ORDER,
                      {"market_id": USD_MARKET, "side": "buy", "size": "1", "price": "30000"})
    check(bool(rec) and rec["success"], f"validator 0 takes it ({rec and rec['error']})")
    sides = (await _positions(client, urls[0], trader["address"]),
             await _positions(client, urls[0], val0["address"]))
    check(sides == ({USD_MARKET: -1.0}, {USD_MARKET: 1.0}),
          f"a position each side, on QRDX margin ({sides})")
    return sides


async def _usd_after(client, urls, upgraded, wallets, sides, check):
    """Past the fork: QRDX until the token exists; then the switch, on every node alike."""
    from qrdx.exchange import ExchangeOpType
    from integration_tests.config import STABLECOIN_SYMBOL
    from integration_tests.genesis_generator import stablecoin_address

    usd = stablecoin_address(wallets)
    trader, val0, issuer = wallets["Perp Trader"], wallets["Validator 0"], wallets["Stablecoin Issuer"]
    st = await _rpc(client, upgraded[0], "perp_getSettlement") or {}
    check(st.get("token") == "QRDX" and (st.get("pending") or {}).get("token") == usd
          and (st.get("pending") or {}).get("token_exists") is False,
          f"past the fork, perps still settle in QRDX: no token yet ({st})")
    holder = st.get("holder")
    backing = await _balance(client, upgraded[0], holder)
    check(bool(backing) and backing > 0, f"the perps holder holds {backing} QRDX of margin")

    rec = await _send(client, urls[0], issuer, ExchangeOpType.TOKEN_DEPLOY, {
        "name": "Testnet USD", "symbol": STABLECOIN_SYMBOL, "decimals": 6,
        "total_supply": "1000000", "mint_authority": issuer["address"]})
    check(bool(rec) and rec["success"], f"the USD token is deployed ({rec and rec['error']})")
    views = []
    for _ in range(30):
        views = [await _rpc(client, u, "perp_getSettlement") or {} for u in upgraded]
        if all(v.get("switched") for v in views):
            break
        await asyncio.sleep(1)
    check(all(v.get("token") == usd and v.get("switched") and v.get("symbol") == STABLECOIN_SYMBOL
              for v in views), f"every upgraded node settles in {STABLECOIN_SYMBOL} ({views})")
    for u in upgraded:
        burned = await _balance(client, u, holder)
        issued = await _rpc(client, u, "exchange_getTokenBalance", [usd, holder])
        check(burned == 0 and issued is not None and float(issued) == backing,
              f"{u}: the QRDX backing is burned ({burned}) and {issued} {STABLECOIN_SYMBOL} back it")
        now = (await _positions(client, u, trader["address"]),
               await _positions(client, u, val0["address"]))
        check(now == sides, f"{u}: the positions are untouched ({now})")

    rec = await _send(client, urls[0], trader, ExchangeOpType.PERP_WITHDRAW, {"amount": "1000"})
    check(bool(rec) and rec["success"], f"the trader withdraws 1000 ({rec and rec['error']})")
    got = await _rpc(client, upgraded[-1], "exchange_getTokenBalance", [usd, trader["address"]])
    check(got is not None and float(got) == 1000, f"…and receives {got} {STABLECOIN_SYMBOL}, not QRDX")
    rec = await _send(client, urls[0], trader, ExchangeOpType.PERP_DEPOSIT, {"amount": "400"})
    check(bool(rec) and rec["success"], f"a deposit takes {STABLECOIN_SYMBOL} ({rec and rec['error']})")
    for _ in range(10):
        left = await _rpc(client, upgraded[-1], "exchange_getTokenBalance", [usd, trader["address"]])
        if left is not None and float(left) == 600:
            break
        await asyncio.sleep(1)
    check(left is not None and float(left) == 600, f"…{left} {STABLECOIN_SYMBOL} left")


def _feed(prices):
    """What every validator's scripted feed says from now on."""
    from integration_tests.config import ORACLE_FEED_FILE

    tmp = ORACLE_FEED_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(prices))
    os.replace(tmp, ORACLE_FEED_FILE)


LISTING = {"action": "list_stock", "stock": "TSLA", "name": "Tesla", "supply": "100000"}


async def _stocks_before(client, urls, wallets, check):
    """Before the fork: the USD token stocks trade against, a funded trader, a refused listing."""
    from qrdx.exchange import ExchangeOpType as Op
    from integration_tests.config import STABLECOIN_SYMBOL
    from integration_tests.genesis_generator import stablecoin_address

    issuer, trader = wallets["Stablecoin Issuer"], wallets["Perp Trader"]
    rec = await _send(client, urls[0], issuer, Op.TOKEN_DEPLOY, {
        "name": "Testnet USD", "symbol": STABLECOIN_SYMBOL, "decimals": 6,
        "total_supply": "1000000", "mint_authority": issuer["address"]})
    check(bool(rec) and rec["success"], f"the USD token is deployed ({rec and rec['error']})")
    rec = await _send(client, urls[0], issuer, Op.TOKEN_TRANSFER, {
        "token_address": stablecoin_address(wallets), "to": trader["address"], "amount": "100000"})
    check(bool(rec) and rec["success"], f"the trader holds 100,000 of it ({rec and rec['error']})")
    rec = await _send(client, urls[0], wallets["Validator 0"], Op.GOV_PROPOSE, LISTING)
    check(bool(rec) and not rec["success"], f"before the fork, a listing is refused ({rec and rec['error']})")


async def _stocks_after(client, orch, urls, upgraded, wallets, check):
    """Past the fork: a stock listed by governance, priced, traded, closed and rebuilt."""
    from decimal import Decimal as D

    from qrdx.exchange import ExchangeOpType as Op
    from integration_tests.genesis_generator import stablecoin_address

    usd, trader = stablecoin_address(wallets), wallets["Perp Trader"]

    async def stocks():
        return [await _rpc(client, u, "exchange_getStocks") or [] for u in upgraded]

    async def until(want, seconds):
        """Every upgraded node's XTSLA once ``want`` holds on all (or what they last said)."""
        seen = []
        for _ in range(seconds * 2):
            seen = [s[0] if s else {} for s in await stocks()]
            if all(s and want(s) for s in seen):
                return True, seen
            await asyncio.sleep(0.5)
        return False, seen

    async def held(token, url=None):
        return D(await _rpc(client, url or urls[0], "exchange_getTokenBalance",
                            [token, trader["address"]]) or 0)

    async def ok(who, op, params, what):
        rec = await _send(client, urls[0], who, op, params)
        check(bool(rec) and rec["success"], f"{what} ({rec and rec.get('error')})")
        return (rec or {}).get("data") or {}

    pid = (await ok(wallets["Validator 0"], Op.GOV_PROPOSE, LISTING, "a listing is proposed")).get(
        "proposal_id")
    for i in range(3):
        await ok(wallets[f"Validator {i}"], Op.GOV_VOTE, {"proposal_id": pid, "support": True},
                 f"validator {i} approves it")
    proposal = await _rpc(client, urls[0], "governance_getProposal", [pid]) or {}
    rec = await _send(client, urls[0], trader, Op.GOV_EXECUTE, {"proposal_id": pid})
    check(bool(rec) and not rec["success"] and "timelocked" in (rec.get("error") or ""),
          f"it waits for its timelock ({rec and rec.get('error')})")
    for _ in range(120):
        st = await _rpc(client, urls[0], "governance_getStatus")
        if st and st["height"] >= (proposal.get("timelock_ends") or 0):
            break
        await asyncio.sleep(0.5)
    listed = await ok(trader, Op.GOV_EXECUTE, {"proposal_id": pid}, "anyone executes it")
    token, pair = listed.get("token_address"), listed.get("pair")
    good, seen = await until(lambda s: s["token_address"] == token, 20)
    check(good and not any(s["trading"] for s in seen),
          "every node lists XTSLA, not trading yet: no one has voted a price")

    _feed({"TSLA:stock": "250"})
    good, seen = await until(lambda s: s["trading"] and D(s["price"]) == 250, 30)
    check(good, f"the validators' votes price it at 250 on every node ({[s.get('price') for s in seen]})")
    await ok(trader, Op.SWAP, {"token_in": usd, "token_out": token, "amount_in": "25000"},
             "the trader buys 25,000 dollars of it")
    bought = await held(token)
    check(abs(bought - D(25000) * D("0.997") / 250) < D("1e-15"), f"…at 250 less the fee: {bought} XTSLA")
    await ok(trader, Op.PLACE_ORDER, {"pair": pair, "side": "buy", "order_type": "limit",
                                      "price": "245", "amount": "4"}, "a bid rests at 245")
    check(await held(token) == bought, "…unfilled at 250")
    _feed({"TSLA:stock": "240"})
    filled = bought
    for _ in range(60):
        filled = await held(token, upgraded[-1])
        if filled != bought:
            break
        await asyncio.sleep(0.5)
    check(filled == bought + 4, f"it fills from the pool when the votes reach it ({filled - bought})")
    before = await held(usd)
    await ok(trader, Op.SWAP, {"token_in": token, "token_out": usd, "amount_in": "10"}, "the trader sells 10")
    got = await held(usd) - before
    check(got == 10 * D("0.997") * 240, f"…and is paid {got} at 240 less the fee")
    rec = await _send(client, urls[0], trader, Op.TOKEN_DEPLOY,
                      {"name": "Tesla", "symbol": "XTSLA", "initial_supply": "1"})
    check(bool(rec) and not rec["success"], f"no one deploys another XTSLA ({rec and rec.get('error')})")

    logger.info("  the market closes: the feeds say nothing")
    _feed({})
    closed = time.monotonic()
    # Meanwhile a validator restarts: it rebuilds the stock from its chain.
    node = orch.node_processes[2]
    await node.stop()
    await node.start()
    for _ in range(120):
        heads = [((await _get(client, u, "/chain_spec")) or {}).get("head", -1) for u in (urls[0], urls[2])]
        if min(heads) > 0 and heads[0] - heads[1] <= 2:
            break
        await asyncio.sleep(0.5)
    # The last votes count for PERP_ORACLE_VOTE_MAX_AGE (60 s), then STOCK_PRICE_MAX_AGE (10 s).
    good, seen = await until(lambda s: not s["trading"], 90)
    check(good, f"with no new votes the pool stops on every node ({time.monotonic() - closed:.0f} s)")
    rec = await _send(client, urls[0], trader, Op.SWAP,
                      {"token_in": token, "token_out": usd, "amount_in": "1"})
    check(bool(rec) and not rec["success"], f"…and buys nothing ({rec and rec.get('error')})")
    seen = [s[0] if s else {} for s in await stocks()]
    st = seen[0]
    check(bool(st) and all(s == st for s in seen),
          f"a restarted validator and the others hold the same stock ({st})")
    holder = ((await _rpc(client, urls[0], "exchange_getPools", [token, usd])) or [{}])[0].get("holder_address")
    for u in upgraded:
        real = [D(await _rpc(client, u, "exchange_getTokenBalance", [t, holder]) or -1) for t in (token, usd)]
        check(real == [D(st["tokens_available"]), D(st["settlement_available"])],
              f"{u}: the pool holds what it says ({real[0]} XTSLA, {real[1]} dollars)")
    supply = (await _rpc(client, urls[0], "exchange_getToken", [token]) or {}).get("total_supply")
    check(D(supply or 0) == 100000 == D(st["tokens_available"]) + await held(token),
          f"no trade minted: {supply} exist, in the pool and with the trader")


async def _agree(client, upgraded, lo, hi, check):
    """Every upgraded node holds the same block at every height from ``lo`` to ``hi``."""
    agree = True
    for h in range(lo, hi + 1):
        hashes = set()
        for u in upgraded:
            b = await _get(client, u, f"/get_block?block={h}")
            blk = ((b or {}).get("result") or {}).get("block") or {}
            hashes.add(blk.get("hash") or blk.get("block_hash"))
        if len(hashes) != 1 or None in hashes:
            agree = False
            logger.info("    height %d: %s", h, hashes)
    check(agree and hi >= lo, f"upgraded nodes agree on every block hash from {lo} to {hi}")


async def _approve_fork_on_chain(client, urls, wallets, fork, check) -> bool:
    """Validator 0 proposes approving ``fork`` (its exact definition, from the node's spec), all
    three validators vote yes (2/3 of three equal stakes needs all three), and once the timelock
    ends validator 0 executes it. Each validator submits to its own node."""
    from qrdx.crypto.pq.dilithium import PQPrivateKey
    from qrdx.exchange import ExchangeOpType, ExchangeTransaction
    from integration_tests.config import CHAIN_ID

    async def send(i, op, params):
        w = wallets[f"Validator {i}"]
        key = PQPrivateKey.from_hex(w["private_key"], w["public_key"])
        for _ in range(4):
            nonce = int(await _rpc(client, urls[i], "exchange_getNonce", [w["address"]]))
            tx = ExchangeTransaction(chain_id=CHAIN_ID, op_type=op, sender=w["address"], nonce=nonce,
                                     params=params, gas_limit=2_000_000, gas_price=10 ** 9)
            tx.public_key = key.public_key.to_bytes()
            tx.signature = key.sign(tx.signing_bytes()).to_bytes()
            tx_hash = await _rpc(client, urls[i], "exchange_sendTransaction", [tx.to_dict()])
            for _ in range(60):
                rec = await _rpc(client, urls[i], "exchange_getTransactionReceipt", [tx_hash])
                if rec:
                    if not rec["success"] and "Invalid nonce" in (rec.get("error") or ""):
                        break
                    return rec
                await asyncio.sleep(2)
        return None

    params = await _rpc(client, urls[0], "governance_getForkApprovalParams", [fork])
    approve_by = params.pop("approve_by")
    rec = await send(0, ExchangeOpType.GOV_PROPOSE, {**params, "memo": "upgrade rehearsal"})
    if not (rec and rec["success"]):
        check(False, f"approval proposed ({rec and rec['error']})")
        return False
    pid = rec["data"]["proposal_id"]
    for i in range(3):
        rec = await send(i, ExchangeOpType.GOV_VOTE, {"proposal_id": pid, "support": True})
        check(bool(rec) and rec["success"], f"validator {i} approves ({rec and rec['error']})")
    proposal = await _rpc(client, urls[0], "governance_getProposal", [pid])
    for _ in range(120):
        status = await _rpc(client, urls[0], "governance_getStatus")
        if status and status["height"] >= proposal["timelock_ends"]:
            break
        await asyncio.sleep(2)
    rec = await send(0, ExchangeOpType.GOV_EXECUTE, {"proposal_id": pid})
    check(bool(rec) and rec["success"], f"approval executed ({rec and rec['error']})")
    approved_at = (rec or {}).get("data", {}).get("approved_at")
    check(approved_at is not None and approved_at <= approve_by,
          f"approved at block {approved_at}, in time for the fork (by {approve_by})")
    return bool(rec and rec["success"])


FORKS = {
    "randao": ("QRDX_TESTNET_RANDAO_FORK_HEIGHT", "randao_selection"),
    "books": ("QRDX_TESTNET_BOOKS_FORK_HEIGHT", "perp_market_liquidity"),
    "usd": ("QRDX_TESTNET_USD_FORK_HEIGHT", None),  # (a parameter, no feature)
    "stocks": ("QRDX_TESTNET_STOCKS_FORK_HEIGHT", "tokenized_stocks"),
}


async def main(args) -> int:
    env, feature = FORKS[args.fork]
    os.environ[env] = str(args.fork_height)
    if args.fork == "randao":
        os.environ.setdefault("QRDX_SLOT_DURATION_MS", "6000")
        os.environ.setdefault("QRDX_SLOTS_PER_EPOCH", "4")
    elif args.fork != "stocks":  # the public testnet's settings: perps settled in QRDX, 250 ms slots
        os.environ.setdefault("QRDX_TESTNET_PERP_COLLATERAL", "QRDX")

    from integration_tests.config import CONFIGS_DIR, GENESIS_FILE, TESTNET_DIR
    from integration_tests.orchestrator import TestnetOrchestrator

    orch = TestnetOrchestrator(force_regenerate=False)
    failures = []

    def check(ok, what):
        logger.info("  %s %s", "✓" if ok else "✗", what)
        if not ok:
            failures.append(what)

    try:
        await orch.setup()
        H = args.fork_height

        # The operator who did not upgrade: the same genesis, a spec without the fork.
        stale = orch.node_specs[-1]
        assert not stale.is_validator, "the stale node must be a full node"
        data = json.load(open(GENESIS_FILE))
        assert data["chain_spec"]["forks"], "the genesis does not schedule the fork"
        data["chain_spec"]["forks"] = []
        stale_genesis = TESTNET_DIR / "genesis_stale_no_fork.json"
        json.dump(data, open(stale_genesis, "w"), indent=2)
        env_path = CONFIGS_DIR / f"node{stale.node_id}.env"
        lines = [l for l in open(env_path).read().splitlines() if not l.startswith("QRDX_GENESIS_FILE=")]
        lines.append(f"QRDX_GENESIS_FILE={stale_genesis}")
        open(env_path, "w").write("\n".join(lines) + "\n")
        logger.info("Fork %r at height %d; node %d runs the stale spec (%s)",
                    args.fork, H, stale.node_id, stale_genesis.name)

        await orch.start_all_nodes()
        if not await orch.wait_network_ready():
            check(False, "network became ready")
            return 1

        urls = [p.url for p in orch.node_processes]
        upgraded = [u for s, u in zip(orch.node_specs, urls) if s.node_id != stale.node_id]
        stale_url = urls[[s.node_id for s in orch.node_specs].index(stale.node_id)]

        async with httpx.AsyncClient() as client:
            stale_id = ((await _rpc(client, stale_url, "p2p_getStatus")) or {}).get("node_id")
            before = [await _get(client, u, "/chain_spec") for u in upgraded]
            check(all(b and b["next_fork"] and b["next_fork"]["height"] == H for b in before),
                  f"every upgraded node schedules the fork at {H} before it")
            pre_stale = await _get(client, stale_url, "/chain_spec")
            check(bool(pre_stale) and pre_stale["next_fork"] is None and pre_stale["genesis_block_hash"]
                  == before[0]["genesis_block_hash"],
                  "the stale node shares the genesis block but schedules no fork")

            from integration_tests.config import WALLETS_DIR
            wallets = {}
            for i in range(3):
                wallets[f"Validator {i}"] = json.load(open(WALLETS_DIR / f"validator_{i}.json"))
            sides = None
            if args.fork in ("books", "usd", "stocks"):
                wallets["Perp Trader"] = json.load(open(WALLETS_DIR / "perp_trader.json"))
            if args.fork == "books":
                await _books_before(client, urls, wallets, check)
            if args.fork == "usd":
                wallets["Stablecoin Issuer"] = json.load(open(WALLETS_DIR / "stablecoin_issuer.json"))
                sides = await _usd_before(client, urls, wallets, check)
            if args.fork == "stocks":
                wallets["Stablecoin Issuer"] = json.load(open(WALLETS_DIR / "stablecoin_issuer.json"))
                await _stocks_before(client, urls, wallets, check)
            fork_name = "usd-settlement" if args.fork == "usd" else args.fork
            await _approve_fork_on_chain(client, urls, wallets, fork_name, check)
            upgraded_reports = [await _get(client, u, "/chain_spec") for u in upgraded]
            check(all(r and r["forks"][0]["approval"]["approved"] for r in upgraded_reports),
                  "every upgraded node sees the fork approved")
            stale_gov = await _rpc(client, stale_url, "governance_getStatus")
            check(bool(stale_gov) and len(stale_gov["fork_approvals"]) == 1,
                  "the stale node recorded the approval too (identical governance state)")

            target = H + args.past
            deadline = time.time() + args.timeout
            heads = []
            while time.time() < deadline:
                reports = [await _get(client, u, "/chain_spec") for u in upgraded]
                heads = [r["head"] if r else -1 for r in reports]
                logger.info("  heads %s (target %d)", heads, target)
                if min(heads) >= target:
                    break
                await asyncio.sleep(6)
            check(min(heads) >= target, f"the upgraded chain advanced past the fork to {target}")

            after = [await _get(client, u, "/chain_spec") for u in upgraded]
            check(all(a and a["forks"][0]["status"] == "active" and (feature is None or feature
                      in a["active_features"]) for a in after),
                  "every upgraded node reports the fork active")
            check(len({a["fork_id"]["hash"] for a in after if a}) == 1 and
                  after[0]["fork_id"]["hash"] != before[0]["fork_id"]["hash"],
                  "upgraded nodes share one post-fork fork id, different from the pre-fork one")

            await _agree(client, upgraded, max(1, H - 3), min(heads), check)

            if args.fork == "books":
                await _books_after(client, urls, upgraded, wallets, check)
            if args.fork == "stocks":
                await _stocks_after(client, orch, urls, upgraded, wallets, check)
                tips = [((await _get(client, u, "/chain_spec")) or {}).get("head", -1)
                        for u in upgraded]
                await _agree(client, upgraded, min(heads), min(tips), check)
            if args.fork == "usd":
                await _usd_after(client, urls, upgraded, wallets, sides, check)
                # The switch and the token moves after it: still one chain, block by block.
                await asyncio.sleep(5)
                tips = [((await _get(client, u, "/chain_spec")) or {}).get("head", -1)
                        for u in upgraded]
                await _agree(client, upgraded, min(heads), min(tips), check)
                health = [await _get(client, u, "/healthz") or {} for u in upgraded]
                check(all("previous_run" in h and h.get("unclean_exits") == 0 for h in health),
                      f"every node reports how its last run ended "
                      f"({[h.get('previous_run') for h in health]})")

            stale_report = await _get(client, stale_url, "/chain_spec")
            stale_head = stale_report["head"] if stale_report else -1
            logger.info("  stale node head %d (upgraded %d)", stale_head, min(heads))

        # Refusals, from the nodes' own logs (main._drop_if_incompatible / the handshake).
        refusals = sum(_log_count(s.log_dir, f"peer {stale_id} is incompatible")
                       for s in orch.node_specs if s.node_id != stale.node_id) if stale_id else 0
        stale_refusals = (_log_count(stale.log_dir, "is incompatible")
                          + _log_count(stale.log_dir, "refused our handshake"))
        check(refusals > 0, f"upgraded nodes refused the stale node after the fork "
                            f"({refusals} refusals logged)")
        check(stale_refusals > 0, f"the stale node refused the upgraded nodes "
                                  f"({stale_refusals} refusals logged)")
    finally:
        if not args.keep:
            await orch.stop_all_nodes()

    logger.info("")
    logger.info("UPGRADE REHEARSAL: %s", "PASSED" if not failures else f"FAILED ({len(failures)})")
    for f in failures:
        logger.info("  failed: %s", f)
    return 0 if not failures else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fork", choices=sorted(FORKS), default="randao")
    parser.add_argument("--fork-height", type=int, default=50)
    parser.add_argument("--past", type=int, default=30, help="blocks to run beyond the fork")
    parser.add_argument("--timeout", type=float, default=900.0, help="seconds to wait for the chain")
    parser.add_argument("--keep", action="store_true", help="leave the nodes running")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    sys.exit(asyncio.run(main(parser.parse_args())))
