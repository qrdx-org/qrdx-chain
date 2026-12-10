"""
Perps settle in USD: a fork switches a network that settled in QRDX to a USD token
(qrdx/exchange/handlers/perps.py ``switch_settlement``, chain_spec ``_check_settlement_switch``).

The clearinghouse always counted one unit of collateral as one dollar, so a network settling in
QRDX paid a dollar of profit as one QRDX (docs/KNOWN_ISSUES.md). The switch makes the unit a
dollar without touching any account: the QRDX backing the margin is burned and as much of the
token issued in its place, at the end of the first block from the fork's height in which the
token exists. Every path applies it (forward ≡ rebuild), and a new real network's genesis may
not settle in QRDX at all (``settlement_problem``).
"""

import json
import os
import tempfile
from decimal import Decimal

import pytest

from qrdx import chain_spec as cs, constants
from qrdx.crypto.pq.dilithium import PQPrivateKey
from qrdx.database_sqlite import DatabaseSQLite
from qrdx.exchange import (
    ExchangeOpType,
    ExchangeStateManager,
    ExchangeTransaction,
    block_processor as BP,
    encode_exchange_txs,
)

D = Decimal
BTC = "BTC-USD-PERP"
T0 = 1_700_000_000
FORK_HEIGHT = 4


class Key:
    def __init__(self):
        self.key = PQPrivateKey.generate()
        self.addr = self.key.public_key.to_address()
        self.nonce = 0

    def tx(self, op, params):
        t = ExchangeTransaction(op_type=op, sender=self.addr, nonce=self.nonce, params=params,
                                gas_limit=2_000_000, gas_price=10**9)
        t.public_key = self.key.public_key.to_bytes()
        t.signature = self.key.sign(t.signing_bytes()).to_bytes()
        self.nonce += 1
        return t


def _switch_spec(token: str, height: int = FORK_HEIGHT) -> cs.ChainSpec:
    """The running (dev) spec, settling in QRDX, with a fork switching perps to ``token``."""
    data = cs.active().to_dict()
    assert data["params"]["PERP_COLLATERAL_TOKEN"] == "QRDX"
    data["forks"] = [{"name": "usd-settlement", "height": height, "features": [],
                      "params": {"PERP_COLLATERAL_TOKEN": token}, "approval": "none"}]
    return cs.ChainSpec.from_dict(data)


@pytest.fixture
async def chain(monkeypatch, genesis_btc, oracle_committee):
    issuer, alice, bob = Key(), Key(), Key()
    usd = ExchangeStateManager.derive_token_address(issuer.addr, 0, "tUSD")
    monkeypatch.setattr(constants, "PERP_COLLATERAL_TOKEN", "QRDX")    # as the public testnet:
    monkeypatch.setattr(constants, "PERP_QUOTE", "USD")                # QRDX margin, USD quotes
    db = await DatabaseSQLite.create(db_path=tempfile.mktemp(suffix=".db"))

    async def add(h, txs=(), alloc=()):
        bh = f"{h:064x}"
        await db.add_block(block_hash=bh, block_height=h,
                           block_content=oracle_committee.genesis if h == 0 else "",
                           validator_address="0xPQ" + "00" * 32, timestamp=T0 + 2 * h)
        for i, (r, a) in enumerate(alloc):
            await db.add_transaction(tx_hash=f"a{h}{i}", block_hash=bh, tx_hex=json.dumps(
                {"type": "genesis_allocation", "recipient": r, "amount": a}))
        if txs:
            await db.add_block_exchange_txs(bh, encode_exchange_txs(list(txs)))

    await add(0, alloc=[(k.addr, "1000") for k in (issuer, alice, bob)]
              + [(oracle_committee.address, "1000")])
    await db.seed_genesis_account_state()
    await db.connection.commit()
    ExchangeStateManager.reset_instance()
    mgr = ExchangeStateManager.get_instance()
    BP.apply_enforcement(mgr)

    async def apply(h, txs=()):
        """Store the block and apply it the way every importer does."""
        await add(h, txs)
        if txs:
            await BP.preload_sender_balances(db, txs, mgr)
            await BP.preload_token_balances(db, txs, mgr)
            ok, err, _ = BP.process_exchange_transactions(h, float(T0 + 2 * h), list(txs), mgr)
            assert ok, err
            mgr.commit_block()
            await BP.flush_exchange_balance_deltas(db, mgr, enforce=True)
            await BP.flush_token_balance_deltas(db, mgr)
            results = list(mgr._block_results)
            assert all(r.success for r in results), [r.error for r in results]
        else:
            await BP.tick_and_flush(db, h, float(T0 + 2 * h), mgr)
        await db.connection.commit()

    with cs.use_spec(_switch_spec(usd)):
        yield db, mgr, apply, usd, issuer, alice, bob, oracle_committee
    ExchangeStateManager.reset_instance()
    path = db.db_path
    await db.close()
    os.remove(path)


async def _trade_in_qrdx(apply, alice, bob, committee):
    """Before the fork: margin in QRDX, a position each side and a resting order."""
    await apply(1, [committee.vote({"BTC": "30000"})])
    await apply(2, [k.tx(ExchangeOpType.PERP_DEPOSIT, {"amount": "200"}) for k in (alice, bob)])
    await apply(3, [
        bob.tx(ExchangeOpType.PERP_ORDER, {"market_id": BTC, "side": "sell", "size": "0.01",
                                           "price": "30000"}),
        alice.tx(ExchangeOpType.PERP_ORDER, {"market_id": BTC, "side": "buy", "size": "0.01",
                                             "price": "30000"}),
        alice.tx(ExchangeOpType.PERP_ORDER, {"market_id": BTC, "side": "buy", "size": "0.01",
                                             "price": "29000"}),
    ])


def _book(mgr):
    """Every account's collateral, positions and resting orders, and the holder mirror."""
    ch = mgr.clearinghouse
    accounts = {o: (a.collateral, {m: (p.size, p.entry_price) for m, p in a.positions.items()})
                for o, a in ch.accounts.peek_items()}
    m = ch.markets[BTC]
    orders = sorted((oid, m.book.get_order(oid).amount) for oid in m.orders)
    return accounts, orders, ch.holder_balance


async def test_a_fork_switches_qrdx_margin_to_the_usd_token(chain):
    db, mgr, apply, usd, issuer, alice, bob, committee = chain
    holder = mgr.perps_holder_address()
    await _trade_in_qrdx(apply, alice, bob, committee)
    before = _book(mgr)
    backing = before[2]
    assert backing > 0 and await db.get_address_balance(holder) == backing
    assert before[0][alice.addr][1][BTC][0] == D("0.01") and len(before[1]) == 1
    seen = []
    record = mgr.record_tick_events
    mgr.record_tick_events = lambda events: (seen.extend(events or []), record(events))

    # The fork's height, but no such token yet: the switch waits, perps still settle in QRDX.
    await apply(FORK_HEIGHT)
    assert mgr.perp_collateral_token() == "QRDX"
    assert mgr.clearinghouse.settlement_token == ""
    from qrdx.exchange import views

    pending = views.settlement(mgr)["pending"]
    assert pending["token"] == usd and pending["token_exists"] is False

    # The token is issued: at the end of that block the margin is re-denominated.
    await apply(5, [issuer.tx(ExchangeOpType.TOKEN_DEPLOY, {
        "name": "Test USD", "symbol": "tUSD", "decimals": 6, "total_supply": "1000000"})])
    assert mgr.perp_collateral_token() == usd
    assert _book(mgr) == before                            # every account exactly as it was
    assert mgr.clearinghouse.identity_gap() == 0
    assert await db.get_address_balance(holder) == 0       # the QRDX backing burned…
    assert await db.get_token_balance(usd, holder) == backing   # …and the token in its place
    assert mgr.tokens.peek(usd).supply == D(1000000) + backing
    view = views.settlement(mgr)
    assert view["token"] == usd and view["symbol"] == "tUSD" and view["switched"]
    assert view["pending"] is None
    switched = [e for e in seen if e["type"] == "settlement_switched"]
    assert switched == [{"type": "settlement_switched", "from": "QRDX", "to": usd,
                         "symbol": "tUSD", "redenominated": str(backing)}]

    # From the next block on, margin moves in the token: a withdrawal pays it, a deposit takes
    # it, and QRDX deposits are no more.
    qrdx_alice = await db.get_address_balance(alice.addr)
    await apply(6, [alice.tx(ExchangeOpType.PERP_WITHDRAW, {"amount": "50"}),
                    issuer.tx(ExchangeOpType.TOKEN_TRANSFER,
                              {"token_address": usd, "to": bob.addr, "amount": "500"})])
    assert await db.get_token_balance(usd, alice.addr) == D(50)
    assert await db.get_address_balance(alice.addr) < qrdx_alice   # (only its gas)
    await apply(7, [bob.tx(ExchangeOpType.PERP_DEPOSIT, {"amount": "100"})])
    assert await db.get_token_balance(usd, bob.addr) == D(400)
    assert await db.get_token_balance(usd, holder) == backing - 50 + 100
    assert mgr.clearinghouse.holder_balance == backing - 50 + 100
    assert mgr.clearinghouse.identity_gap() == 0

    # Every path applies it the same: a rebuild from the stored blocks reaches the same state.
    forward = (await db.get_account_state_root(), await db.get_token_balances_root(),
               mgr.compute_state_root())
    await db.clear_account_state()
    await db.seed_genesis_account_state()
    await db.connection.commit()
    await db.clear_token_balances()
    ExchangeStateManager.reset_instance()
    await BP.rebuild_exchange_state_from_chain(db, flush_to_account_state=True)
    await db.connection.commit()
    rebuilt = ExchangeStateManager.get_instance()
    assert rebuilt.perp_collateral_token() == usd
    assert (await db.get_account_state_root(), await db.get_token_balances_root(),
            rebuilt.compute_state_root()) == forward


async def test_the_switch_waits_for_a_token_it_can_issue(chain):
    """A token whose cap the issue would pass (or a paused one): perps keep settling in QRDX
    until it can be issued — block after block, the same on every node."""
    db, mgr, apply, usd, issuer, alice, bob, committee = chain
    await _trade_in_qrdx(apply, alice, bob, committee)
    await apply(FORK_HEIGHT, [issuer.tx(ExchangeOpType.TOKEN_DEPLOY, {
        "name": "Test USD", "symbol": "tUSD", "decimals": 6, "total_supply": "1000000",
        "max_supply": "1000000"})])
    await apply(5)
    assert mgr.perp_collateral_token() == "QRDX"
    assert await db.get_address_balance(mgr.perps_holder_address()) == mgr.clearinghouse.holder_balance


async def test_the_root_is_unchanged_until_the_switch():
    """The switch's record enters the exchange's commitment only once it is made: a chain that
    never switches keeps its roots."""
    from qrdx.exchange.clearinghouse import Clearinghouse

    ch = Clearinghouse()
    before = (ch.commitment(), ch.state_hash())
    ch.settlement_token = ""
    assert (ch.commitment(), ch.state_hash()) == before
    ch.set_settlement_token("0x" + "ab" * 20)
    assert ch.commitment() != before[0] and ch.state_hash() != before[1]


def test_a_token_perp_is_repriced_not_carried():
    """A token perp is priced in the settlement asset: at the switch its positions close at its
    mark (zero-sum) and its price state clears; it stays listed, to be priced afresh."""
    from qrdx.exchange.clearinghouse import _PRICE_STATE_FIELDS, Clearinghouse, Market

    ch = Clearinghouse()
    token = "0x" + "cd" * 20
    mid = ch.create_market(token, spot_token=token).id
    ch.set_spot_reading(mid, D("2"), D(1_000_000), D(T0))
    ch.new_block(D(T0))
    for who in ("alice", "bob", "mm"):
        ch.deposit(who, D(1000))
    ch.set_leverage("alice", mid, D(2), True)                         # (token perps: isolated)
    ch.set_leverage("bob", mid, D(2), True)
    ch.place_order("bob", mid, "s1", "sell", D(10), D(2), 0)
    ch.place_order("alice", mid, "b1", "buy", D(10), D(2), 0)
    ch.set_leverage("mm", mid, D(2), True)
    ch.place_order("mm", mid, "rest", "buy", D(5), D("1.9"), 0)        # a resting order
    m = ch.markets[mid]
    assert m.open_interest == D(10) and len(m.orders) == 1

    def total():
        return sum((a.collateral for a in ch.accounts.values()), D(0)) + sum(
            (p.isolated_margin for a in ch.accounts.values() for p in a.positions.values()),
            D(0))

    held = total()
    out = ch.reprice(mid)
    assert {c["owner"] for c in out["closed"]} == {"alice", "bob"}
    assert m.open_interest == 0 and ch.net_size(mid) == 0 and not len(m.orders)
    assert m.settled_price == 0 and mid in ch.markets                 # still listed
    assert all(getattr(m, f) == Market.__dataclass_fields__[f].default
               for f in _PRICE_STATE_FIELDS)
    assert total() == held and ch.identity_gap() == 0                 # zero-sum


def test_the_bridge_and_the_spec_derive_one_bridged_address():
    from qrdx.exchange.bridge import token_address

    assert cs.bridge_token_address(1, cs.USDC_ETHEREUM) == token_address(1, cs.USDC_ETHEREUM)
    assert cs.MAINNET_SETTLEMENT_PARAMS["PERP_COLLATERAL_TOKEN"] == token_address(
        1, cs.USDC_ETHEREUM)


def _spec(params=None, forks=(), *, network="qrdx-testnet", chain_id=7620, dev=False):
    return cs.build_spec(network, chain_id, dict(params or {}), dev=dev, forks=list(forks))


def _fork(token, height=100, name="usd"):
    return {"name": name, "height": height, "features": [],
            "params": {"PERP_COLLATERAL_TOKEN": token}}


@pytest.mark.parametrize("genesis, forks, refusal", [
    ("QRDX", [_fork("0x" + "ab" * 20)], None),
    ("", [_fork("0x" + "ab" * 20)], None),
    ("QRDX", [_fork("QRDX")], "by its address"),
    ("QRDX", [_fork("0x" + "AB" * 20)], "by its address"),
    ("QRDX", [_fork("")], "by its address"),
    ("0x" + "cd" * 20, [_fork("0x" + "ab" * 20)], "already settle in the token"),
    ("QRDX", [_fork("0x" + "ab" * 20), _fork("0x" + "ef" * 20, 200, "again")],
     "already settle in the token"),
    ("QRDX", [_fork(cs.bridge_token_address(1, cs.USDC_ETHEREUM))], "is the bridged USDC"),
])
def test_a_fork_switches_settlement_only_from_qrdx_to_an_unbridged_token(genesis, forks, refusal):
    params = {"PERP_COLLATERAL_TOKEN": genesis,
              "BRIDGE_ASSETS": cs.MAINNET_SETTLEMENT_PARAMS["BRIDGE_ASSETS"]}
    if refusal is None:
        spec = _spec(params, forks)
        assert cs.param_in_force("PERP_COLLATERAL_TOKEN", 99, spec) == genesis
        assert spec.param_at("PERP_COLLATERAL_TOKEN", 100) == forks[-1]["params"][
            "PERP_COLLATERAL_TOKEN"]
    else:
        with pytest.raises(cs.ChainSpecError, match=refusal):
            _spec(params, forks)


def test_a_new_real_network_does_not_settle_in_qrdx():
    assert cs.settlement_problem(_spec({"PERP_COLLATERAL_TOKEN": "QRDX"}, dev=True,
                                       network="qrdx-dev", chain_id=88888)) is None
    assert "not QRDX" in cs.settlement_problem(_spec({"PERP_COLLATERAL_TOKEN": "qrdx"}))
    assert cs.settlement_problem(_spec({"PERP_COLLATERAL_TOKEN": "0x" + "ab" * 20})) is None
    assert cs.settlement_problem(_spec({"PERP_COLLATERAL_TOKEN": ""})) is None
    mainnet = {"network": "qrdx-mainnet", "chain_id": 762}
    assert cs.settlement_problem(_spec(cs.MAINNET_SETTLEMENT_PARAMS, **mainnet)) is None
    assert "BRIDGE_ASSETS token" in cs.settlement_problem(
        _spec({"PERP_COLLATERAL_TOKEN": "0x" + "ab" * 20}, **mainnet))
    unlimited = {**cs.MAINNET_SETTLEMENT_PARAMS, "BRIDGE_MINT_LIMITS": []}
    assert "no entry for USDC" in cs.settlement_problem(_spec(unlimited, **mainnet))


async def test_a_reorg_takes_the_switch_back(chain):
    """The block that switched, taken back out (the per-block undo a reorg uses: qrdx/exchange/
    block_undo.py): perps settle in QRDX again, the token's issue is gone, the root is the one
    the block found — and the switch runs again when its block, or another, is applied."""
    from test_block_undo import norm

    from qrdx.exchange import block_undo

    db, mgr, apply, usd, issuer, alice, bob, committee = chain
    await _trade_in_qrdx(apply, alice, bob, committee)
    await apply(FORK_HEIGHT)
    deploy = issuer.tx(ExchangeOpType.TOKEN_DEPLOY, {
        "name": "Test USD", "symbol": "tUSD", "decimals": 6, "total_supply": "1000000"})
    block_undo.invalidate()
    before, root = norm(mgr.capture()), mgr.compute_state_root()
    opened = block_undo.open_block(mgr, 5)
    try:
        await BP.preload_sender_balances(db, [deploy], mgr)
        await BP.preload_token_balances(db, [deploy], mgr)
        ok, err, _ = BP.process_exchange_transactions(5, float(T0 + 10), [deploy], mgr)
        assert ok, err
        mgr.commit_block()
    finally:
        block_undo.close_block(opened, applied=True)
    assert mgr.perp_collateral_token() == usd
    switched = mgr.compute_state_root()
    assert block_undo.take_back(mgr, 4) == 1
    assert mgr.perp_collateral_token() == "QRDX" and mgr.tokens.peek(usd) is None
    assert mgr.compute_state_root() == root and norm(mgr.capture()) == before
    # The same block again: the same switch, the same root.
    await BP.preload_sender_balances(db, [deploy], mgr)
    await BP.preload_token_balances(db, [deploy], mgr)
    ok, err, _ = BP.process_exchange_transactions(5, float(T0 + 10), [deploy], mgr)
    assert ok, err
    mgr.commit_block()
    assert mgr.perp_collateral_token() == usd and mgr.compute_state_root() == switched
