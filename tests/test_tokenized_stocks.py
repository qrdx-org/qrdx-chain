"""
Tokenized stocks (qrdx/exchange/stocks.py, docs/TOKENIZED_STOCKS.md): XTSLA follows Tesla.

Only an approved proposal creates one. Its whole supply starts in its pool and never changes; the
pool trades at the price the validators vote, from what it holds; the pair's order book trades
beside it. What must hold: no trade mints, the pool never pays out more than it has, no price
means no trade, and every path (forward, rebuild, undo, native and Python) agrees.
"""
import json
import os
import random
from decimal import Decimal

import pytest
import test_block_undo as U
import test_reorg_rebuild_equivalence as E

from qrdx import chain_spec as cs, constants as C
from qrdx.crypto.pq.dilithium import PQPrivateKey
from qrdx.exchange import (
    ExchangeOpType as Op,
    ExchangeStateManager,
    ExchangeTransaction,
    block_processor as BP,
    block_undo,
    encode_exchange_txs,
    governance,
    stocks,
    views,
)
from qrdx.exchange.amm import FeeTier

D = Decimal
V1, V2, V3 = ("0xPQ" + c * 64 for c in "123")
ALICE, BOB = "0xPQ" + "a" * 64, "0xPQ" + "b" * 64
USD = "0x" + "33" * 20
XTSLA = stocks.stock_token_address("TSLA")
PAIR = f"{XTSLA}:{USD}"
T0 = 1_700_000_000
FEE = D("0.003")


class Chain:
    """One node's exchange, block by block, its token ledger kept as the node's would be."""

    def __init__(self):
        ExchangeStateManager.reset_instance()
        self.m = ExchangeStateManager.get_instance()
        BP.apply_enforcement(self.m)
        self.m.oracle_committee = {V1.lower(): D(40), V2.lower(): D(30), V3.lower(): D(30)}
        self.nonces, self.seq = {}, 0
        self.height, self.now = 0, T0
        self.ledger = {(ALICE, USD): D(1_000_000), (BOB, USD): D(1_000_000)}
        self.m.tokens.deploy(USD, V1, 0, name="USD", symbol="USD", initial_supply=2_000_000)

    def tx(self, sender, op, gas_limit=2_000_000, **params):
        n = self.nonces.get(sender, 0)
        self.nonces[sender] = n + 1
        return ExchangeTransaction(op_type=op, sender=sender, nonce=n, params=params,
                                   gas_limit=gas_limit)

    def votes(self, price, key="TSLA:stock", voters=(V1, V2, V3)):
        self.seq += 1
        return [ExchangeTransaction(op_type=Op.ORACLE_VOTE, sender=v, nonce=self.seq,
                                    params={"prices": {key: str(price)}}, gas_limit=100_000)
                for v in voters]

    def block(self, *txs, height=None, dt=1):
        self.height = height or self.height + 1
        self.now += dt
        for t in txs:
            self.m.set_available_balance(t.sender, D(100_000_000))
        for (who, token), amount in self.ledger.items():
            self.m.set_available_token_balance(who, token, amount)
        for who in {t.sender for t in txs} | {self.holder, self.m.orderbook_escrow_address(PAIR)}:
            for token in (USD, XTSLA):
                if (who, token) not in self.ledger:
                    self.m.set_available_token_balance(who, token, D(0))
        ok, err, root = BP.process_exchange_transactions(self.height, self.now, list(txs), self.m)
        assert ok, err
        for key, delta in self.m.token_balance_deltas().items():
            self.ledger[key] = self.ledger.get(key, D(0)) + delta
            assert self.ledger[key] >= 0, f"{key} overdrawn"
        self.m.commit_block()
        self.check()
        return root

    def run(self, sender, op, **params):
        t = self.tx(sender, op, **params)
        self.block(t)
        return t

    def ok(self, sender, op, **params):
        t = self.run(sender, op, **params)
        assert t.success, t.error
        return t.result

    @property
    def holder(self):
        return self.m.pool_holder_address(stocks.stock_pool_id("TSLA"))

    @property
    def pool(self):
        return stocks.stock_pool(self.m.pool_manager, "TSLA")

    def held(self, who, token=XTSLA):
        return self.ledger.get((who, token), D(0))

    def check(self):
        """After every block: the pool's own books are its real balances, and no trade minted."""
        if self.pool is None:
            return
        st = self.pool.state
        assert self.held(self.holder) == st.reserve0 and self.held(self.holder, USD) == st.reserve1
        total = sum((a for (_w, t), a in self.ledger.items() if t == XTSLA), D(0))
        assert total == self.m.tokens.peek(XTSLA).supply

    def govern(self, **params):
        p = self.ok(V1, Op.GOV_PROPOSE, **params)["proposal_id"]
        self.ok(V1, Op.GOV_VOTE, proposal_id=p, support=True)
        self.ok(V2, Op.GOV_VOTE, proposal_id=p, support=True)
        self.height = self.m.governance.proposals[p].timelock_ends
        return self.run(ALICE, Op.GOV_EXECUTE, proposal_id=p)

    def list(self, **over):
        t = self.govern(**{"action": "list_stock", "stock": "TSLA", "name": "Tesla",
                           "supply": "10000", **over})
        assert t.success, t.error
        return t.result

    def swap(self, who, amount, buy=True, **kw):
        return self.run(who, Op.SWAP, token_in=USD if buy else XTSLA,
                        token_out=XTSLA if buy else USD, amount_in=str(amount), **kw)


@pytest.fixture(autouse=True)
def _env(monkeypatch, no_trading_fees):
    monkeypatch.setattr(C, "PERP_COLLATERAL_TOKEN", USD)
    yield
    ExchangeStateManager.reset_instance()


@pytest.fixture
def chain():
    c = Chain()
    c.list()
    c.block(*c.votes(250))
    return c


# ── only governance creates one ────────────────────────────────────────────


def test_an_approved_proposal_creates_the_token_with_its_supply_in_its_pool():
    c = Chain()
    c.block(*c.votes(250))  # a vote for a stock no one listed: skipped, the vote stands
    r = c.list()
    assert (r["symbol"], r["token_address"], r["pair"]) == ("XTSLA", XTSLA, PAIR)
    t = c.m.tokens.peek(XTSLA)
    assert (t.supply, t.max_supply, t.mint_authority, t.stock) == (D(10000), D(10000), None, "TSLA")
    assert c.held(c.holder) == 10000 and c.held(ALICE) == c.held(V1) == 0  # no one is given any
    assert "stock_price" in {p["power"] for p in t.issuer_powers()}
    assert not c.run(V1, Op.TOKEN_MINT, token_address=XTSLA, amount="1").success


def test_a_proposal_that_does_not_pass_creates_nothing():
    c = Chain()
    body = dict(action="list_stock", stock="TSLA", name="Tesla", supply="10000")
    assert not c.run(ALICE, Op.GOV_PROPOSE, **body).success  # not a validator
    p = c.ok(V1, Op.GOV_PROPOSE, **body)["proposal_id"]
    c.ok(V1, Op.GOV_VOTE, proposal_id=p, support=True)
    assert not c.run(ALICE, Op.GOV_EXECUTE, proposal_id=p).success
    c.ok(V2, Op.GOV_VOTE, proposal_id=p, support=True)  # passed: now the timelock
    assert not c.run(ALICE, Op.GOV_EXECUTE, proposal_id=p).success
    assert c.pool is None and c.m.tokens.peek(XTSLA) is None


@pytest.mark.parametrize("bad", [
    {"stock": "tsla"}, {"stock": "TSLA:USD"}, {"stock": None}, {"supply": "0"}, {"supply": None},
    {"supply": "NaN"}, {"fee_tier": 1234}, {"fee_tier": True}, {"name": ""}, {"name": "a\nb"},
    {"shares_per_token": "-1"}, {"supply": "1e999999"}, {"shares_per_token": "1e-999999"},
])
def test_a_malformed_listing_is_refused(bad):
    c = Chain()
    t = c.run(V1, Op.GOV_PROPOSE, **{"action": "list_stock", "stock": "TSLA", "name": "Tesla",
                                     "supply": "10000", **bad})
    assert not t.success


def test_no_one_makes_or_imitates_one_at_will(chain):
    c = chain
    for symbol in ("XTSLA", "xtsla"):
        t = c.run(ALICE, Op.TOKEN_DEPLOY, name="Tesla", symbol=symbol, initial_supply="1")
        assert not t.success and "tokenized stock" in t.error
    mine = c.ok(ALICE, Op.TOKEN_DEPLOY, name="T", symbol="TOK", initial_supply="5", stock="TSLA",
                metadata_authority=ALICE)["token_address"]
    assert c.m.tokens.peek(mine).stock == ""  # no parameter claims it
    assert not c.run(ALICE, Op.TOKEN_UPDATE_METADATA, token_address=mine, symbol="XTSLA").success
    assert not c.run(ALICE, Op.CREATE_POOL, token0=XTSLA, token1=USD, fee_tier=500,
                     initial_price="1").success
    assert not c.run(ALICE, Op.CREATE_POOL, token0=XTSLA, token1=mine, fee_tier=500,
                     initial_price="1").success
    pid = c.pool.state.id
    assert not c.run(ALICE, Op.ADD_LIQUIDITY, pool_id=pid, amount="5", tick_lower=-60,
                     tick_upper=60).success
    assert not c.run(ALICE, Op.REMOVE_POOL, pool_id=pid).success
    assert not c.run(ALICE, Op.CREATE_MARKET, token=XTSLA, liquidity="1").success
    assert not c.govern(action="list_stock", stock="TSLA", name="Again", supply="5").success


def test_nothing_changes_before_the_fork(monkeypatch):
    real = cs.is_active
    monkeypatch.setattr(cs, "is_active", lambda f, h: f != stocks.FEATURE and real(f, h))
    c = Chain()
    t = c.run(V1, Op.GOV_PROPOSE, action="list_stock", stock="TSLA", name="Tesla", supply="1")
    assert not t.success and "not in force" in t.error
    v = c.votes(250)[0]
    c.block(v)
    assert not v.success and "no market" in v.error  # as every release before it answered
    c.ok(ALICE, Op.TOKEN_DEPLOY, name="Tesla", symbol="XTSLA", initial_supply="1")
    assert "stocks" not in json.dumps(c.m.oracle_state())


# ── the price is the validators' ───────────────────────────────────────────


def test_the_pool_trades_at_the_voted_price(chain):
    c = chain
    r = c.swap(ALICE, 25_000)
    assert r.success, r.error
    assert c.held(ALICE) == (D(25_000) * (1 - FEE) / 250).quantize(D("1e-18"))
    assert c.pool.state.price == 250  # its size moved nothing
    c.block(*c.votes(260))
    assert c.pool.state.price == 260
    before = c.held(ALICE, USD)
    assert c.swap(ALICE, 10, buy=False).success
    assert c.held(ALICE, USD) - before == 10 * (1 - FEE) * 260


@pytest.mark.parametrize("price", ["1e999999", "1e-999999", "0", "-1", "NaN", "Infinity", [], "x"])
def test_an_absurd_price_never_reaches_the_tick(chain, price):
    c = chain
    votes = c.votes(250)
    for v in votes:
        v.params["prices"]["TSLA:stock"] = price
    c.block(*votes)
    assert not any(v.success for v in votes) and c.pool.state.price == 250


def test_the_largest_and_smallest_prices_hold(chain):
    for share, ratio in (("1e9", "1e9"), ("1e-9", "1e-9")):
        pool = _bare(share, 1000, 1000)
        pool.update(shares_per_token=D(ratio))
        assert pool.state.price == D(share) * D(ratio)
        assert pool.quote(D(1), True, sqrt_limit=D("1e-30")).amount_out >= 0


def test_a_minority_of_the_stake_does_not_move_it(chain):
    c = chain
    c.block(*c.votes(999, voters=(V3,)))
    assert c.pool.state.price == 250


def test_a_jump_is_walked_not_taken(chain):
    c = chain
    c.block(*c.votes(1000))  # at most ORACLE_MAX_STEP_BPS a second
    assert c.pool.state.price == 250 * (1 + D(C.ORACLE_MAX_STEP_BPS) / 10_000)


def test_without_current_votes_it_stops_and_the_book_does_not(chain):
    c = chain
    c.ok(ALICE, Op.SWAP, token_in=USD, token_out=XTSLA, amount_in="1000")
    c.block(dt=C.PERP_ORACLE_VOTE_MAX_AGE + 1)  # the market closed: no more votes
    c.block(dt=int(stocks.STOCK_PRICE_MAX_AGE) + 1)
    assert not c.swap(ALICE, 100).success and not c.swap(ALICE, 1, buy=False).success
    assert views.stock(c.m, "TSLA")["trading"] is False
    c.ok(ALICE, Op.PLACE_ORDER, pair=PAIR, side="sell", amount="1", price="240", order_type="limit")
    c.ok(BOB, Op.PLACE_ORDER, pair=PAIR, side="buy", amount="1", price="240", order_type="limit")
    assert c.held(BOB) == 1
    c.block(*c.votes(255))
    assert c.swap(ALICE, 100).success and c.pool.state.price == 255


def test_the_first_transaction_after_a_halt_cannot_take_the_old_price(chain):
    c = chain
    t = c.tx(ALICE, Op.SWAP, token_in=USD, token_out=XTSLA, amount_in="100")
    c.block(t, dt=600)
    assert not t.success


# ── liquidity is what is bought and sold ───────────────────────────────────


def test_it_pays_sellers_only_what_buyers_paid(chain):
    c = chain
    assert c.swap(ALICE, 2_500).success
    c.block(*c.votes(262))
    for _ in range(16):  # Tesla doubles: the pool owes nothing it does not hold
        c.block(*c.votes(500))
    assert c.pool.state.price == 500
    mine, paid_in = c.held(ALICE), c.held(c.holder, USD)
    assert c.swap(ALICE, mine, buy=False).success  # what fits
    assert c.held(c.holder, USD) == 0 and c.held(ALICE, USD) == 1_000_000
    assert paid_in == 2_500 and c.held(ALICE) > mine / 3  # the rest is still theirs
    assert not c.swap(ALICE, 1, buy=False).success


def test_it_sells_no_more_than_its_supply(chain):
    c = chain
    c.ledger[(ALICE, USD)] = D(5_000_000)
    assert c.swap(ALICE, 5_000_000).success
    assert c.held(ALICE) == 10_000 and c.pool.state.reserve0 == 0
    assert D(2_507_000) < 5_000_000 - c.held(ALICE, USD) < D(2_508_000)
    assert not c.swap(BOB, 100).success


# ── the order book beside it ───────────────────────────────────────────────


def test_a_buyer_takes_the_cheaper_of_the_book_and_the_pool(chain):
    c = chain
    assert c.swap(BOB, 25_000).success
    c.ok(BOB, Op.PLACE_ORDER, pair=PAIR, side="sell", amount="2", price="250.5", order_type="limit")
    r = c.swap(ALICE, 1_000)  # 2 at 250.5 from the book, the rest at 250.75 from the pool
    assert r.success and {f["venue"] for f in r.result["fills"]} == {"clob", "amm"}
    rest = ((1_000 - 501) * (1 - FEE) / 250).quantize(D("1e-18"), rounding="ROUND_DOWN")
    assert abs(c.held(ALICE) - 2 - rest) <= D("1e-17")


def test_a_limit_order_fills_when_the_stock_reaches_it(chain):
    c = chain
    r = c.ok(ALICE, Op.PLACE_ORDER, pair=PAIR, side="buy", amount="4", price="245", order_type="limit")
    assert c.held(ALICE) == 0
    c.block(*c.votes(244))
    c.block()
    assert c.held(ALICE) == 4, r  # filled by the pool at the tick, at its ask
    paid = 1_000_000 - c.held(ALICE, USD)
    assert abs(paid - 4 * D(244) / (1 - FEE)) < D("1e-15")


def test_an_order_placed_while_the_pool_was_shut_fills_when_it_opens(chain):
    c = chain
    c.block(dt=C.PERP_ORACLE_VOTE_MAX_AGE + 1)
    c.block(dt=20)
    c.ok(ALICE, Op.PLACE_ORDER, pair=PAIR, side="buy", amount="4", price="251", order_type="limit")
    c.block()
    assert c.held(ALICE) == 0
    c.block(*c.votes(250))  # the same price as before it shut
    assert c.held(ALICE) == 4


def test_a_stop_watches_the_stock_itself(chain):
    c = chain
    assert c.swap(BOB, 50_000).success and c.swap(ALICE, 2_500).success
    mine = c.held(ALICE)
    c.ok(ALICE, Op.PLACE_ORDER, pair=PAIR, side="sell", amount=str(mine),
         order_type="stop_loss", stop_price="240")
    c.block(*c.votes(239))  # no one traded
    assert c.held(ALICE) == 0 and c.held(ALICE, USD) > 1_000_000 - 2_500


# ── after it is listed ─────────────────────────────────────────────────────


def _update(c, **p):
    t = c.govern(action="update_stock", stock="TSLA", **p)
    return t.success, t.result if t.success else t.error


def test_a_split_pauses_the_pool_until_it_is_reopened(chain):
    c = chain
    assert c.swap(ALICE, 2_500).success
    ok, r = _update(c, shares_per_token="3")
    assert ok and r["status"] == "paused"
    c.block(*c.votes(250))  # executed before the split: 750 would be wrong, and no one trades it
    assert not c.swap(ALICE, 1, buy=False).success
    for _ in range(40):
        c.block(*c.votes("83.33"))
    assert _update(c, status="open")[0]
    c.block(*c.votes("83.33"))
    assert c.pool.state.price == D("249.99")
    assert c.swap(ALICE, 1, buy=False).success


def test_closing_buys_back_and_sells_no_more(chain):
    c = chain
    assert c.swap(ALICE, 25_000).success
    assert _update(c, status="closing", price="254.2")[0]
    c.block(dt=100_000)  # delisted from its exchange: no votes ever again
    assert not c.swap(BOB, 100).success
    before = c.held(ALICE, USD)
    assert c.swap(ALICE, 10, buy=False).success
    assert c.held(ALICE, USD) - before == 10 * (1 - FEE) * D("254.2")


@pytest.mark.parametrize("bad", [
    {}, {"status": "gone"}, {"status": "open", "shares_per_token": "2"},
    {"status": "open", "price": "5"}, {"status": "open", "stock": "NOPE"},
])
def test_a_malformed_or_misplaced_update_is_refused(chain, bad):
    c = chain
    body = {"action": "update_stock", "stock": "TSLA", **bad}
    t = c.run(V1, Op.GOV_PROPOSE, **body)
    assert not t.success or not c.govern(**body).success


# ── the pool's arithmetic ──────────────────────────────────────────────────


def _bare(price, reserve0, reserve1, tier=FeeTier.MEDIUM):
    pool = stocks.StockPool(stocks.StockState(
        id="p", token0="0x1", token1="0x2", fee_tier=tier, pool_type=0, creator="",
        reserve0=D(reserve0), reserve1=D(reserve1)))
    pool.set_share_price(D(price), D(0))
    return pool


@pytest.mark.parametrize("seed", range(6))
def test_no_sequence_of_trades_takes_value_out_of_the_pool(seed):
    """At one price, whatever is traded and however it is split or rounded, the pool's holdings
    valued at that price never fall."""
    rng = random.Random(seed)
    price = D(rng.choice(["250", "0.000123", "123456.789", "3.333333333333333333"]))
    pool = _bare(price, "1000", "50000", rng.choice(list(FeeTier)))
    st = pool.state
    for _ in range(400):
        zfo = rng.random() < 0.5
        amount = D(rng.randrange(1, 10 ** rng.randrange(1, 23))).scaleb(-18)
        worth = st.reserve0 * price + st.reserve1
        plan = pool.quote(amount, zfo, exact_out=rng.random() < 0.5,
                          sqrt_limit=D("1e-30") if zfo else D("1e30"))
        assert plan.amount_in >= 0 and plan.amount_out >= 0
        pool.apply(plan)
        assert st.reserve0 >= 0 and st.reserve1 >= 0
        assert st.reserve0 * price + st.reserve1 >= worth
        if plan.exhausted:
            assert (st.reserve1 if zfo else st.reserve0) == 0


def test_a_continued_quote_is_one_quote():
    pool = _bare(250, 1000, 50000)
    whole = pool.quote(D(100), False)
    first = pool.quote(D(40), False)
    both = first.then(pool.quote(D(60), False, start=first))
    assert both.amount_in == whole.amount_in
    assert abs(both.amount_out - whole.amount_out) <= D("2e-18")


# ── every path agrees ──────────────────────────────────────────────────────


async def _db_chain(db, monkeypatch):
    """A listed stock priced, bought, ordered, stopped, sold and split, in signed blocks."""
    monkeypatch.setattr(governance, "_period",
                        lambda name, _h: 2 if name == "GOV_TIMELOCK_BLOCKS" else 50)
    k1, k2 = PQPrivateKey.generate(), PQPrivateKey.generate()
    t1, t2 = k1.public_key.to_address(), k2.public_key.to_address()
    usd = ExchangeStateManager.derive_token_address(t1, 0, "USD")
    monkeypatch.setattr(C, "PERP_COLLATERAL_TOKEN", usd)
    pair = f"{XTSLA}:{usd}"
    nonces = {t1: 0, t2: 0}
    seq = [0]

    def tx(key, op, **params):
        who = key.public_key.to_address()
        nonces[who] += 1
        return E._sign(E._tx(op, who, nonces[who] - 1, params), key)

    def vote(price):
        seq[0] += 1
        return E._sign(E._tx(Op.ORACLE_VOTE, t2, seq[0], {"prices": {"TSLA:stock": price}}), k2)

    genesis = json.dumps({"type": "genesis", "validators": 1,
                          "validator_set": [{"address": t2, "stake": "1000"}]})
    await E._add_block(db, 0, genesis_alloc=[(t1, "1000000"), (t2, "1000000")], content=genesis)
    buy = dict(token_in=usd, token_out=XTSLA)
    order = dict(pair=pair, amount="3", order_type="limit")
    blocks = [
        [tx(k1, Op.TOKEN_DEPLOY, name="US", symbol="USD", initial_supply="1000000"),
         tx(k2, Op.GOV_PROPOSE, action="list_stock", stock="TSLA", name="Tesla", supply="5000")],
        [tx(k1, Op.TOKEN_TRANSFER, token_address=usd, to=t2, amount="300000"),
         tx(k2, Op.GOV_VOTE, proposal_id=1, support=True)],
        [], [],
        [tx(k1, Op.GOV_EXECUTE, proposal_id=1)],
        [vote("250")],
        [tx(k1, Op.SWAP, amount_in="50000", **buy), tx(k2, Op.SWAP, amount_in="700.5", **buy)],
        [tx(k1, Op.PLACE_ORDER, side="sell", price="250.2", **order),
         tx(k2, Op.PLACE_ORDER, side="buy", price="246", **order)],
        [tx(k2, Op.SWAP, amount_in="2000", **buy), vote("244")],
        [tx(k1, Op.PLACE_ORDER, side="buy", price="260", **order),
         tx(k1, Op.SWAP, token_in=XTSLA, token_out=usd, amount_in="20"),
         tx(k2, Op.PLACE_ORDER, side="sell", price="200", **order)],
        [tx(k2, Op.GOV_PROPOSE, action="update_stock", stock="TSLA", shares_per_token="2")],
        [tx(k2, Op.GOV_VOTE, proposal_id=2, support=True)],
        [], [],
        [tx(k1, Op.GOV_EXECUTE, proposal_id=2)],
        [tx(k1, Op.SWAP, amount_in="10", **buy)],
    ]
    for h, txs in enumerate(blocks, 1):
        await E._add_block(db, h, encode_exchange_txs(txs) if txs else None)
    return len(blocks), t1, usd


async def _forward(db, tip, record=None):
    """Every block, an empty one's tick included, as a node imports it."""
    await db.clear_account_state()
    await db.clear_token_balances()
    await db.seed_genesis_account_state()
    await db.connection.commit()
    ExchangeStateManager.reset_instance()
    mgr = ExchangeStateManager.get_instance()
    BP.apply_enforcement(mgr)
    block_undo.invalidate()
    roots = []
    await BP.ensure_oracle_committee(db, mgr)
    for h in range(1, tip + 1):
        if record is not None:
            record.append((U.norm(mgr.capture()), mgr.compute_state_root()))
        await U._run(db, mgr, h)
        roots.append(mgr.compute_state_root())
    await db.connection.commit()
    return mgr, roots, await db.get_token_balances_root()


def _did_it_all(mgr):
    pool = stocks.stock_pool(mgr.pool_manager, "TSLA")
    assert pool.state.status == "paused" and pool.state.shares_per_token == 2
    assert pool.state.share_price == 244 and pool.state.reserve0 < 5000
    assert pool.state.total_volume_0 > 0 and pool.state.total_volume_1 > 0
    return pool


async def test_forward_rebuild_and_python_books_agree(monkeypatch):
    db, path = await E._db()
    try:
        tip, _t1, _usd = await _db_chain(db, monkeypatch)
        mgr, roots, ledger = await _forward(db, tip)
        _did_it_all(mgr)
        monkeypatch.setenv("QRDX_ORDER_LANE", "0")
        _, python_roots, python_ledger = await _forward(db, tip)
        assert (python_roots, python_ledger) == (roots, ledger)
        monkeypatch.delenv("QRDX_ORDER_LANE")
        _acct, rebuilt = await E._run_rebuild(db)
        assert rebuilt == ledger
        assert ExchangeStateManager.get_instance().compute_state_root() == roots[-1]
    finally:
        await db.close()
        os.remove(path)


async def test_every_block_undoes(monkeypatch):
    db, path = await E._db()
    try:
        tip, *_ = await _db_chain(db, monkeypatch)
        states = []
        mgr, _roots, _ledger = await _forward(db, tip, states)
        _did_it_all(mgr)
        for h in range(tip, 0, -1):
            assert block_undo.take_back(mgr, h - 1) == 1, h
            now = U.norm(mgr.capture())
            assert now == states[h - 1][0], (h, U.diff(states[h - 1][0], now)[:8])
            assert mgr.compute_state_root() == states[h - 1][1]
    finally:
        await db.close()
        os.remove(path)


def test_a_snapshot_carries_it(chain):
    from qrdx import snapshot

    c = chain
    root = c.m.compute_state_root()
    kept = c.m.capture()
    c.block(*c.votes(255))
    assert c.swap(ALICE, 500).success
    c.m._restore_snapshot(kept)
    assert c.m.compute_state_root() == root
    assert "qrdx.exchange.stocks" in snapshot.SAFE_MODULES


# ── what a validator votes ─────────────────────────────────────────────────


def test_a_closed_market_is_not_voted(monkeypatch):
    from qrdx.validator import price_feed as F

    now = [1_700_000_000.0]
    monkeypatch.setattr(F.time, "time", lambda: now[0])
    monkeypatch.setenv("QRDX_STOCK_FINNHUB_KEY", "k1")
    monkeypatch.setenv("QRDX_STOCK_ALPACA_KEY", "k2")
    monkeypatch.setenv("QRDX_STOCK_ALPACA_SECRET", "s2")
    answers = {"finnhub.io": {"c": 250.4, "t": 1_700_000_000},
               "data.alpaca.markets": {"trade": {"p": 250.6, "t": "2023-11-14T22:13:20.123456789Z"}}}
    asked = []

    class Answer:
        status_code, headers = 200, {}

        def __init__(self, body):
            self.json = lambda: body

        def raise_for_status(self):
            pass

    def get(url, timeout, headers=None):
        asked.append((url, headers))
        return Answer(answers[url.split("/")[2]])

    import httpx

    monkeypatch.setattr(httpx, "get", get)
    feed = F.ExchangePriceFeed(start=False)
    assert feed.prices(["TSLA:stock"]) == {}
    feed._round()
    assert feed.prices(["TSLA:stock"]) == {"TSLA:stock": D("250.5")}
    assert all("k1" not in u and "k2" not in u and "s2" not in u for u, _h in asked)
    now[0] += 3600  # the closing bell: the sources answer the last trade for ever
    feed._round()
    assert feed.prices(["TSLA:stock"]) == {}
    assert all(s["up"] for s in feed.status()["sources"].values())
    assert F.StaticPriceFeed("TSLA:stock=250").prices(["TSLA:stock"]) == {"TSLA:stock": D(250)}


async def test_a_validator_votes_the_stocks_it_can_price(chain, monkeypatch):
    from types import SimpleNamespace

    from qrdx.validator import epoch_state, node_integration as N, price_feed as F

    c = chain
    key = PQPrivateKey.generate()
    wallet = SimpleNamespace(address=key.public_key.to_address(),
                             public_key=key.public_key.to_bytes(),
                             sign=lambda b: key.sign(b).to_bytes())

    async def committee(_db, _h):
        return {wallet.address.lower(): D(1)}

    async def height():
        return 5

    async def slot():
        return 9

    monkeypatch.setattr(epoch_state, "committee_for_block", committee)
    node = SimpleNamespace(wallet=wallet, _bridge_watcher=None, _get_current_slot=slot,
                           db=SimpleNamespace(get_next_block_id=height),
                           _price_feed=F.StaticPriceFeed("TSLA:stock=250.5,AAPL:stock=1"))
    vote = next(cls for cls in vars(N).values()
                if isinstance(cls, type) and "_oracle_vote" in vars(cls))._oracle_vote
    tx = await vote(node)
    assert tx.params["prices"] == {"TSLA:stock": "250.5"}  # (Apple is not listed)
    assert _update(c, status="paused")[0]
    assert await vote(node) is None


def test_what_an_api_shows(chain):
    c = chain
    s = views.stock(c.m, "xtsla")
    assert s == views.stock(c.m, XTSLA) == views.stocks(c.m)[0]
    assert (s["price"], s["trading"], s["bid"]) == ("250.000000000000000000", True, None)
    assert D(s["ask"]) == (D(250) / (1 - FEE)).quantize(D("1e-18"))
    assert views.pools(c.m)[0]["pool_type"] == "STOCK"
    assert views.market_ticker(c.m, PAIR)["amm_price"] == s["price"]
