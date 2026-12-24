"""
Liquidity for a new perp market (docs/TRADING_FEATURES.md §14).

CREATE_MARKET takes ``liquidity`` — at least the chain-spec PERP_MARKET_MIN_LIQUIDITY of the
creator's perps collateral — into the market's liquidity vault, which the protocol quotes on the
market's book in the tick: a post-only ladder around the mark, sized to the vault's equity and
leaning away from the inventory it holds, re-quoted every few seconds or when the mark moves,
pulled while the oracle is stale. No one signs for the vault; anyone may add to it at NAV; the
creator's shares are locked.
"""
import copy
import random
from decimal import Decimal as D

import pytest

from qrdx import constants
from qrdx.exchange import ExchangeOpType, ExchangeStateManager, ExchangeTransaction, undo
from qrdx.exchange import clearinghouse as CH
from qrdx.exchange.block_processor import _execute_block_boundary_duties

TOKEN = "0x" + "4" * 40
MID = f"{TOKEN}-QRDX-PERP"   # a token perp: listed by anyone, so listed with liquidity
T0 = 1_700_000_000


def _tx(m, who, op, params, signer=""):
    lane = f"{who}|{signer}" if signer else who
    return m.process_transaction(ExchangeTransaction(
        op_type=op, sender=who, signer=signer, nonce=m.get_nonce(lane), params=params,
        gas_limit=10 ** 6))


@pytest.fixture
def m(monkeypatch):
    monkeypatch.setattr(constants, "PERP_MARKET_MIN_LIQUIDITY", 10_000)
    ExchangeStateManager.reset_instance()
    mgr = ExchangeStateManager.get_instance()
    mgr.begin_block(1, float(T0))
    for who in ("lister", "taker", "lp"):
        mgr.clearinghouse.deposit(who, D(1_000_000))
    yield mgr
    ExchangeStateManager.reset_instance()


def _stub_spot_market(m, price):
    """The token's spot market, stubbed — deep, and priced only at listing — so these tests set
    the oracle themselves and isolate the liquidity vault (the spot oracle has its own tests:
    tests/test_token_perps.py)."""
    m._token_perp_asset = lambda raw: TOKEN
    m.spot_reading = lambda token, now: (price, D(10) ** 9, ("pool",) if price else ())


def _list(m, liquidity="20000"):
    _stub_spot_market(m, D(100))
    r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": TOKEN,
                                                         "liquidity": liquidity})
    assert r.success, r.error
    _stub_spot_market(m, None)
    m.clearinghouse.set_oracle_price(MID, D(100), now=T0)
    return r.data["liquidity_vault"]


def _tick(m, t):
    m.begin_block(int(t), float(t))
    _execute_block_boundary_duties(m, int(t), float(t))
    return m._block_tick_events


def test_a_market_is_listed_with_liquidity_or_not_at_all(m):
    _stub_spot_market(m, D(100))
    r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": TOKEN})
    assert not r.success and "at least 10000" in r.error
    vault = _list(m)
    ch = m.clearinghouse
    assert ch.accounts["lister"].collateral == 1_000_000 - 20_000
    assert ch.cross_equity(vault) == 20_000
    assert ch.user_vaults[vault].managed == MID


def test_the_protocol_quotes_a_ladder_around_the_mark(m):
    vault = _list(m)
    _tick(m, T0 + 1)
    book = m.clearinghouse.markets[MID].book
    bids, asks = book.get_bids(10), book.get_asks(10)
    assert len(bids) == len(asks) == CH.MARKET_MAKER_LEVELS
    assert bids[0][0] == D("99.9") and asks[0][0] == D("100.1")      # 0.1 % from the mark
    assert bids[-1][0] == D("99.5") and asks[-1][0] == D("100.5")
    per_level = D(20_000) * CH.MARKET_MAKER_DEPTH / CH.MARKET_MAKER_LEVELS
    assert bids[0][1] == (per_level / D("99.9")).quantize(D("1e-18"), rounding="ROUND_DOWN")
    assert all(meta.owner == vault for meta in m.clearinghouse.markets[MID].orders.values())


def test_a_taker_trades_with_it_and_its_quotes_lean_away_from_its_inventory(m):
    vault = _list(m)
    _tick(m, T0 + 1)
    r = _tx(m, "taker", ExchangeOpType.PERP_ORDER, {
        "market_id": MID, "side": "sell", "size": "150", "price": "99"})
    assert r.success and sum(D(f["amount"]) for f in r.data["fills"]) == 150
    assert m.clearinghouse.accounts[vault].positions[MID].size == 150   # the vault is long
    _tick(m, T0 + 1 + int(CH.MARKET_MAKER_REQUOTE_SECONDS))
    book = m.clearinghouse.markets[MID].book
    bid, ask = sum(a for _p, a in book.get_bids(10)), sum(a for _p, a in book.get_asks(10))
    assert bid < ask                                                    # leaning away
    assert m.clearinghouse.identity_gap() == 0


def test_quotes_are_pulled_while_the_oracle_is_stale(m):
    _list(m)
    _tick(m, T0 + 1)
    events = _tick(m, T0 + 2 + constants.PERP_ORACLE_STALE_SECONDS)
    quotes = [e for e in events if e["type"] == "market_quotes"]
    assert quotes and quotes[0]["levels"] == 0
    assert not m.clearinghouse.markets[MID].orders


def test_it_requotes_on_time_or_when_the_mark_moves(m):
    _list(m)
    _tick(m, T0 + 1)
    assert not [e for e in _tick(m, T0 + 2) if e["type"] == "market_quotes"]
    m.clearinghouse.set_oracle_price(MID, D(101), now=T0 + 3)
    assert [e for e in _tick(m, T0 + 3) if e["type"] == "market_quotes"]
    market = m.clearinghouse.markets[MID]
    assert market.mm_mark > 100                                         # quoted around the new mark
    assert market.book.best_bid == (market.mm_mark * D("0.999")).quantize(
        D("1e-18"), rounding="ROUND_FLOOR")


def test_no_one_signs_for_it_and_its_creators_shares_are_locked(m):
    vault = _list(m)
    r = _tx(m, vault, ExchangeOpType.PERP_ORDER, {
        "market_id": MID, "side": "buy", "size": "1", "price": "99"}, signer="lister")
    assert not r.success and "no one signs" in r.error
    r = _tx(m, "lister", ExchangeOpType.VAULT_WITHDRAW, {"vault": vault, "shares": "1"})
    assert not r.success and "locked" in r.error
    r = _tx(m, "lp", ExchangeOpType.VAULT_DEPOSIT, {"vault": vault, "amount": "5000"})
    assert r.success and D(r.data["shares"]) == 5000                   # anyone adds, at NAV


@pytest.mark.parametrize("seed", range(6))
def test_quoting_rolls_back_exactly_and_replays_identically(m, seed):
    _list(m)
    rng = random.Random(seed)

    def run(mgr, start, count):
        for k in range(count):
            t = start + k * rng.randint(1, 8)
            if rng.random() < 0.3:
                mgr.clearinghouse.set_oracle_price(MID, D(rng.randint(95, 105)), now=t)
            if rng.random() < 0.5:
                mgr.process_transaction(ExchangeTransaction(
                    op_type=ExchangeOpType.PERP_ORDER, sender="taker",
                    nonce=mgr.get_nonce("taker"), gas_limit=10 ** 6,
                    params={"market_id": MID, "side": rng.choice(["buy", "sell"]),
                            "size": str(rng.randint(1, 60)), "price": str(rng.randint(95, 105)),
                            "tif": "ioc"}))
            _execute_block_boundary_duties(mgr, int(t), float(t))

    run(m, T0 + 1, 20)
    twin_state = copy.deepcopy(m.clearinghouse)
    root = m.clearinghouse.commitment()
    with pytest.raises(KeyError):
        with undo.atomic():
            run(m, T0 + 500, 15)
            raise KeyError()
    assert m.clearinghouse.commitment() == root
    assert m.clearinghouse.canonical() == twin_state.canonical()
    m.clearinghouse.verify_commitment()
    assert m.clearinghouse.identity_gap() == 0


# ── a book for a market listed without one (chain-spec feature perp_market_liquidity) ─────

from qrdx import chain_spec as cs  # noqa: E402

BTC = None  # the genesis-style market's id (set by the fixture: the network's quote)


@pytest.fixture
def listed(m):
    """A validator-priced market listed as genesis lists one: no liquidity vault, no book."""
    global BTC
    market = m.clearinghouse.create_market("BTC", constants.PERP_QUOTE)
    BTC = market.id
    m.clearinghouse.set_oracle_price(BTC, D(30_000), now=T0)
    return m


def test_a_listed_market_without_a_book_gets_one_at_its_seeders_cost(listed):
    m = listed
    vault = CH.market_maker_address(BTC)
    r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "25000"})
    assert r.success, r.error
    assert r.data == {"market_id": BTC, "liquidity_vault": vault, "liquidity": "25000"}
    ch = m.clearinghouse
    assert ch.accounts["lister"].collateral == 1_000_000 - 25_000      # no listing fee
    assert ch.user_vaults[vault].managed == BTC and ch.cross_equity(vault) == 25_000
    assert ch.user_vaults[vault].leader == "lister"
    _tick(m, T0 + 1)
    book = ch.markets[BTC].book
    assert len(book.get_bids(10)) == len(book.get_asks(10)) == CH.MARKET_MAKER_LEVELS
    # By its id or its token's symbol in any case: the same market.
    assert _listed(m, BTC) and _listed(m, "btc")


def _listed(m, raw):
    from qrdx.exchange.handlers.perps import _listed_market_to_seed

    found = _listed_market_to_seed(m, raw)
    return found is not None and found.id == BTC


def test_a_market_has_one_vault_and_a_seed_has_a_floor(listed):
    m = listed
    r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "9999"})
    assert not r.success and "at least 10000" in r.error
    assert CH.market_maker_address(BTC) not in m.clearinghouse.user_vaults
    assert _tx(m, "lister", ExchangeOpType.CREATE_MARKET,
               {"token": "BTC", "liquidity": "10000"}).success
    r = _tx(m, "lp", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "10000"})
    assert not r.success and "has its liquidity vault" in r.error
    r = _tx(m, "taker", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "2000000"})
    assert not r.success and m.clearinghouse.accounts["taker"].collateral == 1_000_000


def test_a_settled_market_is_not_seeded(listed):
    m = listed
    m._delist_market(BTC, "30000")
    r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "20000"})
    assert not r.success and "settled" in r.error


def test_before_the_rule_naming_a_listed_market_is_refused_as_it_was(listed):
    """Nodes that have not upgraded refuse it as no token: so does every node before the fork."""
    m = listed
    spec = cs.build_spec("qrdx-dev", 88888, {}, dev=True, features=[
        f for f in cs.GENESIS_DEFAULT_FEATURES if f != "perp_market_liquidity"], forks=[
        {"name": "books", "height": 50, "features": ["perp_market_liquidity"],
         "approval": "none"}])
    with cs.use_spec(spec):
        r = _tx(m, "lister", ExchangeOpType.CREATE_MARKET, {"token": "BTC", "liquidity": "20000"})
        assert not r.success and "no on-chain token" in r.error
        assert CH.market_maker_address(BTC) not in m.clearinghouse.user_vaults
        from qrdx.exchange.governance import Governance

        listing = Governance()._check_action(
            "list_market", {"base_token": "SOL", "liquidity": "20000"}, 49)
        assert listing == {"base_token": "SOL"}                    # as it was: no liquidity
        m.begin_block(50, float(T0 + 50))
        assert _tx(m, "lister", ExchangeOpType.CREATE_MARKET,
                   {"token": "BTC", "liquidity": "20000"}).success


def test_governance_lists_a_market_with_the_proposers_liquidity(listed):
    from qrdx.exchange.governance import Governance, GovernanceError

    m = listed
    gov = Governance()
    with pytest.raises(GovernanceError, match="names its liquidity"):
        gov._check_action("list_market", {"base_token": "SOL"}, 1)
    with pytest.raises(GovernanceError, match="at least 10000"):
        gov._check_action("list_market", {"base_token": "SOL", "liquidity": "500"}, 1)
    listing = gov._check_action("list_market", {"base_token": "SOL", "liquidity": "20000",
                                                "liquidity_profit_share": "0.2"}, 1)
    assert listing["liquidity"] == "20000" and listing["liquidity_profit_share"] == "0.2"
    # The proposer short of collateral: the execution fails (and may be retried).
    m.clearinghouse.deposit("poor", D(100))
    with pytest.raises(GovernanceError):
        with undo_scope():
            m._list_market(listing, "poor")
    sol = m.clearinghouse.market_id("SOL", constants.PERP_QUOTE)
    out = m._list_market(listing, "lister")
    assert out == {"market_id": sol, "liquidity_vault": CH.market_maker_address(sol)}
    v = m.clearinghouse.user_vaults[out["liquidity_vault"]]
    assert v.leader == "lister" and v.managed == sol and v.profit_share == D("0.2")
    assert m.clearinghouse.accounts["lister"].collateral == 1_000_000 - 20_000


def undo_scope():
    """An operation's all-or-nothing scope, as the manager runs every operation in."""
    return undo.atomic()
