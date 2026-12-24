"""
Tokenized stocks (docs/TOKENIZED_STOCKS.md): tokens that follow a stock's price — XTSLA, Tesla.

A stock token is a native token only governance creates (``list_stock``: proposed by a validator,
approved by two thirds of the stake, timelocked). Its whole supply is issued once, into its own
pool; nothing mints it afterwards — no mint authority exists, and no trade creates or destroys a
token. The pool (``StockPool``) sells from that inventory and buys back with the settlement asset
earlier buyers paid in, both at the price the validators vote for the stock (``"TSLA:stock"`` in
an ORACLE_VOTE), plus or minus its fee. It is the pair's only pool; the pair's order book trades
beside it at whatever prices people name, and the router fills from both (router.plan_fill).

What the pool does not promise: it pays sellers from what it holds. When that runs out it stops
buying, and a seller has the order book. The token follows a price; it is not a share, nor a
claim on one.

The pool quotes only a price that is current: STOCK_PRICE_MAX_AGE seconds after the last block a
majority's fresh votes priced it — the stock market closed, the feeds failed, the chain halted —
it stops, both ways, until votes price it again.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from decimal import Decimal, localcontext
from typing import Any, Dict, List, Optional, Tuple

from . import undo
from .amm import (
    _CTX,
    _DOWN,
    _UP,
    AMOUNT_QUANTUM,
    ONE,
    Q96,
    ZERO,
    ConcentratedLiquidityPool,
    FeeTier,
    PoolManager,
    PoolState,
    PoolType,
    SwapPlan,
    _pinned,
    _q_down,
    _q_up,
    sqrt_price_to_tick,
)

FEATURE = "tokenized_stocks"
VOTE_SUFFIX = ":stock"  # a vote's key for a stock's price: "TSLA:stock"
SYMBOL_PREFIX = "X"  # TSLA's token is XTSLA: named by the protocol, not by who proposes it
# Every stock token's address starts so, and no other token may have one that does. It sorts below
# other tokens' addresses, so a pair reads stock:USD — prices in dollars, as people quote them.
ADDRESS_PREFIX = "0x0000570c"
STOCK_PRICE_MAX_AGE = Decimal(10)

# A share's voted price, a token's final price and its shares lie within these: a number with an
# exponent of a million is no price, and must not reach the block's tick. Their product is one
# too (a pool's price has 18 decimals).
MIN_PRICE, MAX_PRICE = Decimal("1e-9"), Decimal("1e9")
MAX_SUPPLY = Decimal("1e15")

OPEN, PAUSED, CLOSING = "open", "paused", "closing"
STATUSES = (OPEN, PAUSED, CLOSING)

_UNDERLYING = re.compile(r"^[A-Z][A-Z0-9]{0,7}(\.[A-Z])?$")  # TSLA, BRK.B


def valid_underlying(symbol: Any) -> bool:
    return isinstance(symbol, str) and bool(_UNDERLYING.match(symbol))


def stock_symbol(underlying: str) -> str:
    return SYMBOL_PREFIX + underlying


def stock_token_address(underlying: str) -> str:
    """A stock's token has one address on every network, derived from the stock alone."""
    digest = hashlib.blake2b(f"stock-token:{underlying}".encode(), digest_size=16).hexdigest()
    return ADDRESS_PREFIX + digest


def stock_pool_id(underlying: str) -> str:
    return hashlib.blake2b(f"stock-pool:{underlying}".encode(), digest_size=8).hexdigest()


@dataclass
class StockState(PoolState):
    """A stock pool's state: token0 the stock's token, token1 the settlement asset."""

    underlying: str = ""
    shares_per_token: Decimal = ONE  # what one token follows (a split changes it, by proposal)
    status: str = OPEN
    share_price: Decimal = ZERO  # the voted price of one share (0: none yet)
    share_time: Decimal = ZERO  # block time of the last block fresh votes priced it
    final_price: Decimal = ZERO  # closing: the one price per token it buys back at (0: the votes')
    reserve0: Decimal = ZERO  # what the pool's holder has of each
    reserve1: Decimal = ZERO

    @property
    def price(self) -> Decimal:
        """The settlement asset per token before the fee (0: none yet) — exactly."""
        if self.status == CLOSING and self.final_price > 0:
            return self.final_price
        with localcontext(_CTX):
            return (self.share_price * self.shares_per_token).quantize(AMOUNT_QUANTUM)


class StockPool(ConcentratedLiquidityPool):
    """One price for any size, both ways, up to what the pool holds."""

    state: StockState

    # -- Price ----------------------------------------------------------------

    @property
    def token_price(self) -> Decimal:
        return self.state.price

    def _reprice(self) -> None:
        price = self.token_price
        if price > 0:
            with localcontext(_CTX):
                self.state.sqrt_price = price.sqrt() * Q96
            self.state.tick = sqrt_price_to_tick(self.state.sqrt_price)

    def set_share_price(self, price: Decimal, now: Decimal) -> None:
        self._version += 1
        self.state.share_price, self.state.share_time = price, now
        self._reprice()

    def update(
        self,
        *,
        status: Optional[str] = None,
        shares_per_token: Optional[Decimal] = None,
        final_price: Optional[Decimal] = None,
    ) -> None:
        self._version += 1
        st = self.state
        if shares_per_token is not None:
            st.shares_per_token = shares_per_token
        if status is not None:
            st.status = status
            st.final_price = final_price if final_price is not None else ZERO
        self._reprice()

    @property
    def is_paused(self) -> bool:
        return self._paused or self.state.status == PAUSED

    def open_at(self, now: Any) -> bool:
        st = self.state
        if self.is_paused or self.token_price <= 0:
            return False
        if st.status == CLOSING and st.final_price > 0:
            return True
        return Decimal(str(now)) - st.share_time <= STOCK_PRICE_MAX_AGE

    # -- Swaps ----------------------------------------------------------------

    def _payable(self, zero_for_one: bool, start: Optional[SwapPlan]) -> Decimal:
        """What the pool can still pay out in this direction, after ``start``."""
        st = self.state
        if zero_for_one:
            held = st.reserve1
        else:
            held = ZERO if st.status == CLOSING else st.reserve0  # closing: it only buys back
        return held - (start.amount_out if start is not None else ZERO)

    @_pinned
    def liquid_sqrt(
        self, zero_for_one: bool, start: Optional[SwapPlan] = None
    ) -> Optional[Decimal]:
        if self.token_price <= 0 or self._payable(zero_for_one, start) <= 0:
            return None
        return self.state.sqrt_price / Q96

    def end_price(self, plan: SwapPlan) -> Decimal:
        return self.token_price  # (exactly: not the square of a rounded root)

    @_pinned
    def quote(
        self,
        amount_in: Decimal,
        zero_for_one: bool,
        *,
        sqrt_limit: Optional[Decimal] = None,
        exact_out: bool = False,
        start: Optional[SwapPlan] = None,
    ) -> SwapPlan:
        """``ConcentratedLiquidityPool.quote`` at the voted price. The fee comes out of the input
        and stays in the pool. Every rounding is in the pool's favour."""
        if self.is_paused:
            raise ValueError("Pool is paused")
        price = self.token_price
        if price <= 0:
            raise ValueError("the validators have not priced this stock")
        amount = Decimal(str(amount_in))
        if amount <= 0:
            raise ValueError("Swap amount must be positive")
        if amount != amount.quantize(AMOUNT_QUANTUM):
            raise ValueError("Swap amount has more than 18 decimal places")
        if start is not None and start.zero_for_one != zero_for_one:
            raise ValueError("a plan continues in its own direction")
        rate = self.state.fee_tier.rate
        s = self.state.sqrt_price / Q96
        payable = self._payable(zero_for_one, start)

        def paid_for(net: Decimal) -> Decimal:
            with localcontext(_DOWN):
                return _q_down(net * price if zero_for_one else net / price)

        def cost_of(out: Decimal) -> Decimal:
            with localcontext(_UP):
                net = _q_up(out / price if zero_for_one else out * price)
                return _q_up(net / (1 - rate))

        got_in = out = ZERO
        exhausted = payable <= 0
        past = sqrt_limit is not None and (s <= sqrt_limit if zero_for_one else s >= sqrt_limit)
        if not exhausted and not past:
            if exact_out:
                out = min(amount, payable)
                got_in = cost_of(out)
            else:
                got_in = amount
                out = paid_for(amount - _q_up(amount * rate))
                if out > payable:
                    out = payable
                    got_in = min(amount, cost_of(out))
            exhausted = out >= payable
        if sqrt_limit is None:
            if (out if exact_out else got_in) < amount:
                raise ValueError("Insufficient liquidity for this swap")
            if out <= 0:
                raise ValueError("Swap too small: no output")
        return SwapPlan(
            zero_for_one=zero_for_one,
            amount_in=got_in,
            amount_out=out,
            fee=_q_up(got_in * rate),
            protocol_fee=ZERO,
            sqrt_price=self.state.sqrt_price,
            tick=self.state.tick,
            liquidity=payable - out,
            fee_growth_global=ZERO,
            exhausted=exhausted,
        )

    def apply(self, plan: SwapPlan, now: Optional[int] = None) -> SwapPlan:
        st = self.state
        if plan.amount_out > self._payable(plan.zero_for_one, None):
            raise ValueError("the stock's pool cannot cover this swap")
        self._version += 1
        with localcontext(_CTX):
            if plan.zero_for_one:
                st.reserve0 += plan.amount_in
                st.reserve1 -= plan.amount_out
                st.total_volume_0 += plan.amount_in
            else:
                st.reserve1 += plan.amount_in
                st.reserve0 -= plan.amount_out
                st.total_volume_1 += plan.amount_in
        return plan

    # -- What it has not ------------------------------------------------------

    def _check_range(self, tick_lower: int, tick_upper: int) -> None:
        raise ValueError(
            "a stock's pool takes no positions: its liquidity is its supply and what buyers "
            "paid; to provide more, place orders on the pair's order book"
        )

    def observe_block(self, now: Optional[int]) -> None:
        return  # no history of its own: nothing is priced off this pool

    def twap_price(self, window: int, now: int) -> Optional[Decimal]:
        return None

    def band_depth(self, band: Decimal) -> Tuple[Decimal, Decimal]:
        return ZERO, ZERO

    # -- Commitment -----------------------------------------------------------

    def _stock_header(self) -> List[Any]:
        st = self.state
        return [
            "stock",
            st.underlying,
            str(st.shares_per_token),
            st.status,
            str(st.share_price),
            str(st.share_time),
            str(st.final_price),
            str(st.reserve0),
            str(st.reserve1),
        ]

    def header(self) -> List[Any]:
        return super().header() + [self._stock_header()]

    def state_digest(self) -> bytes:
        extra = "|".join(self._stock_header()).encode()
        return hashlib.blake2b(super().state_digest() + extra, digest_size=32).digest()


# -- the registry ---------------------------------------------------------------


def stock_pool(pools: PoolManager, underlying: Any) -> Optional[StockPool]:
    pool = pools.get_pool(stock_pool_id(str(underlying)))
    return pool if isinstance(pool, StockPool) else None


def stock_pools(pools: PoolManager) -> List[StockPool]:
    return sorted(
        (p for p in pools.get_all_pools() if isinstance(p, StockPool)),
        key=lambda p: p.state.underlying,
    )


def add_stock_pool(
    pools: PoolManager,
    underlying: str,
    token: str,
    settlement: str,
    fee_tier: FeeTier,
    supply: Decimal,
    shares_per_token: Decimal,
) -> StockPool:
    """Register a stock's pool holding ``supply`` of its token and nothing else."""
    pool_id, pair = stock_pool_id(underlying), f"{token}:{settlement}"
    if pools.get_pool(pool_id) is not None:
        raise ValueError(f"{underlying} is listed already")
    if not token < settlement:
        raise ValueError("the settlement asset sorts below the stock's token")
    undo.keep_entry(pools._pair_index, pair)
    undo.keep_entry(pools._pools, pool_id, mutable=False)
    pool = StockPool(
        StockState(
            id=pool_id,
            token0=token,
            token1=settlement,
            fee_tier=fee_tier,
            pool_type=PoolType.STANDARD,
            creator=token,  # no one: a stock's pool is never removed
            underlying=underlying,
            shares_per_token=shares_per_token,
            reserve0=supply,
        )
    )
    pools._pools[pool_id] = pool
    pools._pair_index.setdefault(pair, []).append(pool_id)
    return pool


def summary(pool: StockPool, now: Any) -> Dict[str, Any]:
    """A stock as an API shows it."""
    st, rate = pool.state, pool.state.fee_tier.rate
    price = pool.token_price
    trading = pool.open_at(now)
    with localcontext(_CTX):
        ask = (price / (1 - rate)).quantize(AMOUNT_QUANTUM) if trading else None
        bid = (price * (1 - rate)).quantize(AMOUNT_QUANTUM) if trading else None
    return {
        "underlying": st.underlying,
        "symbol": stock_symbol(st.underlying),
        "token_address": st.token0,
        "settlement_token": st.token1,
        "pool_id": st.id,
        "market": f"{st.token0}:{st.token1}",
        "status": st.status,
        "trading": trading,  # the pool quotes now (false: paused, or no current price)
        "share_price": str(st.share_price) if st.share_price > 0 else None,
        "shares_per_token": str(st.shares_per_token),
        "price": str(price) if price > 0 else None,
        "price_time": str(st.share_time) if st.share_time > 0 else None,
        "final_price": str(st.final_price) if st.final_price > 0 else None,
        "bid": str(bid) if bid is not None and st.reserve1 > 0 else None,
        "ask": (str(ask) if ask is not None and st.reserve0 > 0 and st.status != CLOSING else None),
        "fee_rate": str(rate),
        "tokens_available": str(st.reserve0),  # what the pool can still sell
        "settlement_available": str(st.reserve1),  # what it can still pay sellers
    }
