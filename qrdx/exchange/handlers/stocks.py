"""
Tokenized stocks: their listing and updates by governance, and their voted prices
(qrdx/exchange/stocks.py, docs/TOKENIZED_STOCKS.md). Bound to ExchangeStateManager by name.
"""

from __future__ import annotations

from decimal import Decimal
from typing import TYPE_CHECKING, Any, Dict, Optional

from ..governance import GovernanceError
from ..orderbook import SelfTradeAction
from ..stocks import (
    ADDRESS_PREFIX,
    FEATURE,
    PAUSED,
    SYMBOL_PREFIX,
    add_stock_pool,
    stock_pool,
    stock_symbol,
    stock_token_address,
)
from ..tokens import TokenError

if TYPE_CHECKING:
    from ..state_manager import ExchangeStateManager


def _stocks_active(self: ExchangeStateManager) -> bool:
    from ... import chain_spec

    return chain_spec.is_active(FEATURE, self._current_block_height)


def _list_stock(self: ExchangeStateManager, listing: Dict[str, Any]) -> Dict[str, Any]:
    """A passed ``list_stock``: the stock's token, its whole supply in its pool, and the pair's
    order book. A refusal fails the execution (retryable within the proposal's window)."""
    from ..amm import FeeTier

    underlying = str(listing["stock"])
    address, symbol = stock_token_address(underlying), stock_symbol(underlying)
    supply = Decimal(listing["supply"])
    settlement = self.perp_collateral_token()
    if not settlement or settlement.upper() == "QRDX":
        raise GovernanceError("a stock trades against the USD settlement token: none is configured")
    quote = self.canonical_asset(settlement)
    if self.tokens.peek(quote) is None:
        raise GovernanceError(f"the settlement token {quote} does not exist yet")
    try:
        pool = add_stock_pool(
            self.pool_manager,
            underlying,
            address,
            quote,
            FeeTier(int(listing["fee_tier"])),
            supply,
            Decimal(listing["shares_per_token"]),
        )
        self.tokens.deploy(
            address,
            address,
            self._current_block_height,
            name=listing["name"],
            symbol=symbol,
            initial_supply=supply,
            max_supply=supply,
            stock=underlying,
        )
    except (TokenError, ValueError) as e:
        raise GovernanceError(str(e)) from None
    self._record_token_delta(self.pool_holder_address(pool.state.id), address, supply)

    pair = f"{address}:{quote}"
    self._keep_pair_registries(pair)
    from ..native_book import new_spot_book

    book = new_spot_book(pair, SelfTradeAction.CANCEL_TAKER)
    self._order_books[pair] = book
    self.router.register_order_book(pair, book)
    self._total_pools += 1
    return {"token_address": address, "symbol": symbol, "pool_id": pool.state.id, "pair": pair}


def _update_stock(self: ExchangeStateManager, change: Dict[str, Any]) -> Dict[str, Any]:
    """A passed ``update_stock``. Changing what a token follows (``shares_per_token``) pauses the
    pool: whoever executes the proposal picks the moment, and before the split itself the old
    price times the new ratio would be wrong. Trading resumes by its own proposal."""
    pool = stock_pool(self.pool_manager, change["stock"])
    if pool is None:
        raise GovernanceError(f"{change['stock']} is not a listed stock")
    ratio = change.get("shares_per_token")
    status = PAUSED if ratio is not None else change["status"]
    with self._atomic(pool):
        pool.update(
            status=status,
            shares_per_token=None if ratio is None else Decimal(ratio),
            final_price=Decimal(change["price"]) if change.get("price") else None,
        )
    pair = f"{pool.state.token0}:{pool.state.token1}"
    self.trading.uncross[pair] = 1  # (it may quote past resting orders again)
    return {
        "status": pool.state.status,
        "shares_per_token": str(pool.state.shares_per_token),
        "pool_id": pool.state.id,
    }


def _set_stock_price(
    self: ExchangeStateManager, underlying: str, price: Decimal, now: Decimal
) -> None:
    """The block's voted price of a share. When it moves, the pair's last price moves with it —
    so a stop on XTSLA watches Tesla, traded or not — and resting orders the pool's new price is
    past fill from it at this tick (``uncross_spot_books``, ``fire_spot_triggers``: after).
    So too when the pool quotes again after a while without a price."""
    pool = stock_pool(self.pool_manager, underlying)
    if pool is None:
        return
    before = pool.token_price if pool.open_at(now) else None
    with self._atomic(pool):
        pool.set_share_price(price, now)
    if pool.token_price == before or pool.is_paused:
        return
    pair = f"{pool.state.token0}:{pool.state.token1}"
    book = self._order_books.get(pair)
    if book is not None:
        book.record_price(pool.token_price)
        self.trading.uncross[pair] = 1


def _refuse_stock_name(self: ExchangeStateManager, symbol: Any, address: str = "") -> Optional[str]:
    """Why a token anyone deploys (or renames) may not have this symbol or address: only
    governance makes a stock token, and none may pass for one that is listed."""
    if not self._stocks_active():
        return None
    if address.startswith(ADDRESS_PREFIX):
        return "this address is reserved for tokenized stocks: sign with another nonce"
    name = str(symbol or "").strip().upper()
    if (
        name.startswith(SYMBOL_PREFIX)
        and stock_pool(self.pool_manager, name[len(SYMBOL_PREFIX) :]) is not None
    ):
        return f"{name} is a tokenized stock: only governance lists one"
    return None
