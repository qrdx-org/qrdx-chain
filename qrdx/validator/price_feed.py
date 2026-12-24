"""
Where a validator's oracle votes come from (docs/PERPS_CLEARINGHOUSE.md §8).

``QRDX_ORACLE_FEED`` selects the source:

    file:<path>                 a JSON object {"BTC": "65000.5", ...}, re-read on every vote — the
                                testnet's scripted feed (the integration scenarios write it)
    static:BTC=65000,ETH=3200   fixed prices (development)
    exchanges                   the median of USD spot prices from several public exchange APIs,
                                refreshed in the background (production)
    (unset)                     this validator does not vote

A tokenized stock (docs/TOKENIZED_STOCKS.md) is priced under the key "TSLA:stock": in a file or
static feed as any other; under ``exchanges``, from the market-data services the operator has a
key for (none is public without one):

    QRDX_STOCK_FINNHUB_KEY                              Finnhub
    QRDX_STOCK_ALPACA_KEY, QRDX_STOCK_ALPACA_SECRET     Alpaca (the IEX feed)

A last trade older than STOCK_TRADE_MAX_AGE is no price: a closed market gets no vote, and the
stock's pool stops until it opens.

A vote is an INPUT to consensus, like a transaction: it need not be deterministic, and a node
whose feed fails simply does not vote. The chain aggregates the committee's votes
deterministically — a stake-weighted median, so a minority of wrong feeds cannot move it.
Markets are quoted in USD; a market base with a "q" prefix (qBTC, the bridged asset) is priced
as its underlying.
"""

from __future__ import annotations

import json
import os
import statistics
import threading
import time
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, Iterable, List, Optional

from ..logger import get_logger

logger = get_logger(__name__)


def _positive(value) -> Optional[Decimal]:
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    return d if d.is_finite() and d > 0 else None


# A vote key for a market's external perp price ("BTC:perp"): the median of other venues'
# perpetuals, the mark price's third input (exchange/clearinghouse.py ``_refresh_mark``).
PERP_SUFFIX = ":perp"
# A vote key for a tokenized stock ("TSLA:stock"), and the oldest last trade that prices one.
STOCK_SUFFIX = ":stock"
STOCK_TRADE_MAX_AGE = 60.0


def underlying(base: str) -> str:
    """qBTC → BTC: a bridged asset is priced as what it bridges (its perp key likewise)."""
    if base.endswith(STOCK_SUFFIX):
        return base
    if base.endswith(PERP_SUFFIX):
        return underlying(base[: -len(PERP_SUFFIX)]) + PERP_SUFFIX
    return base[1:] if len(base) > 1 and base[0] == "q" and base[1:].isupper() else base


class PriceFeed:
    def prices(self, bases: Iterable[str]) -> Dict[str, Decimal]:
        """USD prices for whichever of ``bases`` the feed knows; others are left out."""
        raise NotImplementedError


class StaticPriceFeed(PriceFeed):
    def __init__(self, spec: str):
        self._prices: Dict[str, Decimal] = {}
        for item in spec.split(","):
            if "=" in item:
                k, v = item.split("=", 1)
                p = _positive(v.strip())
                if p is not None:
                    self._prices[k.strip()] = p

    def prices(self, bases):
        return {b: self._prices[b] for b in bases if b in self._prices}


class FilePriceFeed(PriceFeed):
    def __init__(self, path: str):
        self.path = path

    def prices(self, bases):
        try:
            with open(self.path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        out = {}
        for b in bases:
            p = _positive(data.get(b)) if isinstance(data, dict) else None
            if p is not None:
                out[b] = p
        return out


# Public USD spot endpoints: symbol → (url, how to read the price from the JSON body).
_EXCHANGES: List[Callable[[str], tuple]] = [
    lambda s: (f"https://api.coinbase.com/v2/prices/{s}-USD/spot", lambda j: j["data"]["amount"]),
    lambda s: (
        f"https://api.kraken.com/0/public/Ticker?pair={s}USD",
        lambda j: next(iter(j["result"].values()))["c"][0],
    ),
    lambda s: (f"https://api.binance.com/api/v3/ticker/price?symbol={s}USDT", lambda j: j["price"]),
]

# Public USD-margined perpetual endpoints, for the "<base>:perp" keys.
_PERP_EXCHANGES: List[Callable[[str], tuple]] = [
    lambda s: (
        f"https://fapi.binance.com/fapi/v1/ticker/price?symbol={s}USDT",
        lambda j: j["price"],
    ),
    lambda s: (
        f"https://api.bybit.com/v5/market/tickers?category=linear&symbol={s}USDT",
        lambda j: j["result"]["list"][0]["lastPrice"],
    ),
    lambda s: (
        f"https://www.okx.com/api/v5/market/ticker?instId={s}-USDT-SWAP",
        lambda j: j["data"][0]["last"],
    ),
]


def _recent(price: Any, traded_at: float) -> Any:
    """A stock's last trade, if the market traded it just now (it is closed otherwise)."""
    age = time.time() - traded_at
    if age > STOCK_TRADE_MAX_AGE:
        raise StaleQuote(f"last traded {int(age)} s ago: its market is closed")
    return price


class StaleQuote(Exception):
    """The source answered, but its price is not current."""


def _iso_time(text: str) -> float:
    """Seconds since the epoch of an RFC 3339 UTC time (nanoseconds dropped)."""
    from datetime import datetime, timezone

    whole = str(text).split(".")[0].rstrip("Z")
    return datetime.fromisoformat(whole).replace(tzinfo=timezone.utc).timestamp()


def _stock_sources() -> List[Callable[[str], tuple]]:
    """The stock sources this validator has keys for: symbol → (url, read, headers). Keys go in
    headers, never in a URL, which errors and logs repeat."""
    sources: List[Callable[[str], tuple]] = []
    finnhub = os.getenv("QRDX_STOCK_FINNHUB_KEY", "").strip()
    if finnhub:
        sources.append(
            lambda s: (
                f"https://finnhub.io/api/v1/quote?symbol={s}",
                lambda j: _recent(j["c"], float(j["t"])),
                {"X-Finnhub-Token": finnhub},
            )
        )
    alpaca = os.getenv("QRDX_STOCK_ALPACA_KEY", "").strip()
    secret = os.getenv("QRDX_STOCK_ALPACA_SECRET", "").strip()
    if alpaca and secret:
        sources.append(
            lambda s: (
                f"https://data.alpaca.markets/v2/stocks/{s}/trades/latest?feed=iex",
                lambda j: _recent(j["trade"]["p"], _iso_time(j["trade"]["t"])),
                {"APCA-API-KEY-ID": alpaca, "APCA-API-SECRET-KEY": secret},
            )
        )
    return sources


class ExchangePriceFeed(PriceFeed):
    """Median of the exchanges that answered, per asset, refreshed every ``interval`` seconds in
    a background thread so block production never waits on the network. Prices older than
    ``max_age`` are not voted.

    Each round asks every source at once (a round takes one ``timeout``, not one per source:
    with sources asked one after another, a few that hang aged every price past ``max_age``
    and the validator stopped voting). A source that refuses (HTTP 403/418/429/451 — rate
    limits and regional blocks) or fails is left alone for a while, doubling up to
    ``MAX_BACKOFF`` seconds (or as long as its Retry-After asks). ``status()`` says what
    each source last did; the node exports it (qrdx_oracle_feed_*) and warns when a price
    it wants has gone stale."""

    MAX_BACKOFF = 300.0
    WARN_EVERY = 300.0

    def __init__(
        self,
        interval: float = 5.0,
        max_age: float = 30.0,
        timeout: float = 3.0,
        start: bool = True,
    ):
        from concurrent.futures import ThreadPoolExecutor

        self.interval, self.max_age, self.timeout = interval, max_age, timeout
        self._cache: Dict[str, tuple] = {}  # symbol → (price, fetched_at)
        self._wanted: set = set()
        self._lock = threading.Lock()
        # source host → {"ok": last success time, "error": last error, "failures": n,
        #                "until": no request before this time}
        self._sources: Dict[str, Dict[str, Any]] = {}
        self._warned_at = 0.0
        self._stock_sources = _stock_sources()
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="oracle-fetch")
        if start:  # (a test runs rounds itself)
            threading.Thread(target=self._run, daemon=True, name="oracle-feed").start()

    def prices(self, bases):
        now, out = time.time(), {}
        with self._lock:
            for b in bases:
                self._wanted.add(underlying(b))
                hit = self._cache.get(underlying(b))
                if hit and now - hit[1] <= self.max_age:
                    out[b] = hit[0]
        return out

    def status(self) -> Dict[str, Any]:
        """{"prices": {symbol: age in seconds}, "sources": {host: {up, failures, error}}}."""
        now = time.time()
        with self._lock:
            return {
                "prices": {s: now - self._cache[s][1] for s in sorted(self._cache)},
                "sources": {
                    host: {
                        "up": src.get("failures", 0) == 0 and "ok" in src,
                        "failures": src.get("failures", 0),
                        "error": src.get("error"),
                    }
                    for host, src in sorted(self._sources.items())
                },
            }

    def _fetch(self, url: str, read, headers: Optional[Dict[str, str]] = None) -> Optional[Decimal]:
        """One source's price, or None; records how the source answered."""
        from urllib.parse import urlparse

        import httpx

        host = urlparse(url).hostname or url
        with self._lock:
            src = self._sources.setdefault(host, {})
            if time.time() < src.get("until", 0.0):
                return None
        error: Optional[str] = None
        retry_after = 0.0
        price = None
        try:
            extra: Dict[str, Any] = {"headers": headers} if headers else {}
            r = httpx.get(url, timeout=self.timeout, **extra)
            if r.status_code in (403, 418, 429, 451) or r.status_code >= 500:
                error = f"HTTP {r.status_code}"
                try:
                    retry_after = float(r.headers.get("retry-after") or 0)
                except ValueError:
                    retry_after = 0.0
            else:
                r.raise_for_status()
                price = _positive(read(r.json()))
                if price is None:
                    error = "no price in the answer"
        except StaleQuote as e:  # (the source is well: asked again next round)
            logger.debug("oracle feed: %s: %s", url, e)
        except Exception as e:  # noqa: BLE001 — a source's failure is that source's
            error = f"{type(e).__name__}: {e}"[:200]
        with self._lock:
            src = self._sources.setdefault(host, {})
            if error is None:
                src.update(ok=time.time(), failures=0, error=None, until=0.0)
            else:
                failures = src.get("failures", 0) + 1
                wait = min(self.MAX_BACKOFF, self.interval * 2 ** min(failures, 10))
                src.update(
                    failures=failures,
                    error=error,
                    until=time.time() + max(wait, min(retry_after, 3600.0)),
                )
                logger.debug("oracle feed: %s: %s", url, error)
        return price

    def _round(self) -> None:
        with self._lock:
            wanted = sorted(self._wanted)
        asks = []
        for symbol in wanted:
            if symbol.endswith(STOCK_SUFFIX):
                for source in self._stock_sources:
                    url, read, headers = source(symbol[: -len(STOCK_SUFFIX)])
                    asks.append((symbol, self._pool.submit(self._fetch, url, read, headers)))
                continue
            perp = symbol.endswith(PERP_SUFFIX)
            asset = symbol[: -len(PERP_SUFFIX)] if perp else symbol
            for endpoint in _PERP_EXCHANGES if perp else _EXCHANGES:
                url, read = endpoint(asset)
                asks.append((symbol, self._pool.submit(self._fetch, url, read)))
        quotes: Dict[str, List[Decimal]] = {}
        for symbol, fut in asks:
            try:
                p = fut.result(timeout=self.timeout * 2)
            except Exception:  # noqa: BLE001
                p = None
            if p is not None:
                quotes.setdefault(symbol, []).append(p)
        now = time.time()
        with self._lock:
            for symbol, qs in quotes.items():
                self._cache[symbol] = (statistics.median(qs), now)
            # (A stock with no fresh price is a closed market, most hours of the week: no
            # warning, unless this validator has no source for stocks at all.)
            stale = [
                s
                for s in wanted
                if (s not in self._cache or now - self._cache[s][1] > self.max_age)
                and not (s.endswith(STOCK_SUFFIX) and self._stock_sources)
            ]
            sources = {h: v.get("error") for h, v in self._sources.items() if v.get("error")}
        if stale and now - self._warned_at >= self.WARN_EVERY:
            self._warned_at = now
            logger.warning(
                "oracle feed: no fresh price for %s (this validator does not vote them); "
                "sources failing: %s",
                ", ".join(stale),
                "; ".join(f"{h}: {e}" for h, e in sorted(sources.items())) or "none",
            )

    def _run(self):
        while True:
            try:
                self._round()
            except Exception as e:  # noqa: BLE001 — the feed thread never dies
                logger.warning("oracle feed round failed: %s", e)
            time.sleep(self.interval)


def feed_from_env(spec: Optional[str] = None) -> Optional[PriceFeed]:
    spec = (os.getenv("QRDX_ORACLE_FEED", "") if spec is None else spec).strip()
    if not spec:
        return None
    if spec.startswith("file:"):
        return FilePriceFeed(spec[len("file:") :])
    if spec.startswith("static:"):
        return StaticPriceFeed(spec[len("static:") :])
    if spec == "exchanges":
        return ExchangePriceFeed()
    logger.warning("QRDX_ORACLE_FEED=%r is not a known feed; this validator will not vote", spec)
    return None


def build_vote(wallet, nonce: int, prices: Dict[str, Decimal], deposits=None, heads=None):
    """An ORACLE_VOTE exchange transaction signed by the validator's PQ wallet. ``nonce`` is the
    vote's own sequence (the slot it was made in): it must exceed the voter's last applied one,
    and does not touch the account's exchange nonce. ``deposits``: bridge deposits it attests;
    ``heads``: source chains' finalized heads it attests (docs/BRIDGE.md)."""
    from ..exchange import ExchangeOpType, ExchangeTransaction

    params: Dict[str, Any] = {"prices": {b: str(p) for b, p in sorted(prices.items())}}
    if deposits:
        params["deposits"] = list(deposits)
    if heads:
        params["heads"] = list(heads)
    tx = ExchangeTransaction(
        op_type=ExchangeOpType.ORACLE_VOTE,
        sender=wallet.address,
        nonce=nonce,
        params=params,
        gas_limit=100_000,
    )  # gas_price: the floor (default)
    tx.public_key = wallet.public_key
    tx.signature = wallet.sign(tx.signing_bytes())
    return tx
