# Tokenized stocks

A tokenized stock is a native token that follows a stock's price: XTSLA follows Tesla. Only an
approved governance proposal creates one. Its pool trades at the price the validators vote, and
its order book trades beside the pool.

**It is not a share.** Nobody holds shares behind it, and it carries no dividend, no vote and no
claim on the company or on anyone else. A holder can sell to the pool while the pool has money, or
to another trader. It is likely to be a regulated product in most countries: get legal advice
before listing one on a network with real value.

Code: `qrdx/exchange/stocks.py`, `qrdx/exchange/handlers/stocks.py`. Tests:
`tests/test_tokenized_stocks.py`. Rule: chain-spec feature `tokenized_stocks`.

## 1. Creating one

| Step | Who |
|---|---|
| Propose `list_stock` | a validator |
| Approve it: yes votes from 2/3 of the stake | validators |
| Wait out the timelock, when holders may veto | QRDX holders |
| Execute it | anyone |

`list_stock` takes:

| Parameter | Meaning |
|---|---|
| `stock` | the stock's symbol: `TSLA`, `BRK.B` |
| `name` | the token's name |
| `supply` | all the tokens there will ever be |
| `fee_tier` | the pool's fee each way, in millionths: 100, 500, 3000 (default) or 10000 |
| `shares_per_token` | how many shares a token follows (default 1) |

Executing it does three things at once:

1. It creates the token. Its symbol is `X` and the stock's (`XTSLA`), and its address is derived
   from the stock's symbol and starts `0x0000570c`. It has no mint, freeze or metadata authority.
2. It puts the whole supply into the token's own pool. Nobody is given any.
3. It opens the order book against the network's USD token.

Nothing else can make one, or pass for one:

* `TOKEN_DEPLOY` has no parameter for it, refuses the symbol of a listed stock, and refuses an
  address starting `0x0000570c`. So does renaming a token.
* `CREATE_POOL` refuses a stock's token, so there is only one pool price.
* `CREATE_MARKET` refuses it: no perp is priced off its pool.

A token's `extensions.stock` in the API names the stock it follows. A plain token called XTSLA,
deployed before the listing, has none: check the address or that field, not the symbol.

## 2. The price

Validators vote each stock's share price in their `ORACLE_VOTE`, under the key `TSLA:stock`. The
rules are the perps oracle's:

* the stake-weighted median of votes no older than `PERP_ORACLE_VOTE_MAX_AGE` (60 s);
* only when they carry a majority of the committee's stake, from at least `ORACLE_MIN_VOTERS`;
* moved at most `ORACLE_MAX_STEP_BPS` (5 %) a second.

A token's price is the share price times `shares_per_token`. A trade of any size gets that price,
less the fee. At $250 and 0.3 %, a buyer pays $250.75 and a seller gets $249.25.

**No current price, no pool trades.** Ten seconds after the last block that fresh votes priced,
the pool stops, both ways. So it stops when the stock market closes, when the feeds fail, and
after a chain halt until votes price it again. The order book stays open throughout.

It does not stop at once. A vote counts for 60 s, so the pool trades at the last price for about
70 s after the last votes (measured: 68 and 69 s). The feeds vote a last trade up to 60 s old
(§6), so after the market closes, or halts the stock, that can be about 130 s. News in that time
can be traded against the pool.

## 3. Liquidity: what is bought and sold

No trade mints or burns a token.

* **A buy** takes tokens out of the pool and leaves dollars in it.
* **A sell** puts tokens back and takes dollars out.
* **The fee** stays in the pool, as money for later sellers.

So the pool sells at most its supply, and pays at most what buyers left in it. **It can run out of
dollars.** Suppose buyers put in $25,075 for 100 XTSLA at $250, and Tesla doubles. The pool can now
buy back about 50 at $500. A trade larger than what is left fills in part, and after that sellers
have only the order book, at whatever buyers there offer. The first to sell are paid first.

Nobody can add positions to this pool. To provide liquidity, place orders on the book.

## 4. The order book and the rest of spot

The pair is an ordinary spot market ([UNIFIED_SPOT_LIQUIDITY.md](UNIFIED_SPOT_LIQUIDITY.md)):

* a swap or order takes the best price across the book and the pool, after fees;
* swaps route through the USD token, so QRDX buys XTSLA in one transaction;
* a resting limit order fills from the pool in the block whose votes bring the pool to its price;
* stops and take-profits follow the voted price, even when nobody trades.

## 5. After listing: `update_stock`

Each is a proposal, with the same vote and timelock.

| Change | Parameters | Effect |
|---|---|---|
| Pause | `status: "paused"` | the pool stops; the book trades on |
| Reopen | `status: "open"` | the pool trades once votes price it |
| Split | `shares_per_token` | the token follows that many shares, **and the pool pauses** |
| Wind down | `status: "closing"`, `price?` | the pool buys back and sells no more; with `price`, at that price for good, with no votes needed |

**A split** (Tesla, 3 for 1): pass `shares_per_token: 3` and execute it before the split. Trading
stops by itself, because until the split the old price times 3 would be wrong. Once the stock
trades at its new price, execute a second proposal, `status: "open"`. Allow for two votes and two
timelocks.

**A buyout or a delisting**: close with the final `price`. The pool still pays only from what it
holds.

## 6. Running a validator that votes stocks

Set `QRDX_ORACLE_FEED=exchanges` and a key for at least one market-data service. No free source
works without a key.

| Service | Settings |
|---|---|
| Finnhub | `QRDX_STOCK_FINNHUB_KEY` |
| Alpaca (the IEX feed) | `QRDX_STOCK_ALPACA_KEY`, `QRDX_STOCK_ALPACA_SECRET` |

With both, the vote is the median. A last trade more than 60 s old is not voted, which is how a
closed market stops the pool. A thinly traded stock can hit that limit during market hours too, so
list liquid ones. `file:` and `static:` feeds take the key `TSLA:stock`; keep them to test
networks, since they keep voting when the market is closed.

A pool needs votes from a majority of the stake, so check that enough validators have a source
before approving a listing. Check each service's terms too: some forbid redistributing prices.

## 7. Reading and using it

| | |
|---|---|
| RPC | `exchange_getStocks`, `exchange_getStock(name)` — price, bid, ask, status, whether it trades now, what the pool can sell and pay |
| REST | `GET /get_stocks` |
| CLI | `qrdx-wallet spot stocks`; buy and sell with `spot swap` and `spot order` |
| Governance | `qrdx-wallet gov propose-stock validator.json TSLA --name Tesla --supply 1000000`, `gov propose-stock-update` |

## 8. On a running network

New networks have the rule from genesis. A running one adds it by a fork
([PROTOCOL_UPGRADES.md](PROTOCOL_UPGRADES.md) §8), with `--feature tokenized_stocks`. Until then
nothing changes, state roots included. The network needs a USD settlement token: a listing without
one fails, and may be retried within its execution window.

## 9. Known limits

* **Winners can outrun the money.** Section 3's limit is part of the design. The more a stock
  rises after people buy, the less of what they hold the pool can pay for.
* **Votes are public before they apply.** A trader who sees a price move first can trade with the
  pool at the old price. The fee covers small moves only; 0.3 % is a floor for a volatile stock.
* **A price gap costs the pool.** It reopens at the new price, and whoever holds the token gains or
  loses the whole gap at once.
* **The validators are the oracle.** A majority of the stake can vote a wrong price. The 5 %-a-second
  limit slows that; it does not stop it.
* **The stakers' share of order-book fees** taken in a stock's token waits unsold: it is sold
  through a QRDX pool, and a stock has none.
