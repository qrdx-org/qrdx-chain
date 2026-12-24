# Operator runbook

What a validator or node operator does, routinely and when something is wrong. Each alert in
`docker/alert-rules.yml` has an entry below: what it means, what to look at first, what to do.
The background is elsewhere: keys and slashing protection (VALIDATOR_KEYS.md), staking
(STAKING.md), upgrades (PROTOCOL_UPGRADES.md §8), snapshots (CHECKPOINT_SYNC.md), the bridge
(BRIDGE.md), the launch (GENESIS_CEREMONY.md).

**The one rule above all others:** a validator key signs on one machine at a time. Two running
copies of a key sign two blocks for a slot and are slashed. Every procedure below that moves or
restarts a validator stops the old one first and makes sure it stays stopped.

---

## Routine operations

### Start

1. The network's `genesis_config.json` two directories above the database (or
   `QRDX_GENESIS_FILE`), verified against the ceremony or the release (GENESIS_CEREMONY.md).
2. The validator keystore and its password (`QRDX_VALIDATOR_PASSWORD_FILE`); a plaintext key is
   refused outside dev networks.
3. `QRDX_SELF_URL` set to the URL peers reach this node at (behind a tunnel or proxy:
   `https://host`, and `QRDX_TRUSTED_PROXIES`). Without `QRDX_BOOTSTRAP_NODES` the node dials its
   network's seeds.
4. A new node of a long-running network starts from a snapshot (CHECKPOINT_SYNC.md) rather
   than replaying from genesis.

Expect in the log: `[startup] ready in …` (each step's time), then the doppelganger check
listening for 3 epochs (`qrdx_validator_listening` 1, alert `ValidatorStillListening` if it
stays), then blocks and votes.

### Restart, upgrade

A restart costs the doppelganger wait: 3 epochs (24 s at 250 ms slots) of no signing — about
40 s from stop to signing in the mainnet rehearsal. Upgrades: PROTOCOL_UPGRADES.md §8 (a
release with a scheduled fork must be installed before the fork's height, or the node is
disconnected at it).

### Move a validator to another machine

VALIDATOR_KEYS.md, "Moving a validator": stop the old one and disable whatever restarts it,
export its slashing-protection record, import it on the new machine before its first start.

### Rotate a key

- **Validator key:** there is no in-place rotation (Ethereum has none either). Start a new
  validator on a new key (`qrdx-wallet stake deposit new.json <stake>`), wait for it to activate,
  then exit the old one (`qrdx-wallet stake exit old.json`); its principal returns
  `WITHDRAWAL_DELAY_EPOCHS` after its exit. Keep the old key's keystore and slashing-protection
  record until then: it can still be slashed for what it signed.
- **Node identity key** (`QRDX_NODE_KEY_DIR/node_key.pq`): delete it and restart; the node makes
  a new one and peers learn it at the next handshake. It signs peer messages only, never blocks.
- **Keystore password:** `python scripts/validator/keystore.py rekey --in old.json --out new.json` (the same key under a new password), then point the node at the new file and password.

### Leave

`qrdx-wallet stake exit validator.json`, keep the node running until the exit epoch (it is still
expected to sign until then), and keep the keystore and record until the principal is paid.

---

## Alerts

### NodeDown (critical)

Prometheus cannot scrape the node. Check the process (`docker ps`, `docker inspect -f
'{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}'`) and its last log lines. Exit code
137 is a kill — out of memory if `OOMKilled` (see NodeMemoryHigh); 139 a crash (keep the log and
the core, report it). A node that will not start says why in its log: a genesis or chain spec it
cannot run, an environment setting that conflicts with the spec, a fork it does not know
(upgrade), a keystore it cannot open.

### A node that restarts on its own

Its uptime (`qrdx_uptime_seconds`) keeps resetting. The node records how each run ended
(qrdx/node/run_record.py: `<database>.run.json` and `<database>.crash.log` beside its
database, e.g. `qrdx.run.json`) and says so after the
restart — in its log (`[startup] previous run … ended: …`), on `/healthz` (`previous_run`,
`unclean_exits`) and in `/metrics` (`qrdx_previous_run{how=…}`, `qrdx_unclean_exits_total`,
`qrdx_previous_run_peak_anon_bytes` against `qrdx_memory_limit_bytes`) — so it can be read from
outside, without the host:

* `clean` — something stopped it (a deploy, `docker restart`, a host update).
* `exception` — an uncaught Python error, quoted in `detail`: a bug to report with it.
* `crashed` — a fatal signal in native code. `signal` names it and `where` where it struck,
  innermost first: the Python frames of the thread it struck, or — on a thread running no Python
  (`native_thread`) — its native frames. The native module writes its part of the report ahead
  of Python's (native/qrdx-native/src/crash.rs; docs/NATIVE.md, "Its threads"): `thread` (the
  struck thread's name: `qrdx-net` the transport, `qrdx-store-sync` the store's flusher; MDBX's
  writer and the worker pool are unnamed), `abort_message`, `rust_panic` (the last one, and how
  long before) and `native_stack`; the next start names the module's own frames, Rust's and
  MDBX's, from its symbol table. `Aborted` (SIGABRT) is a library giving up on purpose, and
  `abort_message` says why: a failed assertion (MDBX's panics are assertions; libuv's, under
  uvloop) or glibc finding its heap damaged; a Rust panic that cannot unwind is the `rust_panic`
  just before. A node built before 2026-12-23 cannot name a native thread, and printed an
  abort's reason on stderr only — the container's log, which rotates. Keep both and report
  them:

  ```bash
  docker exec qrdx-node-tunnel cat /app/data/databases/qrdx.crash.prev.log
  docker logs qrdx-node-tunnel 2>&1 | grep -a -n -E "Assertion|panicked|malloc|corrupt|free\(\)|mdbx|MDBX|fatal runtime|memory allocation|previous run \(pid" | tail -60
  ```

  The second lists every abort's reason the log still holds, and each start that followed one
  (`docker logs --since` reads a time with no zone as the host's local time, not UTC). A
  second "Fatal Python error: Segmentation fault" in an old crash log is faulthandler itself
  faulting as it read a running thread's stack, or — the container's first process ignores the
  default action of a signal it sends itself — glibc's abort faulting on purpose: not a
  second crash. Crashes at random places on a host that also corrupts data elsewhere point at
  its memory (docs/KNOWN_ISSUES.md, "An unexplained cluster of crashes"): test it (memtest86,
  or Windows Memory Diagnostic for a WSL2 host) before chasing the code.
* `killed` — no word of its own: SIGKILL. With its own memory near the container's limit at its
  last heartbeat, the OOM killer (raise the limit, report the growth); otherwise `docker kill`, a
  supervisor, or the host stopping — `docker inspect` and the host's logs tell which.

### ChainStall (critical)

The tip is more than a minute old on this node. If every node shows it, the network has stopped
producing: look at how many validators are signing (`qrdx_validator_last_signed_slot` across
operators). If only this node: it has lost its peers (LowPeerCount) or is stuck importing — its
log shows the block it refuses and why.

### FinalityStall, FinalityLag

Blocks continue but fewer than 2/3 of the stake is voting, or votes are not arriving. Count the
validators that are signing. A partition heals on its own: the chain converges and finality
resumes when the halves reconnect (integration_tests/partition.py rehearses it). If a third of
the stake is down, bring it back; do not restart healthy validators — each restart costs 3 epochs
of their signing.

### LowPeerCount

Check `QRDX_SELF_URL` is reachable from outside (peers dial it), the transport port (node port +
10,000) is open where it is used, and the seeds answer. Behind a proxy, the node's view of a
caller's address needs `QRDX_TRUSTED_PROXIES`, or every caller shares one rate limit.

### HighRPCErrorRate, MempoolBacklog

Load. Look at what is calling (`client_ip` in the debug log) and the rate limits; a backlog that
does not drain while blocks are full is capacity (PERFORMANCE.md), one that does not drain while
blocks are empty is a stuck proposer path (its log).

### SlashingEvent (critical)

Evidence of a double signature (or a surrounding vote) is on the chain. If it names your
validator: **stop it at once** and find the second machine that has its key; do not restart it
until that machine is gone. If it names another: tell its operator.

### ValidatorDoppelganger (critical)

This validator saw its own key signing somewhere else and has stopped. Find the other machine
(a standby, a restored backup, a migration's old host) and stop it before restarting this one.

### ValidatorInactive, ValidatorStillListening

Not signing. Listening for more than 3 epochs means the node is not seeing slots advance — it is
not synced (ChainStall, LowPeerCount). Inactive after listening: check its log for refusals
(keystore, the chain's validator set not including it — an exited or slashed validator signs
nothing).

### OraclePriceStale, OracleFeedStale

`OraclePriceStale` (critical): the chain's price for a perp market is old; past
`PERP_ORACLE_STALE_SECONDS` the market refuses new exposure and its liquidity vault stops
quoting. `OracleFeedStale`: this validator's own feed has no fresh price — its log names the
failing sources (`oracle feed: no fresh price …`, rate limits, regional blocks, no route), and
`qrdx_oracle_feed_source_up` shows which. A validator whose votes are refused says why
(`oracle vote not admitted: …`). Prices come back as votes land; the price moves at most
`ORACLE_MAX_STEP_BPS` a vote toward the median.

### NodeMemoryHigh

Resident memory above 8 GB. Watch it across restarts (`qrdx_uptime_seconds` resetting): a climb
that ends in an out-of-memory kill is a leak to report, with the metric's history.

### Bridge: BridgeMintPaused, BridgeNearDailyLimit, BridgeNearSupplyCap, BridgeAttestationBacklog, CustodianReconcileAlarm

BRIDGE.md. A reconcile alarm (a release or refund that does not match the chain's records) stops
all releases until explained.

### DoomsdayTriggered (critical)

The quantum-emergency protocol is on (QUANTUM_MIGRATION.md): ECDSA keys no longer sign and the
bridge has stopped. Recovery is a protocol upgrade, coordinated by the validators.

### A new public testnet

A new genesis takes every rule of the release it is made with: creating things costs gas only,
perps settle in USD from the first block. No older database or genesis file runs on it. On the
docker tunnel node, with `C="docker compose -f docker/docker-compose.tunnel.yml"`:

1. **A wallet for the testnet's USD**, used for nothing else: perps settle in the token its
   FIRST exchange transaction deploys, and the genesis names that token's address before it
   exists (an address derives from its deployer, the deploy's nonce and the symbol).

   ```bash
   qrdx-wallet create --type pq --name "tUSD issuer" -o tusd-issuer.json
   ```

2. **The environment** (`.env` beside the compose file): the issuer, and QRDX for its gas
   (an allocation is not a transaction: its nonce stays 0).

   ```bash
   QRDX_CHAIN_ID=7620
   QRDX_PERP_COLLATERAL_ISSUER=<the issuer's address, as its wallet writes it>
   QRDX_GENESIS_ALLOCATIONS=<faucet address>:1000000000,<the issuer's address>:100
   ```

3. **The new chain**, keeping the validator's key and identity (the old chain moves to
   `/app/data/retired/` on the volume):

   ```bash
   $C build && $C stop node
   $C run --rm genesis-init --regenesis     # logs "perps settle in 0x…: the tUSD that … deploys"
   $C up -d
   ```

4. **Deploy the USD**, the issuer's first exchange transaction (no transfer fee, not pausable,
   no cap; the issuer is its mint authority, as the faucet hands out QRDX):

   ```bash
   qrdx-wallet token deploy tusd-issuer.json "Testnet USD" tUSD --decimals 6 \
       --mint-authority self --node https://test.qrdx.org --wait
   ```

   Its `token_address` is the address genesis-init logged; `perp_getSettlement` now names
   `tUSD`. Hand it out with `qrdx-wallet token mint tusd-issuer.json <token> <amount> --to <address>`.
   If anything else went first, the token is at another address and perps have no collateral:
   that chain needs a new genesis.
5. **Every other node** needs the new `genesis_config.json` and an empty database; a node on the
   old chain refuses the new one (its genesis is in every signature's domain).

### Tokenized stocks on a running network

Schedule a fork with `--feature tokenized_stocks` and approve it (steps 3 and 4 below, with that
feature in place of the parameters; a pending fork can carry both). Give the validators a stock
price source first (`QRDX_STOCK_FINNHUB_KEY`, or `QRDX_STOCK_ALPACA_KEY` and its `_SECRET`): without
votes from a majority of the stake a listed stock's pool never opens. Then propose a listing:
docs/TOKENIZED_STOCKS.md.

### Switching a running network's perps to USD

A network whose genesis settles perps in QRDX (made before USD settlement:
docs/PERPS_CLEARINGHOUSE.md §8b) switches by a fork, with no new genesis. On the docker
tunnel node, with `C="docker compose -f docker/docker-compose.tunnel.yml"` and the stack's usual
environment (as PROTOCOL_UPGRADES.md §8):

1. **Upgrade** to a release with USD settlement: `$C build`, `$C up -d`.
2. **Deploy the USD token** with the wallet that will hand it out — it is the mint authority, as
   the genesis allocation's holder hands out QRDX. A plain token: no transfer fee, not pausable,
   no cap (the switch issues the margin's worth of it, and waits while it cannot):

   ```bash
   qrdx-wallet token deploy wallet.json "Testnet USD" tUSD --decimals 6 --mint-authority self \
       --node https://test.qrdx.org --wait          # the receipt's token_address
   ```

3. **Schedule the fork** — with the pending `perp_market_liquidity` and 3-day voting period if
   they are not scheduled yet: one fork, one approval. The tool names the token it finds:

   ```bash
   $C run --rm --no-deps node python -m qrdx.cli.fork schedule /app/data/genesis_config.json \
       --name usd-settlement --height auto --node https://test.qrdx.org \
       --feature perp_market_liquidity --param GOV_VOTING_PERIOD_BLOCKS=1036800 \
       --param PERP_COLLATERAL_TOKEN=<token_address>
   $C up -d
   ```

4. **Approve it on chain**, at least GOV_FORK_APPROVAL_LEAD_BLOCKS before its height (or it
   stays dormant): `W=/app/data/validator/validator.json; N="--node http://127.0.0.1:3007"`, then
   `$C exec node python -m qrdx.cli.wallet gov propose-fork $W usd-settlement $N`,
   `… gov vote $W <id> yes $N`, and after the timelock `… gov execute $W <id> $N`.
5. **At the fork's height** the margin is re-denominated at the end of the block: the 0xPERP
   holder's QRDX is burned and as much tUSD issued to it; every balance and position stays.
   `perp_getSettlement` shows it (`switched: true`, `token`, `backing`); before, its `pending`
   says whether the fork is approved and the token found. Then hand out tUSD as QRDX is handed
   out (`qrdx-wallet token mint wallet.json <token_address> <amount> --to <address>`).

---

## Incidents

1. **Say what you see**, in the operators' channel: which alerts, since when, on how many nodes.
   One coordinator per incident.
2. **Protect the stake first.** Never run a validator key twice to "get it back faster"; when in
   doubt, stop signing — a missed epoch costs a little, a slashing half the stake.
3. **The chain halted** (no blocks anywhere): agree a halt height and the fix out of band, ship
   it as a release (with a fork if the rules change: PROTOCOL_UPGRADES.md §8, step 7), and restart
   everyone on it. The fork-id check keeps a node on the old release from rejoining.
4. **A bad release** before its fork activates: do not approve the fork, or veto it in its
   timelock; it stays dormant. After activation the only remedy is a successor rule in a later
   fork.
5. **Write it down** afterwards: the timeline, the cause, the fix, and the test that would have
   caught it — and add it to KNOWN_ISSUES.md.
