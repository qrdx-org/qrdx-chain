# The genesis ceremony

How a network that several operators start — mainnet — gets its genesis, so that every operator
can check it is the one they agreed to. Code: `qrdx/genesis_ceremony.py`, the command line
`python -m qrdx.cli.ceremony`. Tests: `tests/test_genesis_ceremony.py`. The whole launch path,
rehearsed on one host: `python -m integration_tests.mainnet_rehearsal --dir <empty dir>`.

## What it guarantees

- **Nobody enters a key they do not hold.** Each validator is entered by a *submission* its own
  validator key signed: the network, the chain id, its address, public key, stake, withdrawal
  address and the operator's name. A submission whose key does not derive to its address, or
  whose signature is not that key's, is refused; so is one altered after signing, or signed for
  another network. Genesis itself refuses a key that does not derive to its address on any
  real (non-dev) network, whatever built it.
- **Everyone can check the result.** The genesis is a function of the ceremony file and the
  submissions alone — the genesis time is an input, never "now". Every operator rebuilds it
  and compares the block hash, the state root, the chain spec and the validator set with the
  published file. A node recomputes the genesis from its file the same way at every start and
  refuses a file that does not reproduce its own hash, so a file that verifies is the network
  every node runs.
- **Mainnet adds up.** On chain id 762 the allocations — validator stakes, prefunded accounts,
  the system wallets — must equal the supply (10,000,000 QRDX) exactly, the network must be
  `qrdx-mainnet`, and it starts with at least 4 validators.

The *transcript hash* (`transcript`, printed by `check`, `build` and `verify`) names a
ceremony: the ceremony file and every submission. Publish it with the genesis.

## Steps

**1. The coordinator** writes the ceremony file:

```bash
python -m qrdx.cli.ceremony init ceremony.json --network qrdx-mainnet --chain-id 762 \
    --genesis-time 2027-03-01T16:00:00Z
```

```json
{
  "network": "qrdx-mainnet",
  "chain_id": 762,
  "genesis_time": 1803916800,
  "params": {},
  "allocations": {"0xPQ…": "9586000"},
  "system_wallet_controller": "0xPQ…",
  "validators": ["alice.json", "bob.json", "carol.json", "dave.json"]
}
```

- `params`: the chain-spec parameters that differ from this release's defaults
  (docs/PROTOCOL_UPGRADES.md §2). Mainnet's are a launch decision (docs/MAINNET_READINESS.md
  §3). `init` writes mainnet's settlement: perps settle in USDC bridged from Ethereum
  (`BRIDGE_ASSETS`, `PERP_COLLATERAL_TOKEN` = its bridged address), which the bridge mints at most
  250,000 of a day and 5,000,000 in all (`BRIDGE_MINT_LIMITS`) — review the limits. `build`
  refuses a real network settling in QRDX, and mainnet settling in a token the bridge does not
  carry or may not mint (docs/PERPS_CLEARINGHOUSE.md §8b).
- `allocations`: every prefunded account, in QRDX.
- `system_wallet_controller`: the PQ address controlling the ten system wallets (14,000 QRDX in
  all) until their master sunset (docs/GOVERNANCE.md §3); `null` for none.
- `validators`: submission files, relative to the ceremony file.

**2. Each operator** creates its validator keystore (docs/VALIDATOR_KEYS.md) and signs a
submission with it, then sends the submission — never the keystore — to the coordinator:

```bash
python -m qrdx.cli.ceremony submit validator.json --network qrdx-mainnet --chain-id 762 \
    --stake 100000 --operator "Example Labs" --out alice.json
```

**3. The coordinator** checks, then builds:

```bash
python -m qrdx.cli.ceremony check ceremony.json      # every submission, the totals; writes nothing
python -m qrdx.cli.ceremony build ceremony.json --out genesis_config.json
```

`build` refuses a genesis time already past: operators need time to verify and start. It
prints the genesis hash, the transcript hash and the release's pin for the network
(`chain_spec.PINNED_NETWORKS`): with it in the release, a node of that network refuses any
other genesis.

**4. Every operator** fetches the ceremony file, the submissions and the genesis file, and
verifies before starting its node:

```bash
python -m qrdx.cli.ceremony verify ceremony.json genesis_config.json --address 0xPQ…(yours)
```

**5. Every operator** puts `genesis_config.json` two directories above its node's database
(or points `QRDX_GENESIS_FILE` at it), starts the node with its validator keystore, and waits
for the genesis time. Each validator listens for 3 epochs before it signs (the doppelganger
check, docs/VALIDATOR_KEYS.md).

## After launch

The release that follows the ceremony pins the network (`PINNED_NETWORKS`) and lists its seed
nodes (`NETWORK_SEEDS`) and any DNS seeds, each with its operator's key (`NETWORK_DNS_SEEDS`,
docs/NETWORK.md). Later changes to the rules go in as forks appended to this same file
(docs/PROTOCOL_UPGRADES.md §8): genesis does not commit to the fork schedule.
