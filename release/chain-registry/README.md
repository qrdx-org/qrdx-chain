# Chain registry entries

QRDX's chain ids, as [ethereum-lists/chains](https://github.com/ethereum-lists/chains) (the
source of chainid.network and chainlist.org) lists chains. Every signed transaction is bound to
its chain id, so an id is only QRDX's once it is registered: another chain on 762 would make a
key used on both replayable (docs/KNOWN_ISSUES.md).

| File | Network | Status |
|---|---|---|
| `eip155-762.json` | qrdx-mainnet | `incubating` until launch; add its RPC and explorer then |
| `eip155-7620.json` | qrdx-testnet | live: https://test.qrdx.org/rpc answers `eth_chainId` 0x1dc4 |

Checked 2026-12-10 against chainid.network's list (2,956 chains): neither id, nor the short
names `qrdx` and `tqrdx`, is taken.

To register (a pull request from the project's GitHub account):

1. Fork ethereum-lists/chains and copy both files into `_data/chains/`.
2. Optionally add an icon (`_data/icons/qrdx.json`, an IPFS-hosted SVG or PNG) and set
   `"icon": "qrdx"` in both files.
3. Run the repository's checks (`./gradlew run`) and open the pull request.
4. At mainnet's launch, send a second one: `status` removed, its public RPC endpoints and
   explorer added.

`infoURL` is https://qrdx.org; change it here first if the project's site is elsewhere.
