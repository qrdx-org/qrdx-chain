"""
The genesis ceremony of a network started by several operators (mainnet): docs/GENESIS_CEREMONY.md.

A network's genesis names its first validators, and each runs on its own operator's key. No
one may enter a key they do not hold, nor an address their key does not stand for, nor a stake
or network its operator did not agree to:

1. **Submit.** Each operator signs a *submission* with its validator key: the network, the chain
   id, its address, public key, stake and withdrawal address (``submission``). The signature is
   the proof that the key's holder asked for exactly this.
2. **Build.** The coordinator collects the submissions and the *ceremony file* (network, chain id,
   genesis time, chain-spec parameters, allocations, the system-wallet controller) and builds the
   genesis from them (``build``). Every submission is checked first (``check_submission``); the
   allocations must add up to the supply on mainnet.
3. **Verify.** Every operator, given the same ceremony file and submissions, rebuilds the genesis
   on its own machine and compares it with the published one (``verify``): the same block hash,
   state root and chain spec, and its own submission in it. A node recomputes the genesis the
   same way at every start, so a published file that verifies is the one every node runs.

The genesis is a function of these inputs alone (the genesis time is an input, never "now"), so
the transcript hash — of the ceremony file and every submission — names the ceremony.
"""

from __future__ import annotations

import copy
import hashlib
import json
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from . import chain_spec as cs

SUBMISSION_KIND = "qrdx-genesis-validator"
SUBMISSION_VERSION = 1
_SIGNING_TAG = b"QRDX-GENESIS-VALIDATOR-v1\x00"
_SUBMISSION_FIELDS = (
    "kind",
    "version",
    "network",
    "chain_id",
    "address",
    "public_key",
    "stake",
    "withdrawal_address",
    "operator",
)
_CEREMONY_KEYS = {
    "network",
    "chain_id",
    "genesis_time",
    "params",
    "features",
    "allocations",
    "system_wallet_controller",
    "min_genesis_validators",
    "initial_supply",
    "validators",
}


class CeremonyError(ValueError):
    """A submission, a ceremony file or a published genesis that does not hold."""


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _amount(raw: Any, what: str) -> Decimal:
    try:
        value = Decimal(str(raw))
    except (InvalidOperation, ValueError):
        raise CeremonyError(f"{what}: {raw!r} is not an amount") from None
    if not value.is_finite() or value < 0 or value != value.quantize(Decimal(1).scaleb(-18)):
        raise CeremonyError(f"{what}: {raw!r} is not an amount of whole wei")
    return value


def _text(value: Decimal) -> str:
    return format(value.normalize(), "f")


def signing_bytes(sub: Mapping[str, Any]) -> bytes:
    """What a submission's signature covers: every field but the signature."""
    return _SIGNING_TAG + _canonical({k: sub.get(k) for k in _SUBMISSION_FIELDS})


def submission(
    wallet: Any,
    network: str,
    chain_id: int,
    stake: Any,
    withdrawal_address: Optional[str] = None,
    operator: str = "",
) -> Dict[str, Any]:
    """A validator's signed submission. ``wallet``: its PQ wallet (``address``,
    ``public_key_hex``, ``sign``)."""
    sub: Dict[str, Any] = {
        "kind": SUBMISSION_KIND,
        "version": SUBMISSION_VERSION,
        "network": str(network),
        "chain_id": int(chain_id),
        "address": wallet.address,
        "public_key": wallet.public_key_hex,
        "stake": _text(_amount(stake, "stake")),
        "withdrawal_address": withdrawal_address or wallet.address,
        "operator": str(operator)[:200],
    }
    sub["signature"] = wallet.sign(signing_bytes(sub)).hex()
    check_submission(sub, network, chain_id)
    return sub


def check_submission(sub: Mapping[str, Any], network: str, chain_id: int) -> None:
    """Raise CeremonyError unless ``sub`` is a submission for this network, signed by the key
    it names, which derives to the address it names."""
    from .crypto.pq.dilithium import PQPublicKey, PQSignature, verify

    if not isinstance(sub, Mapping):
        raise CeremonyError("a submission is a JSON object")
    who = str(sub.get("address", "?"))[:24]
    if sub.get("kind") != SUBMISSION_KIND or sub.get("version") != SUBMISSION_VERSION:
        raise CeremonyError(f"{who}: not a {SUBMISSION_KIND} v{SUBMISSION_VERSION} submission")
    extra = set(sub) - set(_SUBMISSION_FIELDS) - {"signature"}
    if extra:
        raise CeremonyError(f"{who}: unknown field(s) {sorted(extra)}")
    if sub.get("network") != network or sub.get("chain_id") != chain_id:
        raise CeremonyError(
            f"{who}: signed for {sub.get('network')!r} / {sub.get('chain_id')}, "
            f"not {network!r} / {chain_id}"
        )
    _amount(sub.get("stake"), f"{who}: stake")
    try:
        pub = PQPublicKey.from_bytes(bytes.fromhex(str(sub.get("public_key", ""))))
        sig = PQSignature.from_bytes(bytes.fromhex(str(sub.get("signature", ""))))
    except Exception as e:  # noqa: BLE001
        raise CeremonyError(f"{who}: malformed key or signature ({e})") from None
    if pub.to_address().lower() != str(sub.get("address", "")).lower():
        raise CeremonyError(f"{who}: the public key does not derive to the address")
    if not verify(pub, signing_bytes(sub), sig):
        raise CeremonyError(f"{who}: the signature does not verify (not signed by its key)")


def load_ceremony(path: str | Path) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """A ceremony file and its submissions (``validators``: submission objects, or paths to
    submission files relative to the ceremony file)."""
    path = Path(path)
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise CeremonyError(f"cannot read {path}: {e}") from None
    if not isinstance(raw, dict):
        raise CeremonyError(f"{path}: a ceremony file is a JSON object")
    unknown = set(raw) - _CEREMONY_KEYS
    if unknown:
        raise CeremonyError(f"{path}: unknown key(s) {sorted(unknown)}")
    subs: List[Dict[str, Any]] = []
    for entry in raw.get("validators") or []:
        if isinstance(entry, str):
            p = (path.parent / entry).resolve()
            try:
                subs.append(json.loads(p.read_text()))
            except (OSError, ValueError) as e:
                raise CeremonyError(f"cannot read submission {p}: {e}") from None
        else:
            subs.append(entry)
    return raw, subs


def transcript_hash(ceremony: Mapping[str, Any], subs: Sequence[Mapping[str, Any]]) -> str:
    """The hash naming a ceremony: its file (submission paths aside) and every submission, in
    address order."""
    body = {k: v for k, v in ceremony.items() if k != "validators"}
    ordered = sorted(subs, key=lambda s: str(s.get("address", "")).lower())
    return hashlib.sha256(
        b"QRDX-GENESIS-CEREMONY-v1\x00" + _canonical({"ceremony": body, "validators": ordered})
    ).hexdigest()


def build(ceremony: Mapping[str, Any], subs: Sequence[Mapping[str, Any]]):
    """The genesis the ceremony describes: (creator, state, block). Raises CeremonyError on any
    submission or setting that does not hold, and when mainnet's allocations do not add up to
    its supply."""
    from .validator.genesis import (
        GENESIS_SUPPLY,
        MIN_GENESIS_VALIDATORS,
        GenesisConfig,
        GenesisCreator,
    )

    try:
        network = str(ceremony["network"])
        chain_id = int(ceremony["chain_id"])
        genesis_time = int(ceremony["genesis_time"])
    except (KeyError, TypeError, ValueError):
        raise CeremonyError("a ceremony names its network, chain_id and genesis_time") from None
    try:
        spec = cs.build_spec(
            network,
            chain_id,
            dict(ceremony.get("params") or {}),
            features=ceremony.get("features"),
        )
    except cs.ChainSpecError as e:
        raise CeremonyError(f"chain spec: {e}") from None
    if spec.dev:
        raise CeremonyError("a ceremony starts a real network, not a dev one")
    settlement = cs.settlement_problem(spec)
    if settlement:
        raise CeremonyError(f"chain spec: {settlement}")
    mainnet = chain_id == cs.MAINNET_CHAIN_ID
    if mainnet and network != cs.MAINNET_NETWORK_NAME:
        raise CeremonyError(f"chain id {chain_id} is {cs.MAINNET_NETWORK_NAME}'s")

    seen: Dict[str, str] = {}
    for sub in subs:
        check_submission(sub, network, chain_id)
        for key in ("address", "public_key"):
            v = str(sub[key]).lower()
            if v in seen:
                raise CeremonyError(f"{sub['address'][:24]}: {key} submitted twice")
            seen[v] = key
    allocations = {
        str(a): _amount(v, f"allocation {a}")
        for a, v in sorted((ceremony.get("allocations") or {}).items())
    }
    for a in allocations:
        if a.lower() in seen:
            raise CeremonyError(f"{a[:24]} is both a validator and an allocation")
    least = int(
        ceremony.get("min_genesis_validators") or (MIN_GENESIS_VALIDATORS if mainnet else 1)
    )
    if mainnet and least < MIN_GENESIS_VALIDATORS:
        raise CeremonyError(f"mainnet starts with at least {MIN_GENESIS_VALIDATORS} validators")
    supply = (
        _amount(ceremony["initial_supply"], "initial_supply")
        if ceremony.get("initial_supply") not in (None, "")
        else GENESIS_SUPPLY
    )
    if mainnet and supply != GENESIS_SUPPLY:
        raise CeremonyError(f"mainnet's supply is {GENESIS_SUPPLY}")
    controller = ceremony.get("system_wallet_controller") or None

    with cs.use_spec(spec):
        config = GenesisConfig(
            chain_spec=spec,
            genesis_time=genesis_time,
            min_genesis_validators=least,
            initial_supply=supply,
            pre_allocations=dict(allocations),
            system_wallet_controller=controller,
            enable_system_wallets=bool(controller),
        )
        creator = GenesisCreator(config)
        for sub in sorted(subs, key=lambda s: str(s["address"]).lower()):
            if not creator.add_validator(
                str(sub["address"]),
                str(sub["public_key"]),
                Decimal(str(sub["stake"])),
                str(sub.get("withdrawal_address") or sub["address"]),
            ):
                raise CeremonyError(
                    f"{str(sub['address'])[:24]}: refused as a genesis validator (stake "
                    f"{sub['stake']}, below the minimum, or too many validators)"
                )
        try:
            state, block = creator.create_genesis(genesis_time)
        except ValueError as e:
            raise CeremonyError(str(e)) from None
    return creator, state, block


def allocation_report(creator: Any, state: Any) -> Dict[str, str]:
    """What the genesis allocates, by kind, against its supply."""
    staked = sum((Decimal(v["stake"]) for v in state.validators), Decimal(0))
    accounts = sum((Decimal(a["balance"]) for a in state.accounts.values()), Decimal(0))
    system = sum((Decimal(w["balance"]) for w in state.system_wallets.values()), Decimal(0))
    total = staked + accounts + system
    supply = Decimal(state.total_supply)
    return {
        "validators": _text(staked),
        "accounts": _text(accounts),
        "system_wallets": _text(system),
        "total": _text(total),
        "supply": _text(supply),
        "unallocated": _text(supply - total),
    }


def write(creator: Any, state: Any, block: Any, out: str | Path) -> None:
    creator.export_genesis(state, block, str(out))


def verify(
    ceremony: Mapping[str, Any],
    subs: Sequence[Mapping[str, Any]],
    published: str | Path,
    mine: Optional[str] = None,
) -> Dict[str, Any]:
    """Rebuild the genesis from the ceremony and compare it with the ``published`` file: its
    block hash, state root, chain spec (forks aside) and validators. ``mine``: this operator's
    address, which must be among them. Returns the verified facts; raises CeremonyError."""
    _creator, state, block = build(ceremony, subs)
    try:
        data = json.loads(Path(published).read_text())
    except (OSError, ValueError) as e:
        raise CeremonyError(f"cannot read {published}: {e}") from None
    pub_block = data.get("block") or {}
    pub_spec = cs.ChainSpec.from_dict(data["chain_spec"])
    rebuilt_spec = cs.ChainSpec.from_dict(_creator.spec.to_dict())
    problems = []
    if pub_block.get("block_hash") != block.block_hash:
        problems.append(f"block hash {pub_block.get('block_hash')} ≠ rebuilt {block.block_hash}")
    if pub_block.get("state_root") != block.state_root:
        problems.append("state root differs")
    if pub_spec.genesis_hash() != rebuilt_spec.genesis_hash():
        problems.append("chain spec differs")
    pub_validators = {
        str(v["address"]).lower() for v in (data.get("state") or {}).get("validators") or []
    }
    if pub_validators != {str(v["address"]).lower() for v in state.validators}:
        problems.append("validator set differs")
    if mine and mine.lower() not in pub_validators:
        problems.append(f"{mine} is not a genesis validator")
    if problems:
        raise CeremonyError("the published genesis is not this ceremony's: " + "; ".join(problems))
    return {
        "network": state.network_name,
        "chain_id": state.chain_id,
        "block_hash": block.block_hash,
        "spec_hash": rebuilt_spec.genesis_hash(),
        "validators": len(state.validators),
        "genesis_time": state.genesis_time,
        "transcript": transcript_hash(ceremony, list(subs)),
    }


def example_ceremony(network: str, chain_id: int, genesis_time: int) -> Dict[str, Any]:
    """A ceremony file to fill in. Mainnet's settles perps in USDC bridged from Ethereum
    (chain_spec.MAINNET_SETTLEMENT_PARAMS), with its mint limits for the coordinator to review."""
    params = cs.MAINNET_SETTLEMENT_PARAMS if network == cs.MAINNET_NETWORK_NAME else {}
    return copy.deepcopy(
        {
            "network": network,
            "chain_id": chain_id,
            "genesis_time": genesis_time,
            "params": params,
            "allocations": {},
            "system_wallet_controller": None,
            "validators": [],
        }
    )
