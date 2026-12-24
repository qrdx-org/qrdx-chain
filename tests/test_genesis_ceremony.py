"""
The genesis ceremony (qrdx/genesis_ceremony.py, docs/GENESIS_CEREMONY.md): operators sign their
validators in, a coordinator builds the genesis, every operator rebuilds it and compares — and a
node starting from the file reproduces it.
"""

import json
import os
import tempfile
import time
from decimal import Decimal

import pytest
from click.testing import CliRunner

from qrdx import chain_spec as cs
from qrdx import genesis_ceremony as gc
from qrdx.crypto.pq.dilithium import PQPrivateKey
from qrdx.wallet_v2 import PQWallet

NET, CHAIN = cs.MAINNET_NETWORK_NAME, cs.MAINNET_CHAIN_ID
FUTURE = int(time.time()) + 30 * 86400
CONTROLLER = PQPrivateKey.generate().address


@pytest.fixture(scope="module")
def operators():
    return [PQWallet(PQPrivateKey.generate()) for _ in range(4)]


def _subs(operators, stake="100000"):
    return [gc.submission(w, NET, CHAIN, stake, operator=f"op{i}")
            for i, w in enumerate(operators)]


def _ceremony(stake_total=Decimal(400_000), **over):
    """Mainnet: every QRDX of the supply allocated (4 stakes, the system wallets, the rest)."""
    rest = Decimal(10_000_000) - stake_total - Decimal(14_000)
    c = {"network": NET, "chain_id": CHAIN, "genesis_time": FUTURE,
         "params": gc.example_ceremony(NET, CHAIN, FUTURE)["params"],    # (as `ceremony init`)
         "allocations": {"0xPQ" + "c" * 64: str(rest)},
         "system_wallet_controller": CONTROLLER}
    c.update(over)
    return c


# ── submissions ─────────────────────────────────────────────────────────────────────────

def test_a_submission_is_signed_by_the_key_it_names(operators):
    sub = gc.submission(operators[0], NET, CHAIN, "100000", operator="Example Labs")
    gc.check_submission(sub, NET, CHAIN)
    assert sub["address"] == operators[0].address and sub["withdrawal_address"] == sub["address"]


@pytest.mark.parametrize("change, why", [
    ({"stake": "999999"}, "does not verify"),                       # altered after signing
    ({"operator": "someone else"}, "does not verify"),
    ({"chain_id": 7620}, "signed for"),
    ({"kind": "other"}, "not a qrdx-genesis-validator"),
    ({"extra": 1}, "unknown field"),
])
def test_a_submission_altered_after_signing_is_refused(operators, change, why):
    sub = {**gc.submission(operators[0], NET, CHAIN, "100000"), **change}
    with pytest.raises(gc.CeremonyError, match=why):
        gc.check_submission(sub, NET, CHAIN)


def test_no_one_enters_a_key_they_do_not_hold(operators):
    """Another operator's key under my address, or my signature under another's key."""
    mine, theirs = (gc.submission(w, NET, CHAIN, "100000") for w in operators[:2])
    with pytest.raises(gc.CeremonyError, match="does not derive"):
        gc.check_submission({**mine, "public_key": theirs["public_key"]}, NET, CHAIN)
    with pytest.raises(gc.CeremonyError, match="does not verify"):
        gc.check_submission({**theirs, "signature": mine["signature"]}, NET, CHAIN)


# ── building ────────────────────────────────────────────────────────────────────────────

def test_mainnet_is_built_from_its_submissions_and_adds_up(operators):
    subs = _subs(operators)
    _creator, state, block = gc.build(_ceremony(), subs)
    assert {v["address"] for v in state.validators} == {w.address for w in operators}
    assert gc.allocation_report(None, state)["unallocated"] == "0"
    assert len(state.system_wallets) == 10 and state.system_wallet_controller == CONTROLLER
    # A function of its inputs: built again anywhere, in any order, the same genesis.
    _c2, _s2, again = gc.build(_ceremony(), list(reversed(subs)))
    assert again.block_hash == block.block_hash
    assert gc.transcript_hash(_ceremony(), subs) == gc.transcript_hash(_ceremony(), subs[::-1])


@pytest.mark.parametrize("over, subs_slice, why", [
    ({"allocations": {}}, 4, "must be equal"),                     # supply not allocated
    ({}, 3, "at least 4"),                                         # too few validators
    ({"network": "qrdx-other"}, 4, "762"),                         # mainnet's id, another name
    ({"min_genesis_validators": 2}, 4, "at least 4"),
    ({"initial_supply": "5"}, 4, "supply"),
])
def test_a_mainnet_that_does_not_hold_is_not_built(operators, over, subs_slice, why):
    with pytest.raises(gc.CeremonyError, match=why):
        gc.build(_ceremony(**over), _subs(operators)[:subs_slice])


def test_one_validator_once(operators):
    subs = _subs(operators)
    with pytest.raises(gc.CeremonyError, match="twice"):
        gc.build(_ceremony(), subs + [subs[0]])
    alloc = {"allocations": {operators[0].address: "9586000"}}
    with pytest.raises(gc.CeremonyError, match="both a validator and an allocation"):
        gc.build(_ceremony(**alloc), subs)


def test_genesis_itself_refuses_a_key_that_is_not_the_addresses(operators):
    """Whatever builds it: a real network's GenesisCreator checks the pairing too."""
    from qrdx.validator.genesis import GenesisConfig, GenesisCreator

    spec = cs.build_spec("qrdx-ceremony-test", 4244, {})
    creator = GenesisCreator(GenesisConfig(chain_spec=spec, min_genesis_validators=1))
    assert not creator.add_validator(operators[0].address, operators[1].public_key_hex,
                                     Decimal(100_000))
    assert creator.add_validator(operators[0].address, operators[0].public_key_hex,
                                 Decimal(100_000))


# ── verifying, and the node ─────────────────────────────────────────────────────────────

def test_every_operator_verifies_the_published_genesis(operators, tmp_path):
    subs = _subs(operators)
    creator, state, block = gc.build(_ceremony(), subs)
    out = tmp_path / "genesis_config.json"
    gc.write(creator, state, block, out)
    facts = gc.verify(_ceremony(), subs, out, mine=operators[2].address)
    assert facts["block_hash"] == block.block_hash and facts["validators"] == 4
    with pytest.raises(gc.CeremonyError, match="not a genesis validator"):
        gc.verify(_ceremony(), subs, out, mine="0xPQ" + "9" * 64)
    # A published file that is not the ceremony's: another validator set, or an edited state.
    data = json.loads(out.read_text())
    data["block"]["block_hash"] = "00" * 32
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(data))
    with pytest.raises(gc.CeremonyError, match="block hash"):
        gc.verify(_ceremony(), subs, edited)


@pytest.fixture
async def db():
    from qrdx.database_sqlite import DatabaseSQLite

    path = tempfile.mktemp(suffix=".db")
    database = await DatabaseSQLite.create(db_path=path)
    yield database
    await database.close()
    for s in ("", "-wal", "-shm"):
        if os.path.exists(path + s):
            os.remove(path + s)


async def test_a_node_starting_from_the_file_reproduces_it(operators, tmp_path, db):
    from qrdx.validator.genesis_init import initialize_genesis_if_needed

    subs = _subs(operators)
    creator, state, block = gc.build(_ceremony(), subs)
    out = tmp_path / "genesis_config.json"
    gc.write(creator, state, block, out)
    _data, spec = cs.load_genesis_file(str(out))
    with cs.use_spec(spec):
        assert await initialize_genesis_if_needed(db, genesis_file=str(out), chain_spec=spec)
    g = await db.get_block_by_id(0)
    assert (g.get("hash") or g.get("block_hash")) == block.block_hash


# ── the command line ────────────────────────────────────────────────────────────────────

def test_the_ceremony_from_the_command_line(operators, tmp_path, monkeypatch):
    from qrdx.cli import ceremony as cli
    from qrdx.validator.keystore import write_keystore

    run = CliRunner()
    monkeypatch.setenv("QRDX_VALIDATOR_PASSWORD", "correct horse battery")
    names = []
    for i, w in enumerate(operators):
        ks = tmp_path / f"validator{i}.json"
        write_keystore(w, "correct horse battery", ks)
        r = run.invoke(cli.cli, ["submit", str(ks), "--network", NET, "--chain-id", str(CHAIN),
                                 "--stake", "100000", "--out", str(tmp_path / f"sub{i}.json")])
        assert r.exit_code == 0, r.output
        names.append(f"sub{i}.json")
    ceremony = {**_ceremony(), "validators": names}
    (tmp_path / "ceremony.json").write_text(json.dumps(ceremony))
    r = run.invoke(cli.cli, ["check", str(tmp_path / "ceremony.json")])
    assert r.exit_code == 0 and "unallocated  : 0" in r.output, r.output
    out = tmp_path / "genesis_config.json"
    r = run.invoke(cli.cli, ["build", str(tmp_path / "ceremony.json"), "--out", str(out)])
    assert r.exit_code == 0 and "PINNED_NETWORKS" in r.output, r.output
    r = run.invoke(cli.cli, ["verify", str(tmp_path / "ceremony.json"), str(out),
                             "--address", operators[0].address])
    assert r.exit_code == 0 and "verified" in r.output, r.output
    # A past genesis time is refused (operators need time to verify and start).
    past = {**ceremony, "genesis_time": int(time.time()) - 10}
    (tmp_path / "past.json").write_text(json.dumps(past))
    r = run.invoke(cli.cli, ["build", str(tmp_path / "past.json"), "--out",
                             str(tmp_path / "g2.json")])
    assert r.exit_code != 0 and "has passed" in r.output


# ── settlement ──────────────────────────────────────────────────────────────────────────

def test_mainnet_settles_perps_in_bridged_usdc_and_no_real_network_in_qrdx(operators):
    """``ceremony init`` writes mainnet's settlement — USDC bridged from Ethereum, with mint
    limits — and the build refuses a real network settling in QRDX, or mainnet in a token the
    bridge does not carry or may not mint (chain_spec.settlement_problem)."""
    params = gc.example_ceremony(NET, CHAIN, FUTURE)["params"]
    assert params == cs.MAINNET_SETTLEMENT_PARAMS
    assert params["PERP_COLLATERAL_TOKEN"] == cs.bridge_token_address(1, cs.USDC_ETHEREUM)
    assert gc.example_ceremony("qrdx-testnet", 7620, FUTURE)["params"] == {}
    subs = [gc.submission(w, NET, CHAIN, "100000") for w in operators]
    for wrong, refusal in (
        ({**params, "PERP_COLLATERAL_TOKEN": "QRDX"}, "not QRDX"),
        ({**params, "PERP_COLLATERAL_TOKEN": "0x" + "ab" * 20}, "BRIDGE_ASSETS token"),
        ({**params, "BRIDGE_MINT_LIMITS": []}, "no entry for USDC"),
    ):
        with pytest.raises(gc.CeremonyError, match=refusal):
            gc.build(_ceremony(params=wrong), subs)
