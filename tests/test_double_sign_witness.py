"""
A key that signed blocks on two histories is convicted, however far apart they are
(qrdx/validator/slashing_block.py ``witness_refused_block``).

Detection used to compare an incoming block only with the stored block at the same height, at
the tip: validators that built a second history (a long-range branch, the same keys still
bonded) were never convicted, since every block of that history was refused before anything
compared it (integration_tests/long_range.py). A refused block is now compared with this chain's
block at the same SLOT. Only two valid signatures by one key over two blocks convict.
"""

import os
import tempfile

import pytest

from qrdx.crypto.pq.dilithium import PQPrivateKey
from qrdx.database_sqlite import DatabaseSQLite
from qrdx.validator.block_verification import body_root, reconstruct_signing_root
from qrdx.validator.slashing_block import verified_offence, witness_refused_block

SLOTS = [1, 3, 4, 7, 9, 10, 13, 15]  # our chain's slots, by height (slots 2, 5, 6, 8… skipped)


@pytest.fixture
async def db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    database = await DatabaseSQLite.create(path)
    yield database
    await database.connection.close()
    for p in (path, path + "-wal", path + "-shm"):
        try:
            os.remove(p)
        except OSError:
            pass


@pytest.fixture
def keys():
    return PQPrivateKey.generate(), PQPrivateKey.generate()


def _block(key, slot, parent, salt="00", votes=(), evidence=()):
    """A signed block as the chain stores it: no proposer key (the registry has it), its votes
    in the body."""
    bc = {
        "number": slot, "parent_hash": parent, "state_root": salt * 32,
        "transactions_root": "ef" * 32, "timestamp": 1_700_000_000 + slot,
        "proposer_address": key.public_key.to_address(), "slot": slot, "epoch": slot // 8,
        "randao_reveal": "", "base_fee": 10**9, "exchange_base_fee": 10**9,
        "attestations": list(votes), "slashing_evidence": list(evidence),
    }
    bc["body_root"] = body_root(bc)
    bc["proposer_signature"] = key.sign(reconstruct_signing_root(bc)).to_bytes().hex()
    bc["hash"] = reconstruct_signing_root(bc).hex()
    return bc


async def _chain(db, keys, monkeypatch):
    """Our chain: heights 0… at SLOTS, proposed by the two keys in turn; both keys registered
    (genesis validators)."""
    registry = [{"address": k.public_key.to_address(), "public_key": k.public_key.to_bytes().hex()}
                for k in keys]

    async def genesis_validators():
        return registry

    monkeypatch.setattr(db, "get_genesis_validators", genesis_validators)
    parent, blocks = "00" * 32, []
    vote = {"slot": 0, "epoch": 0, "block_hash": "ab" * 32, "validator_address": "0xPQv",
            "validator_index": 0, "signature": "cd" * 3309, "source_epoch": 0, "target_epoch": 0}
    for height, slot in enumerate(SLOTS):
        bc = _block(keys[height % 2], slot, parent, votes=[vote])
        await db.add_block(block_hash=bc["hash"], block_height=height, block_content=str(bc),
                           validator_address=bc["proposer_address"],
                           timestamp=bc["timestamp"])
        blocks.append(bc)
        parent = bc["hash"]
    await db.connection.commit()
    return blocks


async def test_a_key_that_signed_another_history_at_one_of_our_slots_is_convicted(
    db, keys, monkeypatch
):
    ours = await _chain(db, keys, monkeypatch)
    # Another history: our height-3 block's slot (7), signed by its proposer on another parent.
    theirs = _block(keys[1], 7, "77" * 32, salt="99")
    assert await witness_refused_block(db, str(theirs)) is True
    events = await db.get_slashing_events(theirs["proposer_address"])
    assert [(e["condition"], e["slot"]) for e in events] == [("double_sign", 7)]
    import json

    proof = json.loads(events[0]["evidence"])
    assert verified_offence(proof) == (theirs["proposer_address"], "double_sign", 7, 0)
    # The proof carries the two signed headers, not the blocks' votes (5 KB each).
    for header in (proof["header_a"], proof["header_b"]):
        assert "attestations" not in header and "slashing_evidence" not in header
        assert header["proposer_public_key"] == keys[1].public_key.to_bytes().hex()
    assert {proof["header_a"]["hash"], proof["header_b"]["hash"]} == {theirs["hash"], ours[3]["hash"]}


async def test_nothing_is_recorded_without_two_blocks_by_one_key_for_one_slot(
    db, keys, monkeypatch
):
    ours = await _chain(db, keys, monkeypatch)
    not_offences = {
        "our own block": str(ours[3]),
        "another proposer at that slot": str(_block(keys[0], 7, "77" * 32, salt="99")),
        "a slot our chain skipped": str(_block(keys[1], 8, "77" * 32, salt="99")),
        "a slot above our tip": str(_block(keys[1], 99, "77" * 32, salt="99")),
        "our block under another hash": str({**ours[3], "hash": "00" * 32}),
        "our block, a field in capitals": str({**ours[3],
                                               "parent_hash": ours[3]["parent_hash"].upper()}),
        "a header not signed by its key": str({**_block(keys[1], 7, "77" * 32, salt="99"),
                                               "state_root": "55" * 32}),
        "not a block": "garbage",
    }
    for what, content in not_offences.items():
        assert await witness_refused_block(db, content) is False, what
    assert await db.get_slashing_events() == []


async def test_one_proof_convicts_a_key(db, keys, monkeypatch):
    """A proof rides every block until its penalty applies: a key signing a whole second
    history is recorded once, not once a slot."""
    await _chain(db, keys, monkeypatch)
    assert await witness_refused_block(db, str(_block(keys[1], 7, "77" * 32, salt="99")))
    assert not await witness_refused_block(db, str(_block(keys[1], 3, "77" * 32, salt="98")))
    assert not await witness_refused_block(db, str(_block(keys[1], 15, "77" * 32, salt="97")))
    assert len(await db.get_slashing_events()) == 1
    assert await witness_refused_block(db, str(_block(keys[0], 9, "77" * 32, salt="96")))
    assert len(await db.get_slashing_events()) == 2


async def test_a_refused_pushed_block_is_witnessed(db, keys, monkeypatch):
    """The p2p path: a block refused as too old, or on another branch, is checked; our own
    block sent again is not looked at."""
    from qrdx.rpc.modules.p2p import P2PModule

    ours = await _chain(db, keys, monkeypatch)
    m = P2PModule()
    m._db = db
    await m._witness_refused(3, {"block_hash": ours[3]["hash"]}, str(ours[3]))
    assert await db.get_slashing_events() == []
    theirs = _block(keys[0], 4, "77" * 32, salt="99")  # our height-2 slot, at height 5 there
    await m._witness_refused(5, {"block_hash": theirs["hash"]}, str(theirs))
    assert [e["slot"] for e in await db.get_slashing_events()] == [4]


def _proof(key, slot):
    """A DOUBLE_SIGN proof against ``key`` (two headers it signed for ``slot``)."""
    from qrdx.validator.slashing_block import make_double_sign_evidence

    a = _block(key, slot, "11" * 32, salt="11")
    b = _block(key, slot, "22" * 32, salt="22")
    return make_double_sign_evidence(a, b, key.public_key.to_bytes().hex())


async def test_a_proof_rides_until_the_chain_carries_it(db, keys, monkeypatch):
    """Nothing marks a proof processed: every block used to carry every proof ever recorded —
    the oldest 16, so a later one was never carried. A proof now rides until a canonical block
    carries one against its offender, and again if that block is orphaned."""
    import json
    from types import SimpleNamespace

    from chain_rows import delete_blocks
    from qrdx import block_limits
    from qrdx.validator.manager import ValidatorManager
    from qrdx.validator.slashing_block import verified_offender

    ours = await _chain(db, keys, monkeypatch)
    third = PQPrivateKey.generate()
    first, second = _proof(keys[1], 50), _proof(third, 51)
    for proof in (first, second):
        offender = verified_offender(proof)
        await db.record_slashing_event(offender, "double_sign", proof["slot"], 0, json.dumps(proof))
    await db.connection.commit()
    node = SimpleNamespace(database=db)

    async def carried(parent_carries=None):
        return [verified_offender(e) for e in
                await ValidatorManager._evidence_to_carry(node, parent_carries)]

    assert sorted(await carried()) == sorted([verified_offender(first), verified_offender(second)])
    # A block carries the first: the next carries only the second, and then neither.
    tip = len(ours)
    carrier = _block(keys[0], 20, ours[-1]["hash"], evidence=[first])
    await db.add_block(block_hash=carrier["hash"], block_height=tip, block_content=str(carrier),
                       validator_address=carrier["proposer_address"], timestamp=1)
    await db.connection.commit()
    assert await carried() == [verified_offender(second)]
    # A parent not stored yet (the pipelined proposer) that carries the second.
    assert await carried((set(), [second])) == []
    # The carrying block orphaned: the first rides again.
    delete_blocks(db, tip)
    await db.connection.commit()
    assert verified_offender(first) in await carried()
    # Only one proof fits: the first already carried, the second is the one taken (the oldest
    # used to be taken forever).
    await db.add_block(block_hash=carrier["hash"], block_height=tip, block_content=str(carrier),
                       validator_address=carrier["proposer_address"], timestamp=1)
    await db.connection.commit()
    monkeypatch.setattr(block_limits, "MAX_SLASHING_EVIDENCE_PER_BLOCK", 1)
    assert await carried() == [verified_offender(second)]
