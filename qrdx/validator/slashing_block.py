"""
Slashing evidence in block bodies — the deterministic transport that makes slashing
ENFORCEABLE (validator-slashing subsystem, enforce prerequisite).

The finalized-epoch slash (``epoch_loop.apply_epoch_slashings``) reduces effective_stake and
EJECTS the offender (status='slashed'), mutating the validators-table hash + the eligible set.
So it can only be enforced if EVERY node holds the SAME evidence by that epoch — otherwise
nodes disagree on who is eligible and a divergent-set halt follows (the exact failure the
convergence work avoids). Local detection via the p2p equal-height fork is eventually-
consistent gossip; the deterministic source of truth is the CANONICAL CHAIN. So — exactly like
attestations (see ``attestation_block``) — a proposer includes pending DOUBLE_SIGN evidence in
the block body, and every importer VERIFIES it self-containedly and records it, giving all nodes
identical ``slashing_events``. Only then is the penalty a pure function of the chain.

A DOUBLE_SIGN proof carries the two conflicting SIGNED block headers. ``verify_double_sign_
evidence`` validates it with NO external state: both headers are validly Dilithium-signed by
their claimed proposer (via ``verify_pos_block_proposer``), share the proposer + slot, and have
different hashes → the eligible proposer signed two blocks for its slot (slashable). Two DISTINCT
proposers at adjacent slots (the benign equal-height race) fail the same-proposer check, so they
can never be smuggled in as a slash.
"""

from __future__ import annotations

import json
import weakref
from typing import Any, Dict, List, MutableSet, Optional, Tuple

from ..logger import get_logger
from .block_verification import (
    _SIGNING_FIELDS,
    reconstruct_signing_root,
    verify_pos_block_proposer,
)

logger = get_logger(__name__)

# Block-body key carrying the slashing-evidence section (parallels BLOCK_ATTESTATIONS_KEY).
BLOCK_SLASHING_KEY = "slashing_evidence"


# What a DOUBLE_SIGN proof keeps of each block: the fields the proposer signs, its signature,
# its hash and key. A block's votes and other proofs are no part of the offence (each vote alone
# is ~5 KB), and a proof rides every block until its penalty applies.
_PROOF_HEADER_FIELDS = _SIGNING_FIELDS + (
    "proposer_signature",
    "proposer_public_key",
    "hash",
    "block_hash",
)


def signed_header(block: Dict[str, Any]) -> Dict[str, Any]:
    """The signed header of a parsed block: what a DOUBLE_SIGN proof carries of it."""
    return {k: block[k] for k in _PROOF_HEADER_FIELDS if k in block}


def make_double_sign_evidence(
    header_a: Dict[str, Any], header_b: Dict[str, Any], public_key_hex: Optional[str] = None
) -> Dict[str, Any]:
    """Build a canonical DOUBLE_SIGN evidence dict from two signed block-content headers.

    The two headers are ordered by hash so the evidence is byte-identical regardless of which
    block a node saw first — the same offence yields the same evidence on every node
    (deterministic, so ``INSERT OR IGNORE`` on (validator, slot, condition) dedups cleanly).
    Blocks no longer carry the proposer's key, so ``public_key_hex`` is attached to both headers
    for importers to verify with no external state (a wrong key fails: it must derive to the
    proposer's address)."""
    header_a, header_b = signed_header(header_a), signed_header(header_b)
    if public_key_hex:
        header_a = {
            **header_a,
            "proposer_public_key": header_a.get("proposer_public_key") or public_key_hex,
        }
        header_b = {
            **header_b,
            "proposer_public_key": header_b.get("proposer_public_key") or public_key_hex,
        }
    ha = str(header_a.get("hash") or header_a.get("block_hash") or "")
    hb = str(header_b.get("hash") or header_b.get("block_hash") or "")
    if ha > hb:
        header_a, header_b = header_b, header_a
    return {
        "condition": "double_sign",
        "proposer": header_a.get("proposer_address"),
        "slot": header_a.get("slot"),
        "epoch": header_a.get("epoch"),
        "header_a": header_a,
        "header_b": header_b,
    }


def verify_double_sign_evidence(evidence: Dict[str, Any]) -> Tuple[bool, str]:
    """Self-validate a DOUBLE_SIGN proof with NO external state. Returns ``(ok, error)``.

    Slashable iff the two carried headers are each validly signed by the SAME proposer for the
    SAME slot with DIFFERENT hashes. A malicious proposer cannot fabricate a slash for an honest
    validator: it would need that validator's Dilithium signature over two distinct blocks."""
    if not isinstance(evidence, dict):
        return False, "evidence is not a dict"
    ha = evidence.get("header_a")
    hb = evidence.get("header_b")
    if not isinstance(ha, dict) or not isinstance(hb, dict):
        return False, "evidence missing header_a/header_b"
    pa = ha.get("proposer_address")
    pb = hb.get("proposer_address")
    if not pa or pa != pb:
        return False, "headers have absent/different proposers (not a double-sign)"
    if ha.get("slot") is None or ha.get("slot") != hb.get("slot"):
        return False, "headers are for different slots"
    hash_a = ha.get("hash") or ha.get("block_hash")
    hash_b = hb.get("hash") or hb.get("block_hash")
    if not hash_a or not hash_b or hash_a == hash_b:
        return False, "headers have equal/absent hashes (not conflicting)"
    # Two blocks are two signing roots. The ``hash`` fields are only what the headers say: one
    # honest header and a copy with another ``hash`` carried the same signature over the same
    # root, and passed as a double sign — anyone could have slashed any validator from one of
    # its public blocks.
    try:
        root_a, root_b = reconstruct_signing_root(ha), reconstruct_signing_root(hb)
    except Exception as e:  # noqa: BLE001 — a malformed header is no proof
        return False, f"a header's signing root cannot be computed: {e}"
    for name, stated, root in (("header_a", hash_a, root_a), ("header_b", hash_b, root_b)):
        if str(stated).lower().removeprefix("0x") != root.hex():
            return False, f"{name}'s hash is not its signing root"
    if root_a == root_b:
        return False, "the headers are one signed block (not conflicting)"
    ok_a, err_a = verify_pos_block_proposer(ha, pa)
    if not ok_a:
        return False, f"header_a signature invalid: {err_a}"
    ok_b, err_b = verify_pos_block_proposer(hb, pb)
    if not ok_b:
        return False, f"header_b signature invalid: {err_b}"
    return True, ""


def decode_slashing_evidence(items: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Normalize a block's slashing-evidence section to a list of dicts (empty if absent)."""
    return [e for e in items if isinstance(e, dict)] if isinstance(items, list) else []


def extract_slashing_evidence_from_dict(block: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pull the slashing-evidence section from a parsed block dict (empty if none)."""
    if not isinstance(block, dict):
        return []
    return decode_slashing_evidence(block.get(BLOCK_SLASHING_KEY))


def attestation_equivocation(a: Dict[str, Any], b: Dict[str, Any]) -> Optional[str]:
    """Attestation-slashing relationship between two attestations BY THE SAME validator, or None
    if they don't conflict — the Casper FFG conditions (qrdx/validator/ffg.py):

      - 'double_vote'   : two DIFFERENT votes for the same target epoch.
      - 'surround_vote' : one's (source, target) span strictly surrounds the other's.

    A validator casts one vote per epoch (``ffg.vote_slot``) and its signing record refuses a
    second, different one for the same target, so neither fires on honest voting. (The rule used
    to key double votes on the slot, because validators attested every slot to an advancing
    head; that per-slot voting is what let a validator switching forks support both branches.)"""
    try:
        sa, ta = int(a["source_epoch"]), int(a["target_epoch"])
        sb, tb = int(b["source_epoch"]), int(b["target_epoch"])
    except (KeyError, TypeError, ValueError):
        return None
    if ta == tb and _signed_vote(a) != _signed_vote(b):
        # Only FFG votes (both checkpoint roots signed) are compared: a copy missing them is the
        # same vote seen through a store that dropped fields, not a second vote.
        if not (a.get("target_root") and b.get("target_root")):
            return None
        return "double_vote"
    if (sa < sb and ta > tb) or (sb < sa and tb > ta):
        return "surround_vote"
    return None


def _signed_vote(att: Dict[str, Any]) -> Any:
    """What an attestation signs: its signing root. Two votes are two only if they sign
    different data — compared as text, one vote with a hex field in capitals (or a root written
    ``0x…``) was a second vote over the same signature, and anyone could make a double vote of
    any validator's public attestation."""
    from .attestation import Attestation

    try:
        return Attestation.from_dict({**att, "signature": ""}).signing_root
    except Exception:  # noqa: BLE001 — unparseable: compared as text, and it cannot verify
        return _vote_data(att)


def _vote_data(att: Dict[str, Any]) -> Tuple[Any, ...]:
    """Everything an attestation signs, as text (``_signed_vote``'s fallback for an attestation
    that does not parse)."""
    return tuple(
        str(att.get(k, ""))
        for k in (
            "slot",
            "epoch",
            "block_hash",
            "source_epoch",
            "source_root",
            "target_epoch",
            "target_root",
        )
    )


def make_attestation_evidence(
    att_a: Dict[str, Any], att_b: Dict[str, Any], public_key_hex: str
) -> Dict[str, Any]:
    """Build canonical attestation-equivocation evidence: the two conflicting attestation dicts
    plus the offending validator's public key (attestations carry no pubkey, so — like a
    DOUBLE_SIGN proof's proposer_public_key — the pubkey rides the evidence so importers can
    verify with no external state). Ordered by (target_epoch, block_hash) for determinism."""
    if (int(att_a.get("target_epoch", 0)), str(att_a.get("block_hash", ""))) > (
        int(att_b.get("target_epoch", 0)),
        str(att_b.get("block_hash", "")),
    ):
        att_a, att_b = att_b, att_a
    # Record under SURROUND_VOTE (the 50% attestation-equivocation SlashingConditions) for BOTH
    # double- and surround-votes — they are the same offence class + penalty; the precise kind is
    # inferable from the two attestations. detected_kind is kept for logs/clarity.
    return {
        "condition": "surround_vote",
        "detected_kind": attestation_equivocation(att_a, att_b) or "surround_vote",
        "proposer": att_a.get("validator_address"),
        "slot": min(int(att_a.get("slot", 0)), int(att_b.get("slot", 0))),
        "epoch": min(int(att_a.get("target_epoch", 0)), int(att_b.get("target_epoch", 0))),
        "public_key": public_key_hex,
        "att_a": att_a,
        "att_b": att_b,
    }


def verify_attestation_evidence(evidence: Dict[str, Any]) -> Tuple[bool, str]:
    """Self-validate an attestation-slashing proof with NO external state. Slashable iff the two
    carried attestations are each validly Dilithium-signed by the SAME validator (whose pubkey,
    carried in the evidence, derives to their validator_address) and they form a double/surround
    vote. A malicious proposer cannot fabricate one for an honest validator — it would need that
    validator's signature over two conflicting attestations."""
    from ..crypto.pq.dilithium import PQPublicKey
    from .attestation import Attestation

    a, b = evidence.get("att_a"), evidence.get("att_b")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False, "evidence missing att_a/att_b"
    va, vb = a.get("validator_address"), b.get("validator_address")
    if not va or va != vb:
        return False, "attestations are from different/absent validators"
    cond = attestation_equivocation(a, b)
    if cond is None:
        return False, "attestations do not conflict (not a double/surround vote)"
    pub_hex = evidence.get("public_key")
    if not pub_hex:
        return False, "evidence missing validator public_key"
    try:
        pub = bytes.fromhex(pub_hex)
        if PQPublicKey.from_bytes(pub).to_address() != va:
            return False, "public_key does not derive to the validator address"
    except Exception as e:
        return False, f"bad validator public_key: {e}"
    try:
        if not Attestation.from_dict(a).verify(pub):
            return False, "att_a signature invalid"
        if not Attestation.from_dict(b).verify(pub):
            return False, "att_b signature invalid"
    except Exception as e:
        return False, f"attestation verification error: {e}"
    return True, ""


def verified_offence(evidence: Dict[str, Any]) -> Optional[Tuple[str, str, int, int]]:
    """
    ``(offender, condition, slot, epoch)`` for a slashing proof that verifies, else None.

    Every field is taken from the VERIFIED content of the proof, never from its unchecked
    top-level fields. A proof carries a top-level ``proposer`` for convenience, but neither
    verifier checks it: taking the offender from there let any proposer sign two conflicting
    headers (or attestations) with its OWN key, name an honest validator as ``proposer``,
    and have that validator slashed and ejected while it lost nothing. Likewise the epoch
    comes from the slot, not a free field, so it cannot be pushed out to delay a penalty.

    * DOUBLE_SIGN: the proposer both headers are signed by (``verify_double_sign_evidence``
      checks the two agree and that each key derives to that address) and their shared slot.
    * Attestation equivocation (``surround_vote`` / ``double_vote``): the validator both
      attestations are signed by (``verify_attestation_evidence`` binds the carried public
      key to that address) and the earlier of the two slots.
    """
    from ..constants import SLOTS_PER_EPOCH

    if not isinstance(evidence, dict):
        return None
    if str(evidence.get("condition", "double_sign")) in ("surround_vote", "double_vote"):
        ok, _err = verify_attestation_evidence(evidence)
        if not ok:
            return None
        a, b = evidence["att_a"], evidence["att_b"]
        offender = a.get("validator_address")
        slot = min(int(a.get("slot", 0)), int(b.get("slot", 0)))
        condition = "surround_vote"
    else:
        ok, _err = verify_double_sign_evidence(evidence)
        if not ok:
            return None
        header = evidence["header_a"]
        offender = header.get("proposer_address")
        slot = int(header["slot"])
        condition = "double_sign"
    if not offender:
        return None
    return str(offender), condition, slot, slot // SLOTS_PER_EPOCH


def verified_offender(evidence: Dict[str, Any]) -> Optional[str]:
    """The validator a slashing proof convicts, or None if it does not verify."""
    offence = verified_offence(evidence)
    return offence[0] if offence else None


async def record_block_slashing_evidence(db, block: Dict[str, Any]) -> int:
    """Record the DOUBLE_SIGN evidence carried in an imported block — the RECEIVING side of the
    block-body transport, run on EVERY node from the shared produce/import hook so all nodes end
    up with identical ``slashing_events`` (the determinism the finalized-epoch penalty needs).

    Each proof is VERIFIED self-containedly before recording (``verify_double_sign_evidence``),
    so a malicious proposer cannot record a fabricated slash for an honest validator — the proof
    would need that validator's signature over two blocks. ``record_slashing_event`` is
    INSERT-OR-IGNORE on (validator, slot, condition), so re-inclusion across blocks is a harmless
    no-op. Best-effort: a bad proof is skipped, never raised. Returns the count newly recorded."""
    import json

    evidence_list = extract_slashing_evidence_from_dict(block)
    if not evidence_list:
        return 0
    recorded = 0
    for ev in evidence_list:
        offence = verified_offence(ev)
        if offence is None:
            continue  # unverifiable proof — never record
        offender, condition, slot, epoch = offence
        try:
            new = await db.record_slashing_event(offender, condition, slot, epoch, json.dumps(ev))
            if new:
                recorded += 1
        except Exception:
            continue
    return recorded


# ── a refused block from another history ────────────────────────────────────────────────

# Validators this node holds a DOUBLE_SIGN proof against, per database: one proof convicts, and
# a proof rides every block until its penalty applies, so no more are recorded for them.
_convicted: "weakref.WeakKeyDictionary[Any, MutableSet[str]]" = weakref.WeakKeyDictionary()


def _convicted_set(db: Any) -> MutableSet[str]:
    try:
        return _convicted.setdefault(db, set())
    except TypeError:  # (a database that takes no weak reference: remembered for this call)
        return set()


async def witness_refused_block(db: Any, block_content: Any) -> bool:
    """A block this node refused — from another branch or another history altogether — whose
    proposer signed a different block for the same slot on this node's chain: a DOUBLE_SIGN.
    Records the proof (``record_slashing_event``) for the blocks this node proposes to carry.

    Detection used to compare an incoming block only with the block at the same height, and only
    at the tip, so keys that signed a second history (a long-range branch built by validators
    still bonded) were never convicted: every block of that history was refused before anything
    compared it. Here the comparison is by slot, at any depth. The proof convicts only on two
    valid signatures by one key over two signing roots (``verify_double_sign_evidence``), so a
    block's sender can make this node record nothing it could not have proven itself.

    The caller holds the block-processing lock (recording commits). True if newly recorded."""
    from .. import chain_index
    from .block_verification import _parse_block_content
    from .ffg import validator_key

    try:
        theirs = _parse_block_content(block_content)
        proposer = str(theirs.get("proposer_address") or "")
        slot = int(theirs["slot"])
    except Exception:  # noqa: BLE001 — not a block: nothing to witness
        return False
    convicted = _convicted_set(db)
    if not proposer or proposer.lower() in convicted or slot < 0:
        return False
    height = await chain_index.highest_height_before_slot(db, slot + 1)
    if height < 0 or await chain_index.slot_at(db, height) != slot:
        return False  # this chain has no block at that slot
    stored = await db.get_block_by_id(height)
    if not stored:
        return False
    try:
        ours = _parse_block_content(stored.get("content") or stored.get("block_content"))
    except Exception:  # noqa: BLE001
        return False
    if str(ours.get("proposer_address") or "") != proposer:
        return False
    if (theirs.get("hash") or theirs.get("block_hash")) == (
        ours.get("hash") or ours.get("block_hash")
    ):
        return False  # the same block
    if await db.get_slashing_events(proposer):
        convicted.add(proposer.lower())
        return False
    key = await validator_key(db, proposer, height)
    evidence = make_double_sign_evidence(theirs, ours, key.hex() if key else None)
    offence = verified_offence(evidence)
    if offence is None:
        return False
    offender, condition, slot, epoch = offence
    new = bool(
        await db.record_slashing_event(offender, condition, slot, epoch, json.dumps(evidence))
    )
    convicted.add(proposer.lower())
    logger.warning(
        "[slashing] %s signed two blocks for slot %d: ours at height %d and one from another "
        "branch — proof %s",
        offender[:20],
        slot,
        height,
        "recorded" if new else "already held",
    )
    return new
