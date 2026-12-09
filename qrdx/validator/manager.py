"""
QRDX Validator Manager

Main coordinator for all validator operations in the QR-PoS consensus.

CRITICAL: Validators MUST use Post-Quantum (PQ) wallets.
"""

import asyncio
import hashlib
import os
import time
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, List, Optional, Tuple

from ..crypto.pq import is_available as pq_available
from ..logger import get_logger
from ..wallet_v2 import PQWallet, WalletType
from .attestation import Attestation, AttestationPool
from .config import POS_CONSTANTS, ValidatorConfig
from .selection import ValidatorSelector
from .slashing import SlashingExecutor
from .slashing_protection import SlashingProtection, network_key
from .stake import StakeManager
from .types import (
    AlreadyAttestedError,
    AlreadyProposedError,
    InsufficientStakeError,
    NotPQWalletError,
    Validator,
    ValidatorError,
    ValidatorNotActiveError,
    ValidatorSet,
    ValidatorStatus,
)

logger = get_logger(__name__)


@dataclass
class PoSBlock:
    """
    PoS Block structure.

    Replaces the PoW block structure with validator-signed blocks.
    """

    # Header
    number: int
    parent_hash: str
    state_root: str
    transactions_root: str
    timestamp: int

    # Validator Info (PQ signatures)
    proposer_address: str  # PQ address
    proposer_public_key: bytes  # Dilithium public key
    proposer_signature: bytes  # Dilithium signature

    # Consensus Data
    slot: int
    epoch: int
    randao_reveal: bytes  # For randomness accumulation

    # Attestations from previous slot(s)
    attestations: List[Attestation] = field(default_factory=list)

    # Transactions
    transactions: List[Any] = field(default_factory=list)

    # DOUBLE_SIGN slashing evidence (body-only, NOT in signing_root/hash — like attestations).
    # Rides the block so every node records identical evidence and the finalized-epoch slash
    # can be enforced deterministically. See validator/slashing_block.py.
    slashing_evidence: List[Any] = field(default_factory=list)

    # Graffiti (optional message from proposer)
    graffiti: str = ""

    # Everything above that is not header — votes, slashing proofs, graffiti — and the exchange
    # and EVM sections that travel with the block, hashed (block_verification.body_root). Signed:
    # set it (``commit_body``) before signing.
    body_root: str = ""

    # The block's base fees, wei per unit of EVM / exchange gas (qrdx/fee_market.py: set by the
    # parent). Signed.
    base_fee: int = 0
    exchange_base_fee: int = 0

    def commit_body(self, exchange_section=None, evm_section=None) -> None:
        """Bind the body (and the sections, in their wire form) into the header."""
        from .block_verification import body_root

        self.body_root = body_root(self.to_dict(), exchange_section or [], evm_section or [])

    @property
    def hash(self) -> str:
        """The block's hash: its signing root, which commits to every signed header field —
        the body through ``body_root``, the ancestry through ``parent_hash``. (It used to cover
        a few header fields only.)"""
        return self.signing_root.hex()

    @property
    def signing_root(self) -> bytes:
        """The root the proposer signs: the network's block signing domain, then the header
        fields. One definition with the importers' reconstruction."""
        from .block_verification import reconstruct_signing_root

        return reconstruct_signing_root(
            {
                "number": self.number,
                "parent_hash": self.parent_hash,
                "state_root": self.state_root,
                "transactions_root": self.transactions_root,
                "timestamp": self.timestamp,
                "slot": self.slot,
                "epoch": self.epoch,
                "proposer_address": self.proposer_address,
                "body_root": self.body_root,
                "base_fee": self.base_fee,
                "exchange_base_fee": self.exchange_base_fee,
                "randao_reveal": self.randao_reveal.hex(),
            }
        )

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "parent_hash": self.parent_hash,
            "state_root": self.state_root,
            "transactions_root": self.transactions_root,
            "timestamp": self.timestamp,
            "proposer_address": self.proposer_address,
            # No proposer_public_key: importers take it from the chain's key registry.
            "proposer_signature": self.proposer_signature.hex(),
            "slot": self.slot,
            "epoch": self.epoch,
            "randao_reveal": self.randao_reveal.hex(),
            "attestations": [a.to_dict() for a in self.attestations],
            "slashing_evidence": list(self.slashing_evidence),
            "graffiti": self.graffiti,
            "body_root": self.body_root,
            "base_fee": self.base_fee,
            "exchange_base_fee": self.exchange_base_fee,
            "hash": self.hash,
        }


class ValidatorManager:
    """
    Main coordinator for validator operations.

    Responsibilities:
    - Validator registration and lifecycle management
    - Block proposal coordination
    - Attestation creation and collection
    - Slashing detection and execution
    - Reward distribution

    CRITICAL: Requires a Post-Quantum (PQ) wallet for all signing operations.
    """

    def __init__(
        self,
        wallet: PQWallet,
        config: ValidatorConfig,
        database=None,
        stake_manager: Optional[StakeManager] = None,
        selector: Optional[ValidatorSelector] = None,
        attestation_pool: Optional[AttestationPool] = None,
        slashing_executor: Optional[SlashingExecutor] = None,
    ):
        """
        Initialize validator manager.

        Args:
            wallet: PQ wallet for signing (MUST be Post-Quantum type)
            config: Validator configuration
            database: Database instance for persistence
            stake_manager: Optional stake manager instance
            selector: Optional validator selector instance
            attestation_pool: Optional attestation pool instance
            slashing_executor: Optional slashing executor instance
        """
        # Validate PQ wallet requirement
        if wallet.wallet_type != WalletType.POST_QUANTUM:
            raise NotPQWalletError()

        if not pq_available():
            raise ValidatorError("liboqs is required for validator operations but not available")

        self.wallet = wallet
        self.config = config
        self.database = database

        # Components
        self.stake_manager = stake_manager or StakeManager(config, database)
        self.selector = selector or ValidatorSelector()
        self.attestation_pool = attestation_pool or AttestationPool(
            max_attestations_per_slot=config.attestation.max_attestations_per_block
        )
        self.slashing_executor = slashing_executor or SlashingExecutor()

        # Slashing protection: every block and vote is recorded before it is signed
        # (qrdx/validator/slashing_protection.py). The live validator always sets it.
        self.slashing_protection: Optional[SlashingProtection] = None

        # State
        self._validator: Optional[Validator] = None
        self._validator_set: Optional[ValidatorSet] = None
        self._current_epoch: int = 0
        self._current_slot: int = 0
        self._randao_mix: bytes = b"\x00" * 32

        # Task handles
        self._running = False
        self._duties_task: Optional[asyncio.Task] = None
        self._attestation_task: Optional[asyncio.Task] = None

        logger.info(f"ValidatorManager initialized with PQ wallet: {wallet.address}")

    # =========================================================================
    # FACTORY METHODS
    # =========================================================================

    @classmethod
    async def create(cls, config: ValidatorConfig) -> "ValidatorManager":
        """
        Create and initialize a ValidatorManager from configuration.

        Args:
            config: Validator configuration

        Returns:
            Initialized ValidatorManager

        Raises:
            ValidatorError: If initialization fails
        """
        # Validate configuration
        config.validate()

        # Load PQ wallet
        wallet_path = Path(config.pq_wallet_path)
        if not wallet_path.exists():
            raise ValidatorError(f"PQ wallet file not found: {wallet_path}")

        wallet = PQWallet.load(wallet_path, config.pq_wallet_password)

        # Verify wallet type
        if wallet.wallet_type != WalletType.POST_QUANTUM:
            raise NotPQWalletError()

        # Create manager
        manager = cls(wallet, config)

        # Initialize slashing protection
        if config.slashing_protection.enabled:
            manager.slashing_protection = await SlashingProtection.open(
                config.slashing_protection.db_path, network_key()
            )

        return manager

    # =========================================================================
    # BROADCAST BINDING
    # =========================================================================

    def set_attestation_broadcast_fn(self, fn) -> None:
        """Bind a coroutine that will be called to propagate each new
        attestation to the P2P network.  Called by the node integration
        layer once the gossip transport is ready.

        Args:
            fn: ``async def fn(attestation) -> None``
        """
        self._attestation_broadcast_fn = fn

    # =========================================================================
    # LIFECYCLE
    # =========================================================================

    async def start(self):
        """
        Start validator operations.

        Begins block proposal and attestation duties.
        """
        if self._running:
            logger.warning("ValidatorManager already running")
            return

        logger.info("Starting ValidatorManager...")

        # Load stakes from database
        await self.stake_manager.load_from_database()

        # Check stake requirement
        stake = await self.stake_manager.get_effective_stake(self.wallet.address)
        min_stake = self.config.staking.min_validator_stake

        if stake < min_stake:
            raise InsufficientStakeError(required=min_stake, actual=stake)

        # Load validator info
        await self._load_validator()

        # Start duty loops
        self._running = True
        self._duties_task = asyncio.create_task(self._duties_loop())
        self._attestation_task = asyncio.create_task(self._attestation_loop())

        logger.info(f"ValidatorManager started: {self.wallet.address} " f"(stake: {stake} QRDX)")

    async def stop(self):
        """Stop validator operations."""
        logger.info("Stopping ValidatorManager...")

        self._running = False

        if self._duties_task:
            self._duties_task.cancel()
            try:
                await self._duties_task
            except asyncio.CancelledError:
                pass

        if self._attestation_task:
            self._attestation_task.cancel()
            try:
                await self._attestation_task
            except asyncio.CancelledError:
                pass

        if self.slashing_protection:
            await self.slashing_protection.close()

        logger.info("ValidatorManager stopped")

    async def _load_validator(self):
        """Load validator information from database."""
        from .. import Database

        database = Database.instance
        if database:
            async with database.pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT * FROM validators WHERE address = $1", self.wallet.address
                )

                if row:
                    self._validator = Validator(
                        address=row["address"],
                        public_key=bytes.fromhex(row["public_key"]),
                        stake=Decimal(str(row["stake"])),
                        effective_stake=Decimal(str(row["effective_stake"])),
                        status=ValidatorStatus(row["status"]),
                        activation_epoch=row.get("activation_epoch"),
                        exit_epoch=row.get("exit_epoch"),
                        slashed=row.get("slashed", False),
                    )
                    return

        # Create new validator entry
        self._validator = Validator(
            address=self.wallet.address,
            public_key=self.wallet.public_key,
            status=ValidatorStatus.PENDING,
        )

    # =========================================================================
    # REGISTRATION
    # =========================================================================

    async def register_validator(self, initial_stake: Optional[Decimal] = None) -> bool:
        """
        Register as a validator on the network.

        Args:
            initial_stake: Initial stake amount (uses min if not specified)

        Returns:
            True if registration successful
        """
        min_stake = self.config.staking.min_validator_stake
        stake_amount = initial_stake or min_stake

        if stake_amount < min_stake:
            raise InsufficientStakeError(required=min_stake, actual=stake_amount)

        # Check wallet balance (would need integration with balance checking)
        # For now, assume sufficient balance

        from .. import Database

        database = Database.instance
        if not database:
            raise ValidatorError("Database not initialized")

        try:
            async with database.pool.acquire() as conn:
                # Insert validator record
                await conn.execute(
                    """
                    INSERT INTO validators
                    (address, public_key, stake, effective_stake, status)
                    VALUES ($1, $2, $3, $3, 'pending')
                    ON CONFLICT (address) DO UPDATE SET
                        public_key = EXCLUDED.public_key,
                        stake = validators.stake + EXCLUDED.stake,
                        effective_stake = validators.effective_stake + EXCLUDED.stake
                """,
                    self.wallet.address,
                    self.wallet.public_key_hex,
                    float(stake_amount),
                )

                logger.info(
                    f"Validator registered: {self.wallet.address} " f"with {stake_amount} QRDX"
                )

                return True

        except Exception as e:
            logger.error(f"Failed to register validator: {e}")
            raise ValidatorError(f"Registration failed: {e}") from e

    async def request_exit(self) -> bool:
        """
        Request to exit the validator set.

        Starts the unbonding process.
        """
        if not self._validator:
            raise ValidatorError("Validator not loaded")

        if self._validator.status != ValidatorStatus.ACTIVE:
            raise ValidatorNotActiveError(
                f"Cannot exit: validator status is {self._validator.status.value}"
            )

        from .. import Database

        database = Database.instance
        if database:
            async with database.pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE validators
                    SET status = 'exiting', exit_epoch = $1
                    WHERE address = $2
                """,
                    self._current_epoch + self.config.staking.unbonding_epochs,
                    self.wallet.address,
                )

        self._validator.status = ValidatorStatus.EXITING
        logger.info(f"Validator exit requested: {self.wallet.address}")

        return True

    # =========================================================================
    # BLOCK PROPOSAL
    # =========================================================================

    async def _randao_active(self, height: Optional[int]) -> bool:
        """Whether RANDAO selection governs the block at ``height`` (the chain spec's
        ``randao_selection`` feature, or the dev override). Without a height — no database to
        read the tip from — only the dev override can turn it on."""
        from .randao import ENFORCE_RANDAO_SELECTION, randao_selection_active

        if height is None:
            return bool(ENFORCE_RANDAO_SELECTION)
        return randao_selection_active(int(height))

    async def _next_height(self) -> Optional[int]:
        """The height of the block this validator would propose next (its tip + 1)."""
        if self.database is None:
            return None
        return int(await self.database.get_next_block_id())

    async def _selection_mix(self, slot: Optional[int], randao_active: bool) -> bytes:
        """The proposer-selection RANDAO mix for ``slot``. When RANDAO selection is active
        this is the per-EPOCH checkpoint mix (`epoch_checkpoint_mix` — keyed off the slot's
        epoch, so it is TIP-INDEPENDENT: every validator computes the same mix for a slot
        regardless of its current height); otherwise the legacy zero constant — exactly
        behaviour-neutral while the rule is off. (Keying the MIX off height was tip-dependent
        and halted the chain — see docs item 5. Whether the rule applies at all is decided by
        the height of the block in question: ``_randao_active``.)"""
        from .randao import selection_mix_for_slot

        if not randao_active or self.database is None or slot is None:
            return self._randao_mix
        try:
            return await selection_mix_for_slot(self.database, int(slot))
        except Exception as e:
            logger.warning("[randao] selection-mix fallback (zero) at slot=%s: %s", slot, e)
            return self._randao_mix

    async def proposer_rank(self, slot: int) -> Optional[int]:
        """This validator's rank in the slot's ELIGIBLE proposer set (0 = primary,
        1.. = backups), or None if not eligible. Under enforced RANDAO selection the set is
        the top-K ranking (the liveness layer); otherwise it is just the single primary
        (rank 0 or None) — behaviour-neutral. The proposal loop uses the rank to stagger
        backups (primary proposes immediately; a backup fills in only if no block lands)."""
        if not self._validator or not self._validator.can_propose:
            return None
        current_stake = await self.stake_manager.get_effective_stake(self.wallet.address)
        if current_stake < self.config.staking.min_validator_stake:
            return None
        validators = (
            self._validator_set.validators
            if self._validator_set
            else [self._validator] if self._validator else []
        )
        # The block this validator would propose is at its tip + 1: that height's rules apply.
        randao_active = await self._randao_active(await self._next_height())
        mix = await self._selection_mix(slot, randao_active)
        from .randao import RANDAO_PROPOSER_ELIGIBLE_K

        if randao_active:
            return self.selector.proposer_rank(
                slot, self.wallet.address, validators, mix, RANDAO_PROPOSER_ELIGIBLE_K
            )
        # Gate off: single primary only (rank 0 or None) — exactly today's behaviour.
        return 0 if self.selector.is_proposer(slot, self.wallet.address, validators, mix) else None

    async def is_proposer(self, slot: int) -> bool:
        """Whether this validator is ELIGIBLE to propose ``slot`` (primary or, under enforced
        RANDAO selection, a backup). ``propose_block`` re-checks this identically; the
        proposal loop uses ``proposer_rank`` to decide WHEN (primary first, backups delayed).
        Pure check (no side effects): active, meets min stake, and in the slot's eligible set."""
        return (await self.proposer_rank(slot)) is not None

    async def propose_block(
        self,
        slot: int,
        parent_hash: str,
        transactions: List[Any],
        state_root: Optional[str] = None,
        timestamp: Optional[int] = None,
        exchange_section: Optional[List[Any]] = None,
        evm_section: Optional[List[Any]] = None,
        base_fees: Optional[Tuple[int, int]] = None,
        parent_carries: Optional[Tuple[Any, Any]] = None,
    ) -> Optional[PoSBlock]:
        """
        Propose a block if selected for this slot.

        ``state_root`` (E-D4): when provided, it is used verbatim as the block's
        signed state root — the caller computes the unified post-block root
        (UTXO + account + exchange) after executing the protocol sections and
        passes it here so it is bound into ``signing_root``. When omitted, a root
        is computed from current consensus state (legacy path).

        Args:
            slot: Slot number
            parent_hash: Hash of parent block
            transactions: Transactions to include
            state_root: Optional state root (computed if not provided)
            timestamp: The timestamp the caller executed the block's sections at. It
                MUST be the one the block carries: importers execute the sections at the
                block's timestamp, and the exchange judges time-dependent rules (funding,
                oracle staleness, swap deadlines) by it. Defaults to now.
            exchange_section, evm_section: the sections the block will travel with, in their
                wire form (``encode_exchange_txs`` / ``encode_evm_txs``): the header commits to
                them (``body_root``).
            base_fees: (EVM, exchange) base fees the parent sets (``fee_market.base_fees_at``);
                the floors when not given.
            parent_carries: for a parent not stored yet (qrdx/validator/pipeline.py), the
                (validator, target epoch) of the votes and the slashing evidence it carries:
                not carried again.

        Returns:
            Proposed block or None if not selected
        """
        if not await self.is_proposer(slot):
            return None

        logger.info(f"🎯 Selected as proposer for slot {slot}!")

        # Slashing protection: a cheap check before building a block (recording it, below,
        # is what decides).
        if self.slashing_protection:
            if not await self.slashing_protection.may_sign_block(self.wallet.address, slot):
                raise AlreadyProposedError(slot)

        # Calculate epoch
        slots_per_epoch = POS_CONSTANTS["SLOTS_PER_EPOCH"]
        epoch = slot // slots_per_epoch

        # RANDAO reveal (network-bound: randao.randao_reveal_message), only once RANDAO
        # selection is near (randao.randao_reveal_required); importers refuse one otherwise.
        from .randao import randao_reveal_message, randao_reveal_required

        randao_reveal = (
            self._sign_message(randao_reveal_message(slot)) if randao_reveal_required(slot) else b""
        )

        # CRITICAL: Execute contract transactions BEFORE creating block
        # This sets gas_used on each transaction for validation
        await self._execute_contract_transactions(transactions, parent_hash)

        # Compute transactions root
        transactions_root = self._compute_transactions_root(transactions)

        # Use provided state root or compute from consensus state
        if not state_root:
            state_root = await self._compute_state_root(transactions_root)

        # Votes to include: checked against this chain (qrdx/validator/ffg.py) — valid for it and
        # not already carried by it, so a vote that rode an orphaned block is included again.
        # At most what a block may carry (qrdx/block_limits.py), whatever this node's config says.
        from ..constants import MAX_ATTESTATIONS_PER_BLOCK

        max_votes = min(
            self.config.attestation.max_attestations_per_block, MAX_ATTESTATIONS_PER_BLOCK
        )
        if self.database is not None:
            from .ffg import INCLUSION_EPOCHS, votes_to_include

            attestations = await votes_to_include(
                self.database,
                await self.attestation_pool.votes(max(1, epoch - INCLUSION_EPOCHS)),
                epoch,
                max_votes,
                parent_carries[0] if parent_carries else (),
            )
        else:
            attestations = await self.attestation_pool.select_attestations_for_inclusion(
                slot,
                max_votes,
                self.config.attestation.max_inclusion_distance,
            )

        # DOUBLE_SIGN evidence to include: pending proofs ride the block so every node records
        # identical slashing_events (the determinism the finalized-epoch slash needs) — each
        # until this chain carries a proof against its offender. Nothing marks a proof
        # processed, so every block used to carry every proof ever recorded (the oldest 16,
        # starving any later one).
        slashing_evidence = []
        try:
            if self.database is not None:
                slashing_evidence = await self._evidence_to_carry(parent_carries)
        except Exception as e:
            logger.debug("slashing-evidence inclusion skipped: %s", e)

        # Create unsigned block
        block = PoSBlock(
            number=slot,  # In PoS, block number often equals slot
            parent_hash=parent_hash,
            state_root=state_root,
            transactions_root=transactions_root,
            timestamp=int(timestamp) if timestamp is not None else int(time.time()),
            proposer_address=self.wallet.address,
            proposer_public_key=self.wallet.public_key,
            proposer_signature=b"",  # Will be set below
            slot=slot,
            epoch=epoch,
            randao_reveal=randao_reveal,
            attestations=attestations,
            transactions=transactions,
            slashing_evidence=slashing_evidence,
            # (at most 64 characters: a block's content has a structure budget — block_verification)
            graffiti=str(self.config.graffiti or "")[:64],
        )

        # The base fees, then the body, then the header's signature (which commits to both).
        from ..fee_market import floors

        block.base_fee, block.exchange_base_fee = base_fees or floors()
        block.commit_body(exchange_section, evm_section)
        # Recorded (durably) before it is signed: a crash in between loses this slot, never
        # the record of having signed it.
        if self.slashing_protection and not await self.slashing_protection.record_block(
            self.wallet.address, slot, block.signing_root
        ):
            raise AlreadyProposedError(slot)
        block.proposer_signature = self._sign_message(block.signing_root)

        # Check for double-signing (should not happen with protection)
        await self.slashing_executor.check_double_sign(
            self.wallet.address,
            slot,
            block.hash,
            block.proposer_signature,
        )

        if self.database is None:
            await self.attestation_pool.mark_included(attestations, slot)

        logger.info(
            f"Block proposed: slot={slot}, hash={block.hash[:16]}..., "
            f"txs={len(transactions)}, attestations={len(attestations)}"
        )

        return block

    def _sign_message(self, message: bytes) -> bytes:
        """Sign a message with the validator's PQ key."""
        return self.wallet.sign(message)

    def _compute_transactions_root(self, transactions: List[Any]) -> str:
        """Compute Merkle root of transactions."""
        if not transactions:
            return "0" * 64

        # Simple hash of all transaction hashes
        tx_hashes = []
        for tx in transactions:
            if hasattr(tx, "hash"):
                tx_hashes.append(tx.hash())
            else:
                tx_hashes.append(hashlib.sha256(str(tx).encode()).hexdigest())

        combined = "".join(sorted(tx_hashes))
        return hashlib.sha256(combined.encode()).hexdigest()

    async def _compute_state_root(self, transactions_root: str) -> str:
        """
        Compute a deterministic state root for block proposal.

        Combines:
          1. UTXO set hash from the database
          2. Exchange engine state root (pools, order books, oracles, perps)
          3. Transactions root of the proposed block
        """
        hasher = hashlib.sha256()

        # 1. UTXO state hash from database
        utxo_hash = "0" * 64
        try:
            if self.database is not None:
                utxo_hash = await self.database.get_unspent_outputs_hash()
        except Exception as e:
            logger.debug(f"Could not get UTXO hash for state root: {e}")

        hasher.update(utxo_hash.encode())

        # 2. Exchange engine state root
        exchange_root = "0" * 64
        try:
            from ..exchange.state_manager import ExchangeStateManager

            mgr = ExchangeStateManager.get_instance()
            if mgr is not None:
                exchange_root = mgr.compute_state_root()
        except Exception as e:
            logger.debug(f"Could not get exchange state root: {e}")

        hasher.update(exchange_root.encode())

        # 3. Transactions root
        hasher.update(transactions_root.encode())

        return hasher.hexdigest()

    async def _execute_contract_transactions(
        self,
        transactions: List[Any],
        parent_hash: str,
    ) -> None:
        """
        Execute contract transactions with full state synchronization.

        This MUST be called before creating a block to ensure:
        1. Balances are synced from native to EVM state
        2. gas_used is set on each contract transaction
        3. Contract state is computed correctly
        4. Block validation will pass

        Args:
            transactions: List of transactions to execute
            parent_hash: Parent block hash for state lookup
        """
        try:
            from eth_utils import decode_hex, encode_hex, to_canonical_address

            from qrdx.contracts import QRDXEVMExecutor
            from qrdx.contracts.state import ContractStateManager
            from qrdx.contracts.state_sync import ExecutionContext, StateSyncManager

            # Identify contract transactions
            contract_txs = []
            for tx in transactions:
                is_contract = (
                    hasattr(tx, "is_contract_transaction")
                    and tx.is_contract_transaction()
                    or hasattr(tx, "data")
                    and tx.data
                    and len(tx.data) > 0
                )
                if is_contract:
                    contract_txs.append(tx)

            if not contract_txs:
                return  # No contracts to execute

            # Initialize contract state manager with database
            db = self.database if hasattr(self, "database") else None
            if not db:
                logger.error("No database available for contract state - cannot execute contracts")
                # Remove all contract transactions if no database
                for tx in contract_txs:
                    transactions.remove(tx)
                return

            # Load state from parent block
            state_manager = ContractStateManager(db)

            # ContractStateManager reads the persisted (parent) state from the database itself.

            evm = QRDXEVMExecutor(state_manager)

            # Create state sync manager
            sync_manager = StateSyncManager(db, state_manager)
            await sync_manager.ensure_tables_exist()

            # Get current block info for determinism
            current_block = await db.get_last_block()
            block_height = current_block.block_height + 1  # Next block
            block_hash = parent_hash  # Use parent hash as reference
            block_timestamp = int(time.time())  # This will be overwritten by actual block timestamp

            logger.info(
                f"Pre-executing {len(contract_txs)} contract transactions for block proposal at height {block_height}"
            )

            # Execute each contract transaction with state sync
            for tx in contract_txs:
                try:
                    # Get sender address
                    sender_addr = getattr(tx, "sender", getattr(tx, "address", None))
                    sender: Any
                    if isinstance(sender_addr, str):
                        sender = to_canonical_address(sender_addr)
                        sender_hex = sender_addr
                    else:
                        sender = sender_addr
                        sender_hex = encode_hex(sender)

                    # Get recipient (None for contract creation)
                    to = None
                    if hasattr(tx, "recipient") and tx.recipient:
                        to = to_canonical_address(tx.recipient)

                    # Parse transaction data
                    data = b""
                    if hasattr(tx, "data") and tx.data:
                        if isinstance(tx.data, bytes):
                            data = tx.data
                        elif isinstance(tx.data, str):
                            data = decode_hex(tx.data)

                    # Get gas parameters
                    gas_limit = getattr(tx, "gas_limit", getattr(tx, "gas", 1_000_000))
                    gas_price = getattr(tx, "gas_price", 1_000_000_000)
                    value = getattr(tx, "value", 0)

                    # Generate transaction hash for audit trail
                    tx_hash = getattr(
                        tx, "tx_hash", getattr(tx, "hash", encode_hex(os.urandom(32)))
                    )

                    # Create execution context for this transaction
                    context = ExecutionContext(
                        block_height=block_height,
                        block_hash=block_hash,
                        block_timestamp=block_timestamp,
                        db=db,
                        evm_state=state_manager,
                        sync_manager=sync_manager,
                    )

                    # Prepare execution (sync balance from native to EVM)
                    await context.prepare_execution(sender_hex)

                    # Execute contract
                    try:
                        result = evm.execute(
                            sender=sender,
                            to=to,
                            value=value,
                            data=data,
                            gas=gas_limit,
                            gas_price=gas_price,
                        )

                        # Finalize execution (commit or revert)
                        await context.finalize_execution(
                            sender=sender_hex,
                            tx_hash=tx_hash,
                            success=result.success,
                            gas_used=result.gas_used,
                            gas_price=gas_price,
                            value=value,
                        )

                        if not result.success:
                            logger.warning(
                                f"Contract execution failed during proposal: {result.error}"
                            )
                            # Don't include failed contracts in the block
                            transactions.remove(tx)
                            continue

                        # CRITICAL: Set gas_used on transaction
                        tx.gas_used = result.gas_used

                        # Set contract address if deployment
                        if result.created_address and hasattr(tx, "contract_address"):
                            tx.contract_address = encode_hex(result.created_address)

                        logger.debug(
                            f"Contract executed with state sync: gas_used={result.gas_used}"
                        )

                    except Exception:
                        # Ensure rollback on exception
                        await context.finalize_execution(
                            sender=sender_hex,
                            tx_hash=tx_hash,
                            success=False,
                            gas_used=0,
                            gas_price=0,
                            value=0,
                        )
                        raise

                except Exception as e:
                    logger.error(f"Failed to execute contract transaction: {e}", exc_info=True)
                    # Remove failed transaction from block
                    transactions.remove(tx)

            # Create state checkpoint after all executions
            if contract_txs:
                combined_state_root = await sync_manager.create_state_checkpoint(
                    block_height=block_height, block_hash=block_hash
                )
                logger.info(
                    f"Created state checkpoint for block {block_height}: {combined_state_root[:16]}..."
                )

            logger.info(
                f"Successfully pre-executed {len(contract_txs)} contract transactions with state sync"
            )

        except ImportError as e:
            logger.warning(f"Contract execution not available: {e}")
            # Remove all contract transactions if EVM not available
            for tx in transactions[:]:
                if hasattr(tx, "is_contract_transaction") and tx.is_contract_transaction():
                    transactions.remove(tx)
        except Exception as e:
            logger.error(f"Error in contract pre-execution: {e}", exc_info=True)
            # Remove contract transactions on error
            for tx in transactions[:]:
                if hasattr(tx, "is_contract_transaction") and tx.is_contract_transaction():
                    transactions.remove(tx)

    # =========================================================================
    # ATTESTATION
    # =========================================================================

    async def create_attestation(
        self,
        slot: int,
        block_hash: str,
        source_epoch: Optional[int] = None,
        target_epoch: Optional[int] = None,
        source_root: str = "",
        target_root: str = "",
    ) -> Optional[Attestation]:
        """
        Create an attestation for a block.

        Args:
            slot: Slot number
            block_hash: Hash of block to attest to
            source_epoch: Source checkpoint (uses current if not provided)
            target_epoch: Target checkpoint (uses current if not provided)
            source_root, target_root: the checkpoints' block hashes (the FFG vote — see
                qrdx/validator/ffg.py; the caller checks its signing record first)

        Returns:
            Created attestation or None
        """
        if not self._validator or not self._validator.can_attest:
            return None

        # Enforce minimum stake requirement (Ethereum-grade security)
        current_stake = await self.stake_manager.get_effective_stake(self.wallet.address)
        min_required = self.config.staking.min_validator_stake
        if current_stake < min_required:
            logger.error(
                f"Insufficient stake for attestation: {current_stake} < {min_required} QRDX"
            )
            return None

        slots_per_epoch = POS_CONSTANTS["SLOTS_PER_EPOCH"]
        epoch = slot // slots_per_epoch

        source = source_epoch if source_epoch is not None else max(0, epoch - 1)
        target = target_epoch if target_epoch is not None else epoch

        # Create attestation
        attestation = Attestation(
            slot=slot,
            epoch=epoch,
            block_hash=block_hash,
            validator_address=self.wallet.address,
            validator_index=self._validator.index or 0,
            signature=b"",  # Will be set below
            source_epoch=source,
            target_epoch=target,
            source_root=source_root,
            target_root=target_root,
        )

        # Recorded (durably) before it is signed. The record compares the whole signed
        # attestation, slot and head included: re-signing the same checkpoints at another
        # slot is a double vote to every importer (slashing_block.attestation_equivocation).
        if self.slashing_protection and not await self.slashing_protection.record_vote(
            self.wallet.address, source, target, attestation.signing_root
        ):
            raise AlreadyAttestedError(slot)
        attestation.signature = self._sign_message(attestation.signing_root)

        # Check for surround votes
        await self.slashing_executor.check_surround_vote(
            self.wallet.address,
            source,
            target,
            attestation.signature,
        )

        logger.debug(f"Attestation created: slot={slot}, block={block_hash[:16]}...")

        return attestation

    async def submit_attestation(self, attestation: Attestation) -> bool:
        """
        Submit an attestation to the pool.

        Args:
            attestation: Attestation to submit

        Returns:
            True if accepted
        """
        # Add to local pool
        accepted = await self.attestation_pool.add_attestation(
            attestation,
            verify_signature=False,  # We just created it
        )

        if accepted:
            # Broadcast to network via gossip callback
            if hasattr(self, "_attestation_broadcast_fn") and self._attestation_broadcast_fn:
                try:
                    await self._attestation_broadcast_fn(attestation)
                except Exception as e:
                    logger.warning(f"Attestation broadcast failed: {e}")
            else:
                logger.warning(
                    "No attestation broadcast function bound — attestation "
                    "stays local.  Bind via set_attestation_broadcast_fn()."
                )

        return accepted

    # =========================================================================
    # BLOCK VALIDATION
    # =========================================================================

    async def validate_block(self, block: PoSBlock) -> Tuple[bool, str]:
        """
        Validate a proposed block.

        Args:
            block: Block to validate

        Returns:
            Tuple of (is_valid, error_message)
        """
        # Check proposer is valid for this slot
        validators = self._validator_set.validators if self._validator_set else []

        if validators:
            # Judged under the rules of the block's own height.
            randao_active = await self._randao_active(getattr(block, "number", None))
            mix = await self._selection_mix(getattr(block, "slot", None), randao_active)
            from .randao import RANDAO_PROPOSER_ELIGIBLE_K

            if randao_active:
                # Accept any of the slot's eligible top-K (primary or a backup).
                eligible = {
                    v.address
                    for v in self.selector.proposer_ranking(
                        block.slot, validators, mix, RANDAO_PROPOSER_ELIGIBLE_K
                    )
                }
                if eligible and block.proposer_address not in eligible:
                    return (
                        False,
                        f"Invalid proposer: {block.proposer_address} not in slot's eligible set",
                    )
            else:
                expected_proposer = self.selector.select_proposer(block.slot, validators, mix)
                if expected_proposer and expected_proposer.address != block.proposer_address:
                    return False, f"Invalid proposer: expected {expected_proposer.address}"

        # Verify proposer signature
        from ..crypto.pq import PQPublicKey, PQSignature, verify as pq_verify

        try:
            pk = PQPublicKey.from_bytes(block.proposer_public_key)
            sig = PQSignature.from_bytes(block.proposer_signature)

            if not pq_verify(pk, block.signing_root, sig):
                return False, "Invalid proposer signature"
        except Exception as e:
            return False, f"Signature verification failed: {e}"

        # Check for double-signing
        evidence = await self.slashing_executor.check_double_sign(
            block.proposer_address,
            block.slot,
            block.hash,
            block.proposer_signature,
        )

        if evidence:
            return False, "Double-signing detected"

        # Validate attestations
        for attestation in block.attestations:
            validator_pk = self._get_validator_public_key(attestation.validator_address)
            if validator_pk and not attestation.verify(validator_pk):
                return False, f"Invalid attestation from {attestation.validator_address}"

        return True, ""

    async def _evidence_to_carry(self, parent_carries: Optional[Tuple[Any, Any]]) -> List[Any]:
        """The slashing proofs a new block carries: those against offenders this chain (below
        the new block, and its parent when not stored yet) carries no proof against, at most
        MAX_SLASHING_EVIDENCE_PER_BLOCK. A proof on an orphaned block is carried again."""
        from .. import chain_index
        from ..block_limits import MAX_SLASHING_EVIDENCE_PER_BLOCK
        from .slashing_block import verified_offender

        carried = list(parent_carries[1]) if parent_carries else []
        convicted = {str(o).lower() for o in map(verified_offender, carried) if o}
        below = int(await self.database.get_next_block_id())
        out: List[Any] = []
        for proof in await self.database.get_pending_slashing_evidence(limit=1 << 20):
            if len(out) >= MAX_SLASHING_EVIDENCE_PER_BLOCK:
                break  # the rest: later
            offender = verified_offender(proof)
            if not offender or proof in carried or offender.lower() in convicted:
                continue
            if await chain_index.slashed_before(self.database, offender, below):
                continue
            convicted.add(offender.lower())
            out.append(proof)
        return out

    def _get_validator_public_key(self, address: str) -> Optional[bytes]:
        """Get validator's public key by address."""
        if self._validator_set:
            validator = self._validator_set.get_validator_by_address(address)
            if validator:
                return validator.public_key
        return None

    # =========================================================================
    # FINALITY
    # =========================================================================

    async def check_finality(
        self,
        slot: int,
        block_hash: str,
    ) -> bool:
        """
        Check if a block has achieved finality.

        Finality requires 2/3+ of stake to have attested.

        Args:
            slot: Slot number
            block_hash: Block hash

        Returns:
            True if block is finalized
        """
        validators = self._validator_set.validators if self._validator_set else []

        threshold = POS_CONSTANTS["ATTESTATION_THRESHOLD"]

        return await self.attestation_pool.has_supermajority(
            slot,
            block_hash,
            validators,
            threshold,
        )

    # =========================================================================
    # DUTY LOOPS
    # =========================================================================

    async def _duties_loop(self):
        """Main loop for block proposal duties."""
        slot_duration = POS_CONSTANTS["SLOT_DURATION"]

        while self._running:
            try:
                # Calculate current slot
                # In production, this would use genesis time
                current_time = time.time()
                self._current_slot = int(current_time // slot_duration)
                self._current_epoch = self._current_slot // POS_CONSTANTS["SLOTS_PER_EPOCH"]

                # Check if we should propose
                # (Block proposal logic would be triggered here)

                # Sleep until next slot
                next_slot_time = (self._current_slot + 1) * slot_duration
                sleep_time = max(0.1, next_slot_time - time.time())
                await asyncio.sleep(sleep_time)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in duties loop: {e}")
                await asyncio.sleep(1)

    async def _attestation_loop(self):
        """Loop for attestation duties."""
        slot_duration = POS_CONSTANTS["SLOT_DURATION"]
        attestation_delay = self.config.attestation.aggregation_delay

        while self._running:
            try:
                # Wait for attestation timing within slot
                await asyncio.sleep(attestation_delay)

                # Attestation logic would be triggered here
                # when we receive a block to attest to

                # Sleep until next slot
                await asyncio.sleep(max(0.0, slot_duration - attestation_delay))

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in attestation loop: {e}")
                await asyncio.sleep(1)

    # =========================================================================
    # STATUS & INFO
    # =========================================================================

    async def get_status(self) -> dict:
        """Get validator status information."""
        stake = await self.stake_manager.get_effective_stake(self.wallet.address)

        return {
            "address": self.wallet.address,
            "public_key": self.wallet.public_key_hex,
            "stake": str(stake),
            "status": self._validator.status.value if self._validator else "unknown",
            "is_active": self._validator.is_active if self._validator else False,
            "current_slot": self._current_slot,
            "current_epoch": self._current_epoch,
            "running": self._running,
            "config": {
                "min_stake": str(self.config.staking.min_validator_stake),
                "graffiti": self.config.graffiti,
            },
        }

    async def get_duties(self, epoch: Optional[int] = None) -> dict:
        """
        Get validator duties for an epoch.

        Args:
            epoch: Epoch to get duties for (current if not specified)

        Returns:
            Dictionary of duties
        """
        epoch = epoch or self._current_epoch
        slots_per_epoch = POS_CONSTANTS["SLOTS_PER_EPOCH"]

        validators = (
            self._validator_set.validators
            if self._validator_set
            else [self._validator] if self._validator else []
        )

        # Get proposal duties
        proposal_duties = self.selector.get_proposer_duties(
            epoch,
            slots_per_epoch,
            validators,
            self._randao_mix,
        )

        my_proposals = [
            slot for slot, v in proposal_duties if v and v.address == self.wallet.address
        ]

        # Get committee duties
        committee_duties = self.selector.get_committee_duties(
            epoch,
            slots_per_epoch,
            validators,
            len(validators),  # Committee size = all validators for now
            self._randao_mix,
        )

        my_attestations = [
            slot
            for slot, committee in committee_duties
            if any(v.address == self.wallet.address for v in committee)
        ]

        return {
            "epoch": epoch,
            "proposal_slots": my_proposals,
            "attestation_slots": my_attestations,
        }
