"""
docker/genesis-init.py names the USD token a new testnet's perps settle in by the wallet that
will deploy it (QRDX_PERP_COLLATERAL_ISSUER): the address of the token that wallet's first
exchange transaction deploys. Run as the container runs it, then the deploy itself: the token
it makes is the one the genesis named, and perps take it as collateral from the first block.
"""

import json
import os
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from qrdx.crypto.pq.dilithium import PQPrivateKey

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "docker" / "genesis-init.py"


def _run(tmp_path, **env_over):
    key = PQPrivateKey.generate()
    tmp_path.mkdir(parents=True, exist_ok=True)
    wallet = tmp_path / "validator.json"
    wallet.write_text(json.dumps({"address": key.address, "public_key": key.public_key.to_hex()}))
    db = tmp_path / "data" / "databases" / "qrdx.db"
    env = {
        k: v for k, v in os.environ.items() if not k.startswith("QRDX_")
    }
    env.update({
        "QRDX_DATABASE_PATH": str(db),
        "QRDX_CHAIN_ID": "7620",
        "QRDX_VALIDATOR_ENABLED": "true",
        "QRDX_VALIDATOR_WALLET": str(wallet),
        "QRDX_GENESIS_ALLOCATIONS": f"{key.address}:1000000",
        **env_over,
    })
    proc = subprocess.run([sys.executable, str(SCRIPT)], env=env, cwd=str(tmp_path),
                          capture_output=True, text=True, timeout=300)
    genesis = tmp_path / "data" / "genesis_config.json"
    spec = json.loads(genesis.read_text())["chain_spec"] if genesis.exists() else None
    return proc, spec


def test_the_issuers_first_deploy_is_the_token_perps_settle_in(tmp_path):
    issuer = PQPrivateKey.generate().address
    proc, spec = _run(tmp_path, QRDX_PERP_COLLATERAL_ISSUER=issuer)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    named = spec["params"]["PERP_COLLATERAL_TOKEN"]
    assert named.startswith("0x") and len(named) == 42
    assert "FIRST exchange transaction" in proc.stdout

    # The deploy, as the wallet sends it: its first exchange transaction, symbol tUSD.
    from qrdx import constants
    from qrdx.exchange.block_processor import apply_enforcement
    from qrdx.exchange.state_manager import ExchangeStateManager
    from qrdx.exchange.transactions import ExchangeOpType, ExchangeTransaction

    ExchangeStateManager.reset_instance()
    mgr = ExchangeStateManager.get_instance()
    try:
        apply_enforcement(mgr)
        mgr.begin_block(1, 1_700_000_000.0)
        mgr.set_available_balance(issuer, Decimal(1))
        r = mgr.process_transaction(ExchangeTransaction(
            op_type=ExchangeOpType.TOKEN_DEPLOY, sender=issuer, nonce=0,
            params={"name": "Testnet USD", "symbol": "tUSD", "decimals": 6,
                    "mint_authority": issuer},
            gas_limit=1_000_000, gas_price=constants.EXCHANGE_MIN_GAS_PRICE_WEI))
        assert r.success, r.error
        assert r.data["token_address"] == named
    finally:
        ExchangeStateManager.reset_instance()


def test_the_symbol_can_be_chosen(tmp_path):
    issuer = PQPrivateKey.generate().address
    _, a = _run(tmp_path / "a", QRDX_PERP_COLLATERAL_ISSUER=issuer)
    _, b = _run(tmp_path / "b", QRDX_PERP_COLLATERAL_ISSUER=issuer, QRDX_PERP_COLLATERAL_SYMBOL="USDT")
    assert a["params"]["PERP_COLLATERAL_TOKEN"] != b["params"]["PERP_COLLATERAL_TOKEN"]


@pytest.mark.parametrize("over,why", [
    ({"QRDX_PERP_COLLATERAL_ISSUER": "0xPQ" + "ab" * 32}, "checksummed"),
    ({"QRDX_PERP_COLLATERAL_ISSUER": "ISSUER", "QRDX_PERP_COLLATERAL_TOKEN": "0x" + "ab" * 20},
     "not both"),
    ({"QRDX_PERP_COLLATERAL_TOKEN": "QRDX"}, "not QRDX"),
])
def test_refused(tmp_path, over, why):
    if over.get("QRDX_PERP_COLLATERAL_ISSUER") == "ISSUER":
        over = {**over, "QRDX_PERP_COLLATERAL_ISSUER": PQPrivateKey.generate().address}
    proc, spec = _run(tmp_path, **over)
    assert proc.returncode != 0 and spec is None
    assert why in proc.stdout + proc.stderr
