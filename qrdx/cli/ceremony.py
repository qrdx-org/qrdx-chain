"""
The genesis ceremony of a network several operators start (docs/GENESIS_CEREMONY.md).

    # coordinator: a ceremony file to fill in (genesis time, allocations, parameters)
    python -m qrdx.cli.ceremony init ceremony.json --network qrdx-mainnet --chain-id 762 \\
        --genesis-time 2027-03-01T16:00:00Z
    # each operator: a submission signed with its validator keystore
    python -m qrdx.cli.ceremony submit validator.json --network qrdx-mainnet --chain-id 762 \\
        --stake 100000 --operator "Example Labs" --out alice.json
    # coordinator: list the submissions in ceremony.json, check, then build
    python -m qrdx.cli.ceremony check ceremony.json
    python -m qrdx.cli.ceremony build ceremony.json --out genesis_config.json
    # every operator: rebuild from the same inputs and compare
    python -m qrdx.cli.ceremony verify ceremony.json genesis_config.json --address 0xPQ…
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click

from .. import genesis_ceremony as gc


def _fail(e: Exception) -> click.ClickException:
    return click.ClickException(str(e))


def _when(text: str) -> int:
    """A genesis time: Unix seconds, or an ISO-8601 UTC time."""
    if text.isdigit():
        return int(text)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise click.BadParameter(f"{text!r}: Unix seconds or an ISO-8601 time") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


@click.group()
def cli():
    """The genesis ceremony: signed validator submissions, a reproducible genesis."""


@cli.command("init")
@click.argument("out", type=click.Path(dir_okay=False))
@click.option("--network", required=True)
@click.option("--chain-id", required=True, type=int)
@click.option("--genesis-time", required=True, help="Unix seconds or ISO-8601 (UTC)")
def init_cmd(out: str, network: str, chain_id: int, genesis_time: str):
    """Write a ceremony file to fill in."""
    if os.path.exists(out):
        raise click.ClickException(f"{out} exists")
    Path(out).write_text(
        json.dumps(gc.example_ceremony(network, chain_id, _when(genesis_time)), indent=2) + "\n"
    )
    click.echo(f"wrote {out}: add allocations, parameters and the submissions' file names")


@cli.command("submit")
@click.argument("keystore", type=click.Path(exists=True, dir_okay=False))
@click.option("--network", required=True)
@click.option("--chain-id", required=True, type=int)
@click.option("--stake", required=True, help="QRDX staked at genesis")
@click.option("--withdrawal-address", default=None, help="Where stake withdraws to [the validator]")
@click.option("--operator", default="", help="Who runs it (a name, signed with the rest)")
@click.option("--out", required=True, type=click.Path(dir_okay=False))
def submit_cmd(keystore, network, chain_id, stake, withdrawal_address, operator, out):
    """Sign this validator's submission with KEYSTORE (its encrypted validator keystore)."""
    from ..validator.keystore import ValidatorKeyError, load_validator_wallet
    from .wallet import get_password

    password = os.environ.get("QRDX_VALIDATOR_PASSWORD") or get_password(
        prompt="Validator keystore password: "
    )
    try:
        wallet = load_validator_wallet(keystore, password, allow_plaintext=False)
        sub = gc.submission(wallet, network, chain_id, stake, withdrawal_address, operator)
    except (ValidatorKeyError, gc.CeremonyError, ValueError) as e:
        raise _fail(e) from None
    Path(out).write_text(json.dumps(sub, indent=2) + "\n")
    click.echo(f"wrote {out}: validator {sub['address']}, stake {sub['stake']} on {network}")
    click.echo("send it to the coordinator; keep the keystore and its password offline")


def _built(ceremony_file: str):
    try:
        ceremony, subs = gc.load_ceremony(ceremony_file)
        creator, state, block = gc.build(ceremony, subs)
    except gc.CeremonyError as e:
        raise _fail(e) from None
    return ceremony, subs, creator, state, block


def _report(ceremony, subs, state, block) -> None:
    click.echo(f"network      : {state.network_name} (chain id {state.chain_id})")
    click.echo(
        f"genesis time : {state.genesis_time} "
        f"({datetime.fromtimestamp(state.genesis_time, tz=timezone.utc).isoformat()})"
    )
    click.echo(f"validators   : {len(state.validators)}")
    for v in state.validators:
        click.echo(f"  {v['address']}  stake {v['stake']}")
    for kind, amount in gc.allocation_report(None, state).items():
        click.echo(f"{kind:13}: {amount}")
    click.echo(f"genesis hash : {block.block_hash}")
    click.echo(f"transcript   : {gc.transcript_hash(ceremony, subs)}")


@cli.command("check")
@click.argument("ceremony_file", type=click.Path(exists=True, dir_okay=False))
def check_cmd(ceremony_file: str):
    """Check every submission and build the genesis in memory (writes nothing)."""
    ceremony, subs, _creator, state, block = _built(ceremony_file)
    _report(ceremony, subs, state, block)


@cli.command("build")
@click.argument("ceremony_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--out", required=True, type=click.Path(dir_okay=False))
@click.option("--allow-past", is_flag=True, help="Allow a genesis time already past (rehearsals)")
def build_cmd(ceremony_file: str, out: str, allow_past: bool):
    """Build the genesis file every node of the network starts from."""
    ceremony, subs, creator, state, block = _built(ceremony_file)
    if state.genesis_time <= int(time.time()) and not allow_past:
        raise click.ClickException(
            "the genesis time has passed: the first slot must be ahead, for every operator to "
            "verify and start before it"
        )
    if os.path.exists(out):
        raise click.ClickException(f"{out} exists")
    gc.write(creator, state, block, out)
    _report(ceremony, subs, state, block)
    click.echo(f"wrote {out}")
    click.echo(
        "publish it with the ceremony file and the submissions; every operator runs "
        "`python -m qrdx.cli.ceremony verify` before starting"
    )
    click.echo(
        f'release pin (qrdx/chain_spec.py PINNED_NETWORKS): "{state.network_name}": '
        f'"{block.block_hash}"'
    )


@cli.command("verify")
@click.argument("ceremony_file", type=click.Path(exists=True, dir_okay=False))
@click.argument("genesis_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--address", default=None, help="Your validator's address: must be in it")
def verify_cmd(ceremony_file: str, genesis_file: str, address: Optional[str]):
    """Rebuild the genesis from the ceremony and compare it with GENESIS_FILE."""
    try:
        ceremony, subs = gc.load_ceremony(ceremony_file)
        facts = gc.verify(ceremony, subs, genesis_file, address)
    except gc.CeremonyError as e:
        raise _fail(e) from None
    for k, v in facts.items():
        click.echo(f"{k:13}: {v}")
    click.echo("verified: this genesis is the ceremony's")


if __name__ == "__main__":
    cli()
