"""
A DNS seed's record: sign it, and check what a domain serves (docs/NETWORK.md, "DNS seeds").

    # the operator: a record listing nodes, signed with its key (an encrypted PQ keystore,
    # e.g. from scripts/validator/keystore.py create)
    python -m qrdx.cli.dns_seed sign seed-key.json --network qrdx-mainnet \\
        https://node1.example.org https://node2.example.org > record.txt
    # publish record.txt's "zone" line as the domain's TXT value, then check it as nodes will
    python -m qrdx.cli.dns_seed check seeds.example.org --network qrdx-mainnet --operator 0xPQ…

A node asks a domain only when its network lists it with the operator's address
(chain_spec.NETWORK_DNS_SEEDS, or QRDX_DNS_SEEDS=domain=0xPQ…,…), and uses a record only when
that key signed it for that network.
"""

from __future__ import annotations

import asyncio
import os
import sys

import click

from ..p2p import dns_seeds as ds


@click.group()
def cli():
    """Sign and check DNS seed records."""


@cli.command("sign")
@click.argument("keystore", type=click.Path(exists=True, dir_okay=False))
@click.argument("nodes", nargs=-1, required=True)
@click.option("--network", required=True, help="The network the record is for")
@click.option("--domain", default="", help="The seed's domain (for the pin line)")
def sign_cmd(keystore, nodes, network, domain):
    """Sign a record listing NODES (http(s):// URLs or @-schema addresses) with KEYSTORE."""
    from ..validator.keystore import ValidatorKeyError, load_validator_wallet
    from .wallet import get_password

    password = os.environ.get("QRDX_DNS_SEED_PASSWORD") or get_password(
        prompt="Seed key password: "
    )
    try:
        wallet = load_validator_wallet(keystore, password, allow_plaintext=False)
        record = ds.sign_record(wallet, list(nodes), network)
    except (ValidatorKeyError, ValueError) as e:
        raise click.ClickException(str(e)) from None
    click.echo(f"# {len(nodes)} node(s) for {network}, signed by {wallet.address}", err=True)
    click.echo(
        f"# pin (chain_spec.NETWORK_DNS_SEEDS[{network!r}]): "
        f"({(domain or 'your.domain')!r}, {wallet.address!r})",
        err=True,
    )
    click.echo(f"# {len(record)} bytes; the TXT value, as 255-byte strings:", err=True)
    click.echo(ds.zone_strings(record))


@cli.command("check")
@click.argument("domain")
@click.option("--network", required=True)
@click.option("--operator", required=True, help="The PQ address (0xPQ…) pinned for DOMAIN")
@click.option(
    "--record",
    type=click.File("r"),
    default=None,
    help="Check this TXT value (as `sign` prints it) instead of asking DNS",
)
def check_cmd(domain, network, operator, record):
    """Check DOMAIN's record as a node on NETWORK would."""
    disc = ds.DNSSeedDiscovery(
        seed_domains=[domain],
        trusted_operators=[ds.SeedOperator(domain=domain, address=operator)],
        network=network,
    )
    if record is not None:
        values = [ds.txt_value(record.read())]
    else:
        values = asyncio.run(disc._resolve_txt(domain))
        if not values:
            raise click.ClickException(f"{domain} has no TXT record (or DNS did not answer)")
    good = None
    for value in values:
        result = disc._parse_txt_record(domain, value)
        if result is not None and result.signature_valid:
            good = result
            break
    if good is None:
        click.echo(f"{domain}: no record signed by {operator} for {network}", err=True)
        sys.exit(1)
    click.echo(f"{domain}: signed by {operator} for {network}; {len(good.nodes)} node(s):")
    for n in good.nodes:
        click.echo(f"  {n}")


if __name__ == "__main__":
    cli()
