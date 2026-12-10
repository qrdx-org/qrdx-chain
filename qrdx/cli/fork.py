"""
Schedule a protocol upgrade on a running network without a new genesis (docs/PROTOCOL_UPGRADES.md
§8): append a fork to the chain spec in its genesis file.

    python -m qrdx.cli.fork show    /app/data/genesis_config.json [--node http://127.0.0.1:3007]
    python -m qrdx.cli.fork schedule /app/data/genesis_config.json --name books-gov3d \\
        --height auto --node http://127.0.0.1:3007 \\
        --feature perp_market_liquidity --param GOV_VOTING_PERIOD_BLOCKS=1036800

What genesis commits to excludes the fork schedule, so the genesis block, its hash and every
block since stay valid. A fork changes nothing until validators approve it on chain:

1. schedule it here, in every node's genesis file (the same definition everywhere), and restart
   the nodes on a release that knows its features;
2. a validator proposes it (``qrdx-wallet gov propose-fork validator.json <name>``) and the
   validators vote; it passes at 2/3 of stake;
3. after the timelock (GOV_TIMELOCK_BLOCKS), anyone executes it
   (``qrdx-wallet gov execute any.json <id>``), at least GOV_FORK_APPROVAL_LEAD_BLOCKS before
   the fork's height — otherwise it stays dormant on every node.

``--height auto`` asks the node for its tip and schedules the fork far enough ahead for the
timelock and the approval lead, plus ``--margin`` blocks for the vote and the upgrade.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

import click

from .. import chain_spec as cs


def _load(path: str) -> Tuple[Dict[str, Any], cs.ChainSpec]:
    try:
        return cs.load_genesis_file(path)
    except cs.ChainSpecError as e:
        raise click.ClickException(str(e)) from None


def _node_spec(node: str) -> Dict[str, Any]:
    """The node's /chain_spec report (its tip, its spec hash, its forks' approval)."""
    import httpx

    try:
        r = httpx.get(node.rstrip("/") + "/chain_spec", timeout=20.0)
        r.raise_for_status()
        return r.json()
    except Exception as e:  # noqa: BLE001
        raise click.ClickException(f"cannot read {node}/chain_spec: {e}") from None


def _token_on(node: str, token: str) -> Optional[Dict[str, Any]]:
    """The token at ``token`` on ``node`` (exchange_getToken), None if it has none."""
    import httpx

    try:
        r = httpx.post(
            node.rstrip("/") + "/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "exchange_getToken", "params": [token]},
            timeout=20.0,
        )
        r.raise_for_status()
        return r.json().get("result")
    except Exception:  # noqa: BLE001 — a hint, not a check
        return None


def _parse_param(text: str) -> Tuple[str, Any]:
    name, sep, raw = text.partition("=")
    name = name.strip()
    if not sep or name not in cs.PARAMS:
        raise click.BadParameter(f"{text!r}: give NAME=VALUE with a chain-spec parameter name")
    if not cs.PARAMS[name].height_aware:
        raise click.BadParameter(
            f"{name} cannot change at a fork: its consumers read it as fixed at genesis"
        )
    try:
        return name, cs._PARSERS[cs.PARAMS[name].kind](raw.strip())
    except ValueError as e:
        raise click.BadParameter(f"{name}: {e}") from None


def scheduled_spec(
    data: Dict[str, Any], fork: Dict[str, Any]
) -> Tuple[Dict[str, Any], cs.ChainSpec]:
    """The genesis file's content with ``fork`` appended to its chain spec, validated as every
    node will validate it at start. Raises ChainSpecError."""
    old = cs.ChainSpec.from_dict(data["chain_spec"])
    raw = dict(data["chain_spec"])
    raw["forks"] = list(raw.get("forks", [])) + [fork]
    new = cs.ChainSpec.from_dict(raw)
    if new.genesis_hash() != old.genesis_hash():  # (forks are outside it: a guard, not a case)
        raise cs.ChainSpecError("the fork would change what genesis commits to")
    # The file as it was, but for the fork (as the spec normalizes it) at the end of the list.
    raw["forks"] = list(data["chain_spec"].get("forks", [])) + [new.forks[-1]]
    out = dict(data)
    out["chain_spec"] = raw
    return out, new


def auto_height(spec: cs.ChainSpec, head: int, margin: int) -> int:
    """The lowest height a fork proposed now can be approved in time for: the tip, the
    timelock, the approval lead, and ``margin`` blocks for the vote and the upgrade."""
    timelock = int(cs.param_in_force("GOV_TIMELOCK_BLOCKS", head + 1, spec))
    lead = int(spec.params["GOV_FORK_APPROVAL_LEAD_BLOCKS"])
    return head + timelock + lead + margin


@click.group()
def cli():
    """Schedule protocol upgrades (forks) in a network's genesis file."""


@cli.command("show")
@click.argument("genesis_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--node", default=None, help="A node of the network (its tip and approvals)")
def show_cmd(genesis_file: str, node: Optional[str]):
    """The forks GENESIS_FILE schedules, and, with --node, where each stands."""
    _data, spec = _load(genesis_file)
    click.echo(f"{spec.network} (chain id {spec.chain_id}), spec {spec.genesis_hash()[:16]}…")
    if not spec.forks:
        click.echo("no forks scheduled")
    report = _node_spec(node) if node else None
    status = {f["name"]: f for f in (report or {}).get("forks", [])}
    for f in spec.forks:
        line = f"  {f['name']} at {f['height']}: features {f['features'] or '—'}"
        if f.get("params"):
            line += f", params {json.dumps(f['params'], sort_keys=True)}"
        click.echo(line)
        if f["name"] in status:
            s = status[f["name"]]
            click.echo(f"      {s.get('status')}; approve by block {s.get('approve_by')}")
    if report is not None:
        click.echo(f"node tip: {report.get('head')}")


@cli.command("schedule")
@click.argument("genesis_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--name", required=True, help="The fork's name (lowercase, -, _)")
@click.option("--height", required=True, help="Activation height, or 'auto' (needs --node)")
@click.option("--feature", "features", multiple=True, help="A rule it switches on (repeat)")
@click.option("--param", "params", multiple=True, help="NAME=VALUE it changes (repeat)")
@click.option("--node", default=None, help="A node of this network: checks the tip")
@click.option(
    "--margin",
    default=345_600,
    show_default=True,
    type=int,
    help="With --height auto: blocks beyond the timelock and lead (the vote, the upgrade)",
)
@click.option("--yes", "-y", is_flag=True, help="Do not ask for confirmation")
def schedule_cmd(
    genesis_file: str,
    name: str,
    height: str,
    features: List[str],
    params: List[str],
    node: Optional[str],
    margin: int,
    yes: bool,
):
    """Append a fork to GENESIS_FILE's chain spec (a backup of the file is kept beside it)."""
    data, spec = _load(genesis_file)
    report = _node_spec(node) if node else None
    head = None
    if report is not None:
        if report.get("spec_hash") != spec.genesis_hash():
            raise click.ClickException(
                f"{node} runs another chain spec ({report.get('spec_hash')}); "
                f"this file's is {spec.genesis_hash()}"
            )
        head = int(report["head"])
    if height == "auto":
        if head is None:
            raise click.UsageError("--height auto needs --node (the network's tip)")
        at = auto_height(spec, head, margin)
    else:
        try:
            at = int(height)
        except ValueError:
            raise click.BadParameter("--height is a block height or 'auto'") from None
    fork: Dict[str, Any] = {"name": name, "height": at, "features": sorted(set(features))}
    changes = dict(_parse_param(p) for p in params)
    if changes:
        fork["params"] = changes
    try:
        out, new = scheduled_spec(data, fork)
    except cs.ChainSpecError as e:
        raise click.ClickException(str(e)) from None
    if head is not None:
        if at <= head:
            raise click.ClickException(f"height {at} has passed (the tip is {head})")
        need = auto_height(spec, head, 0)
        if at < need:
            click.echo(
                f"warning: a proposal made now executes after the timelock, at block "
                f"{need - int(spec.params['GOV_FORK_APPROVAL_LEAD_BLOCKS'])} at the earliest; "
                f"the fork at {at} would stay dormant (use --height auto)",
                err=True,
            )
    settle = changes.get("PERP_COLLATERAL_TOKEN")
    if settle and node:
        # The switch waits at the fork's height until the token exists (it issues the token to
        # back the margin it re-denominates): say which it will be, or that it is not there yet.
        t = _token_on(node, settle)
        if t is None:
            click.echo(
                f"note: {node} holds no token at {settle} yet; perps switch to it at the end of "
                f"the first block from {at} in which it exists",
                err=True,
            )
        else:
            click.echo(f"perps switch to {t.get('symbol')} ({t.get('name')}) at {settle}")
    digest = cs.ChainSpec.fork_definition_hash(new.forks[-1])
    click.echo(json.dumps(new.forks[-1], indent=2, sort_keys=True))
    click.echo(f"definition hash: {digest}")
    if head is not None:
        click.echo(f"network tip: {head}; activation in {at - head} blocks")
    if not yes:
        click.confirm(f"Write it to {genesis_file}?", abort=True)
    backup = f"{genesis_file}.bak-{int(time.time())}"
    shutil.copy2(genesis_file, backup)
    tmp = f"{genesis_file}.tmp"
    with open(tmp, "w") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, genesis_file)
    click.echo(f"written (backup: {backup})")
    click.echo(
        "next: put this file on every node of the network and restart them on this release; "
        f"then a validator proposes it: qrdx-wallet gov propose-fork validator.json {name}"
    )


if __name__ == "__main__":
    cli()
