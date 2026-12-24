"""
``python -m qrdx.cli.fork``: a running network gets an upgrade without a new genesis — a fork
appended to the chain spec in its genesis file, which genesis does not commit to.
"""

import json

import pytest
from click.testing import CliRunner

from qrdx import chain_spec as cs
from qrdx.cli import fork as tool


@pytest.fixture
def genesis(tmp_path):
    spec = cs.build_spec("qrdx-fork-tool", 4243, {}, features=[
        f for f in cs.GENESIS_DEFAULT_FEATURES if f != "perp_market_liquidity"])
    path = tmp_path / "genesis_config.json"
    path.write_text(json.dumps({"chain_spec": spec.to_dict(), "block": {"block_hash": "ab"}}))
    return path, spec


def _schedule(path, *args):
    return CliRunner().invoke(tool.cli, ["schedule", str(path), *args, "-y"])


def test_a_fork_is_appended_and_genesis_is_untouched(genesis):
    path, spec = genesis
    before = json.loads(path.read_text())
    r = _schedule(path, "--name", "books-gov3d", "--height", "5000000",
                  "--feature", "perp_market_liquidity", "--param", "GOV_VOTING_PERIOD_BLOCKS=1036800")
    assert r.exit_code == 0, r.output
    after = json.loads(path.read_text())
    assert after["block"] == before["block"]
    _data, new = cs.load_genesis_file(str(path))
    assert new.genesis_hash() == spec.genesis_hash()          # every block stays valid
    assert new.forks == [{"name": "books-gov3d", "height": 5_000_000,
                          "features": ["perp_market_liquidity"],
                          "params": {"GOV_VOTING_PERIOD_BLOCKS": 1_036_800}}]
    assert cs.ChainSpec.fork_definition_hash(new.forks[0]) in r.output
    assert list(path.parent.glob("genesis_config.json.bak-*"))


@pytest.mark.parametrize("args, why", [
    (["--height", "10", "--param", "GOV_APPROVAL_THRESHOLD_BPS=6000"], "cannot change at a fork"),
    (["--height", "10", "--feature", "no_such_rule"], "unknown"),
    (["--height", "10"], "must change something"),
    (["--height", "auto", "--feature", "randao_selection"], "needs --node"),
])
def test_a_fork_every_node_would_refuse_is_never_written(genesis, args, why):
    path, _spec = genesis
    before = path.read_text()
    r = _schedule(path, "--name", "f", *args)
    assert r.exit_code != 0 and why in r.output
    assert path.read_text() == before


def test_auto_leaves_room_for_the_timelock_and_the_approval_lead(genesis):
    _path, spec = genesis
    at = tool.auto_height(spec, 1_000, 500)
    assert at == 1_000 + spec.params["GOV_TIMELOCK_BLOCKS"] + spec.params[
        "GOV_FORK_APPROVAL_LEAD_BLOCKS"] + 500


def test_a_node_of_another_network_is_refused(genesis, monkeypatch):
    path, _spec = genesis
    monkeypatch.setattr(tool, "_node_spec", lambda node: {"spec_hash": "00" * 32, "head": 5})
    r = _schedule(path, "--name", "f", "--height", "auto", "--feature", "randao_selection",
                  "--node", "http://n")
    assert r.exit_code != 0 and "another chain spec" in r.output


def test_auto_schedules_ahead_of_the_networks_tip(genesis, monkeypatch):
    path, spec = genesis
    monkeypatch.setattr(tool, "_node_spec",
                        lambda node: {"spec_hash": spec.genesis_hash(), "head": 7_000})
    r = _schedule(path, "--name", "f", "--height", "auto", "--feature", "randao_selection",
                  "--node", "http://n", "--margin", "100")
    assert r.exit_code == 0, r.output
    _data, new = cs.load_genesis_file(str(path))
    assert new.forks[0]["height"] == tool.auto_height(spec, 7_000, 100)
