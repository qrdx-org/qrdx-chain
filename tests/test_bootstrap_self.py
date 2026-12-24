"""
A network's first node is its own bootstrap node: the docker stacks start it with
QRDX_BOOTSTRAP_NODE=self (its QRDX_SELF_URL), and https://test.qrdx.org is also the testnet's
seed. Alone, it re-bootstrapped every 30 s, logging "Attempting bootstrap from" its own URL and
"1/1 nodes successful" (the handshake skipped it, the count did not), so it looked to be
dialling itself. Now it never dials, counts or seeds the DHT with itself, however its URL is
spelled, and a block's broadcast says how many peers it went to.
"""
import asyncio
import logging

import pytest

from qrdx.endpoint import same_endpoint
from qrdx.node import discovery, peers as node_peers
from qrdx.node.nodes_manager import NodesManager

SELF = "https://test.qrdx.org"


@pytest.mark.parametrize("a,b,same", [
    ("https://test.qrdx.org", "https://test.qrdx.org/", True),
    ("https://TEST.qrdx.org:443", "https://test.qrdx.org", True),
    ("http://node1:3007", "http://node1:3007/", True),
    ("http://node1:3007", "http://node1:3008", False),
    ("https://test.qrdx.org", "http://test.qrdx.org", False),   # 443 and 80
    ("self", "self", False),                                     # not a URL
])
def test_same_endpoint(a, b, same):
    assert same_endpoint(a, b) is same


def test_the_node_itself_is_not_among_its_bootstrap_nodes(monkeypatch):
    monkeypatch.setattr(node_peers, "DENARO_SELF_URL", SELF)
    monkeypatch.setattr(node_peers, "BOOTSTRAP_NODES", [SELF + "/", "https://test.qrdx.org:443"])
    assert node_peers.is_own_url(SELF + "/")
    assert node_peers.other_bootstrap_nodes() == []
    monkeypatch.setattr(node_peers, "BOOTSTRAP_NODES", [SELF, "https://peer.example", "https://peer.example/"])
    assert node_peers.other_bootstrap_nodes() == ["https://peer.example"]
    monkeypatch.setattr(node_peers, "DENARO_SELF_URL", "")   # no URL of its own: nothing is it
    assert not node_peers.is_own_url(SELF)


async def test_a_first_node_bootstraps_from_no_one(monkeypatch, caplog):
    monkeypatch.setattr(node_peers, "DENARO_SELF_URL", SELF)
    monkeypatch.setattr(node_peers, "BOOTSTRAP_NODES", [SELF])
    dials = []

    async def handshake(url):
        dials.append(url)

    monkeypatch.setattr(node_peers, "do_handshake_with_peer", handshake)
    with caplog.at_level(logging.INFO):
        assert await discovery.bootstrap_from_all_nodes() == 0
    assert dials == []
    text = caplog.text
    assert "Attempting bootstrap" not in text and "1/1" not in text
    assert "waiting for peers to connect" in text


async def test_other_bootstrap_nodes_are_dialled(monkeypatch):
    monkeypatch.setattr(node_peers, "DENARO_SELF_URL", SELF)
    monkeypatch.setattr(node_peers, "BOOTSTRAP_NODES", [SELF, "https://peer.example"])
    monkeypatch.setattr(NodesManager, "peers", {})
    dials = []

    async def handshake(url):
        dials.append(url)

    async def no_sleep(_):
        return None

    monkeypatch.setattr(node_peers, "do_handshake_with_peer", handshake)
    monkeypatch.setattr(discovery.asyncio, "sleep", no_sleep)
    assert await discovery.bootstrap_from_all_nodes() == 1
    assert dials == ["https://peer.example"]


async def test_the_handshake_refuses_the_nodes_own_url_however_spelled(monkeypatch):
    monkeypatch.setattr(node_peers, "DENARO_SELF_URL", SELF)
    checked = []

    async def validate(url):
        checked.append(url)
        return False

    monkeypatch.setattr(node_peers, "validate_url_for_connection", validate)
    await node_peers.do_handshake_with_peer("https://TEST.qrdx.org:443/")
    assert checked == []                       # returned before anything else
    await node_peers.do_handshake_with_peer("https://peer.example")
    assert checked == ["https://peer.example"]


async def test_a_broadcast_says_how_many_peers_it_reached(caplog):
    from qrdx.validator import node_integration as NI

    node = NI.ValidatorNode.__new__(NI.ValidatorNode)

    async def sent(n):
        return n

    with caplog.at_level(logging.INFO, logger=NI.logger.name):
        for n, height in ((0, 11), (1, 12), (3, 13)):
            task = asyncio.ensure_future(sent(n))
            node._follow_broadcast(task, height)
            await task
            await asyncio.sleep(0)
    text = caplog.text
    assert "block #11 to 0 peers" in text
    assert "block #12 to 1 peer" in text and "block #12 to 1 peers" not in text
    assert "block #13 to 3 peers" in text
