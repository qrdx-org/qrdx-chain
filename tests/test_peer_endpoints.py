"""
A node is reached at its URL, over its REST and JSON-RPC API — also behind a Cloudflare tunnel,
which carries HTTPS on 443 and nothing else.

The DHT defaulted a URL without a port to 30303 and dialled ``http://host:port``: a node
bootstrapping from ``https://test.qrdx.org`` dialled ``http://test.qrdx.org:30303/rpc``. Signed
RPC calls (the handshake among them) carried no URL, so the node called never learned where the
caller is reached. Behind a reverse proxy every request came from the proxy's address. And a
REST block page cost its start height / 100, so a page near the tip of a long chain was refused.
"""

import json

import httpx
import oqs
import pytest
from starlette.requests import Request

from qrdx.constants import parse_bootstrap_node
from qrdx.endpoint import endpoint_of, rpc_url_of, url_of
from qrdx.node import identity, main as node_main, nodes_manager as nm, security as node_security
from qrdx.node.nodes_manager import NodeInterface, NodesManager

# ── URLs and (host, port) ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url, at", [
    ("https://test.qrdx.org", ("test.qrdx.org", 443)),
    ("https://test.qrdx.org/", ("test.qrdx.org", 443)),
    ("http://node.qrdx.org", ("node.qrdx.org", 80)),
    ("http://node0:3007", ("node0", 3007)),
    ("https://node.example.com:8443", ("node.example.com", 8443)),
    ("http://[::1]:3007", ("::1", 3007)),
])
def test_a_url_is_dialled_at_its_port_or_its_schemes(url, at):
    assert endpoint_of(url) == at


@pytest.mark.parametrize("url", ["", "test.qrdx.org", "ftp://x", "http://", "http://x:99999", None])
def test_what_is_not_an_http_url_has_no_endpoint(url):
    assert endpoint_of(url) is None


@pytest.mark.parametrize("host, port, url", [
    ("test.qrdx.org", 443, "https://test.qrdx.org"),
    ("node.qrdx.org", 80, "http://node.qrdx.org"),
    ("node0", 3007, "http://node0:3007"),
    ("::1", 3007, "http://[::1]:3007"),
])
def test_an_endpoint_is_dialled_over_https_on_443_and_http_elsewhere(host, port, url):
    assert url_of(host, port) == url
    assert endpoint_of(url) == (host, port)


def test_a_tunnelled_bootstrap_node_is_dialled_where_the_tunnel_serves_it():
    assert parse_bootstrap_node("https://test.qrdx.org").port == 443
    at = parse_bootstrap_node("dilithium3@qx" + "a" * 40 + "@test.qrdx.org:443")
    assert at.url == "https://test.qrdx.org"
    assert parse_bootstrap_node("http://node.qrdx.org").port == 80


# ── the DHT ───────────────────────────────────────────────────────────────────────────

@pytest.fixture
def dht():
    from qrdx.p2p.discovery import KademliaDiscovery
    from qrdx.p2p.node import Address, Node
    from qrdx.p2p.routing import RoutingTable

    public = oqs.Signature(identity.PQ_ALGORITHM).generate_keypair()
    node = Node(public_key=public, address=Address(ip="me.example", tcp_port=443))
    return KademliaDiscovery(local_node=node, routing_table=RoutingTable(node.node_id))


async def test_the_dht_dials_a_tunnelled_node_over_https_on_443(dht):
    """Not http://test.qrdx.org:30303/rpc."""
    from qrdx.p2p.discovery import DHTMessage, DHTMessageType

    dialled = []

    def handler(request: httpx.Request) -> httpx.Response:
        dialled.append(str(request.url))
        sent = json.loads(request.content)["params"][0]
        # It tells the node called where it is reached, the same way.
        assert (sent["sender_host"], sent["sender_port"]) == ("me.example", 443)
        pong = DHTMessage(type=DHTMessageType.PONG, sender_id=sent["sender_id"],
                          sender_host="test.qrdx.org", sender_port=443)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": pong.to_dict()})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        dht._client = client
        host, port = endpoint_of("https://test.qrdx.org")
        assert await dht.ping(host, port)
    assert dialled == ["https://test.qrdx.org/rpc"]
    assert rpc_url_of("node0", 3007) == "http://node0:3007/rpc"


def test_no_30303_is_left_in_the_node():
    """No code path makes up a port: a URL's port is its own or its scheme's."""
    import inspect

    from qrdx import constants
    from qrdx.node import discovery
    from qrdx.p2p import discovery as p2p_discovery, node as p2p_node

    for module in (constants, discovery, p2p_discovery, p2p_node):
        source = inspect.getsource(module)
        assert "30303" not in source.replace("node.qrdx.org:30303", ""), module.__name__
        assert 'f"http://{' not in source, module.__name__


# ── the URL a signed call gives ───────────────────────────────────────────────────────

@pytest.fixture
def me(monkeypatch):
    signer = oqs.Signature(identity.PQ_ALGORITHM)
    public = signer.generate_keypair()
    monkeypatch.setattr(identity, "_public_key", public)
    monkeypatch.setattr(identity, "_secret_key", signer.export_secret_key())
    monkeypatch.setattr(identity, "_node_id", identity._derive_node_id(public))
    monkeypatch.setattr(NodesManager, "peers", {})
    monkeypatch.setattr(NodeInterface, "network_identity_provider", None)
    monkeypatch.setattr(NodeInterface, "_host_is_local", {
        "test.qrdx.org": False, "peer.example": False, "node1": True, "node2": True,
    })
    return identity._derive_node_id(public)


def _request(body: bytes, headers: dict, client=("127.0.0.1", 40000)) -> Request:
    scope = {"type": "http", "method": "POST", "path": "/rpc", "query_string": b"",
             "headers": [(k.lower().encode(), str(v).encode()) for k, v in headers.items()],
             "client": client, "server": ("test", 80), "scheme": "http", "root_path": ""}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive)


async def _sent_by(target: str) -> tuple:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"], seen["headers"] = request.content, dict(request.headers)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await NodeInterface(target, client=client, db=None)._rpc_call("p2p_getStatus")
    return seen["body"], seen["headers"]


async def test_a_signed_rpc_call_gives_the_callers_url_signed(me, monkeypatch):
    """The handshake runs over /rpc: the node called learns where the caller is reached (to
    dial it back and push it blocks) — from a URL the caller signed."""
    monkeypatch.setattr(nm, "DENARO_SELF_URL", "https://test.qrdx.org")
    body, headers = await _sent_by("https://peer.example")
    assert headers["x-denaro-url"] == "https://test.qrdx.org"
    assert headers["x-peer-url"] == "https://test.qrdx.org"  # (for nodes of earlier releases)
    sec = node_security.SecureNodeComponents()
    assert await sec.auth_validator.validate_request(_request(body, headers)) == me
    # Another URL in the header breaks the signature.
    forged = {**headers, "x-denaro-url": "https://attacker.example"}
    sec = node_security.SecureNodeComponents()
    assert await sec.auth_validator.validate_request(_request(body, forged)) is None


async def test_a_private_url_goes_only_to_a_peer_on_a_private_network(me, monkeypatch):
    monkeypatch.setattr(nm, "DENARO_SELF_URL", "http://node1:3008")
    _, to_public = await _sent_by("https://peer.example")
    assert "x-denaro-url" not in to_public and "x-peer-url" not in to_public
    _, to_private = await _sent_by("http://node2:3009")
    assert to_private["x-denaro-url"] == "http://node1:3008"
    # A broadcast (one request for every peer) gives it to nobody.
    _, broadcast = await NodeInterface.prepare_rpc("p2p_getStatus", [])
    assert "x-denaro-url" not in broadcast


async def test_a_node_without_a_url_gives_none(me, monkeypatch):
    monkeypatch.setattr(nm, "DENARO_SELF_URL", "")
    _, headers = await _sent_by("https://peer.example")
    assert "x-denaro-url" not in headers and "x-peer-url" not in headers


async def test_the_rpc_endpoint_records_the_signed_url(me, monkeypatch):
    monkeypatch.setattr(nm, "DENARO_SELF_URL", "https://test.qrdx.org")
    seen = {}

    from qrdx.rpc.server import RPCModule, rpc_caller_meta, rpc_method

    class _Meta(RPCModule):
        namespace = "endpointtest"

        @rpc_method
        async def meta(self):
            seen.update(rpc_caller_meta.get() or {})
            return True

    node_main.rpc_server.register_module(_Meta())
    try:
        payload = json.dumps({"jsonrpc": "2.0", "method": "endpointtest_meta", "id": 1})
        headers = await NodeInterface._signed_headers(payload, "https://peer.example")
        headers.pop("x-peer-url")  # (only the signed one)
        resp = await node_main.rpc_endpoint(_request(payload.encode(), headers))
        assert json.loads(resp.body)["result"] is True
    finally:
        node_main.rpc_server.unregister_module("endpointtest")
    assert seen["url"] == "https://test.qrdx.org"


# ── the caller's address behind a proxy ───────────────────────────────────────────────

@pytest.fixture
def trusted(monkeypatch):
    def set_(spec):
        private, nets = node_security._parse_trusted_proxies(spec)
        monkeypatch.setattr(node_security, "_TRUSTED_PRIVATE", private)
        monkeypatch.setattr(node_security, "_TRUSTED_NETWORKS", nets)
    set_("")
    return set_


def _from(ip, **headers):
    return _request(b"", {k.replace("_", "-"): v for k, v in headers.items()}, client=(ip, 5000))


def test_without_a_trusted_proxy_the_forwarding_headers_are_ignored(trusted):
    assert node_security.client_ip(_from("93.184.216.34", cf_connecting_ip="1.2.3.4")) == "93.184.216.34"
    assert node_security.client_ip(_from("172.18.0.3", x_forwarded_for="1.2.3.4")) == "172.18.0.3"


def test_behind_cloudflared_the_caller_is_the_address_cloudflare_reports(trusted):
    trusted("private")
    assert node_security.client_ip(_from("172.18.0.3", cf_connecting_ip="1.2.3.4")) == "1.2.3.4"
    # X-Forwarded-For: the nearest hop that is not a trusted proxy (the left end is the
    # caller's to write).
    req = _from("172.18.0.3", x_forwarded_for="9.9.9.9, 5.6.7.8, 10.0.0.2")
    assert node_security.client_ip(req) == "5.6.7.8"
    assert node_security.client_ip(_from("172.18.0.3", x_real_ip="5.6.7.8")) == "5.6.7.8"
    assert node_security.client_ip(_from("172.18.0.3", cf_connecting_ip="junk")) == "172.18.0.3"
    # A public caller's headers still count for nothing.
    assert node_security.client_ip(_from("93.184.216.34", cf_connecting_ip="1.2.3.4")) == "93.184.216.34"


def test_a_proxy_can_be_named_by_network(trusted):
    trusted("172.18.0.0/16, bogus")
    assert node_security.client_ip(_from("172.18.0.3", cf_connecting_ip="1.2.3.4")) == "1.2.3.4"
    assert node_security.client_ip(_from("10.0.0.3", cf_connecting_ip="1.2.3.4")) == "10.0.0.3"


def test_an_unverified_node_id_is_not_its_own_rate_limit(trusted, monkeypatch):
    """The REST limiter keyed on x-node-id before any signature was checked: a fresh value
    per request was a fresh limit."""
    monkeypatch.setattr(NodesManager, "peers", {"qxknown": {"url": None}})
    assert node_security.rate_limit_key_func(_from("93.184.216.34", x_node_id="qxfresh")) == "93.184.216.34"
    assert node_security.rate_limit_key_func(_from("93.184.216.34", x_node_id="qxknown")) == "qxknown"


# ── block pages ───────────────────────────────────────────────────────────────────────

async def test_a_block_page_near_the_tip_of_a_long_chain_is_served():
    """get_blocks's offset is the first block's height (an indexed read): charged as rows
    skipped, one page at height 5.6 million cost 56 times the hour's budget."""
    import inspect

    from qrdx.node.api import chain

    source = inspect.getsource(chain.get_blocks)
    assert "check_and_update_cost(client_ip(request), 0, limit)" in source
    calc = node_security.QueryCostCalculator()
    for _ in range(90):  # 90 pages of 512 blocks an hour, wherever they start
        await calc.check_and_update_cost("1.2.3.4", 0, 512)


# ── first start ───────────────────────────────────────────────────────────────────────

def test_a_nodes_identity_key_is_saved_on_its_first_start(tmp_path, monkeypatch):
    """A node pointed at a key directory that did not exist yet crashed at startup (found by
    integration_tests/mainnet_rehearsal.py); the secret key was written world-readable and
    narrowed after."""
    import stat

    from qrdx.node import identity as ident

    key_dir = tmp_path / "new" / "keys"
    monkeypatch.setattr(ident, "KEY_FILE_PATH", str(key_dir / "node_key.pq"))
    monkeypatch.setattr(ident, "PUBKEY_FILE_PATH", str(key_dir / "node_key.pq.pub"))
    secret, public = ident.generate_new_keypair()
    ident.save_keys(secret, public)
    assert ident.load_keys() == (secret, public)
    assert stat.S_IMODE((key_dir / "node_key.pq").stat().st_mode) == 0o600
    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700


# ── where a node finds its first peers ────────────────────────────────────────────────

def test_a_node_with_no_bootstrap_named_dials_its_networks_seeds():
    """The defaults named node.qrdx.org, node2 and node3 — hosts that do not exist — on every
    network. Unset, a node dials its own network's seeds (none on a dev network)."""
    import subprocess
    import sys

    from qrdx import chain_spec as cs

    assert cs.NETWORK_SEEDS["qrdx-testnet"] == ("https://test.qrdx.org",)
    code = ("import os\nfor k in ('QRDX_BOOTSTRAP_NODES','QRDX_BOOTSTRAP_NODE'): "
            "os.environ.pop(k, None)\nfrom qrdx import constants as C\n"
            "print(repr((C.NETWORK_NAME, C.BOOTSTRAP_NODES)))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=str(__import__("pathlib").Path(__file__).resolve().parents[1]),
                         env={k: v for k, v in __import__("os").environ.items()
                              if not k.startswith("QRDX_BOOTSTRAP")})
    name, nodes = eval(out.stdout.strip().splitlines()[-1])
    assert nodes == list(cs.NETWORK_SEEDS.get(name, ()))
    assert not any("node.qrdx.org" in n for n in nodes)


def test_the_node_registers_its_startup_and_shutdown():
    """A class placed between @app.on_event("startup") and the function took the decorator: the
    node served requests on a database it never opened (found by the mainnet rehearsal)."""
    from qrdx.node import main

    handlers = main.app.router.on_startup
    assert main.startup in handlers and all(callable(h) and not isinstance(h, type)
                                            for h in handlers)
    assert main.app.router.on_shutdown
