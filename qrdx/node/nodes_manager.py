# denaro/node/nodes_manager.py

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import time
from os.path import dirname, exists
from random import sample
from typing import Any, Callable, List, Optional, Tuple
from urllib.parse import urlencode, urlparse

import httpx

from .. import fastjson
from ..constants import (
    ACTIVE_NODES_DELTA,
    BOOTSTRAP_NODES,
    DENARO_SELF_URL,
    LOG_INCLUDE_REQUEST_CONTENT,
    LOG_INCLUDE_RESPONSE_CONTENT,
    LOG_MAX_PATH_LENGTH,
    MAX_PEERS_COUNT,
)
from ..logger import get_logger
from .identity import get_canonical_json_bytes, get_node_id, get_public_key_hex, sign_message

logger = get_logger(__name__)

# --- Constants ---
path = dirname(os.path.realpath(__file__)) + "/nodes.json"
# A peer's last_seen changes on every request it makes; the peer store on disk only needs it
# for a restart, measured against a 7-day window (ACTIVE_NODES_DELTA).
LAST_SEEN_PERSIST_INTERVAL = 60

# The peer table's rules (NodesManager.admit_peer): peers from one network group, and the
# longest-connected peers no newcomer displaces.
PEERS_PER_GROUP = int(os.environ.get("QRDX_PEERS_PER_SUBNET", "4"))
PROTECTED_LONGEST = 8


def network_group(host: Optional[str]) -> Optional[str]:
    """The network a peer's address belongs to, for the peer table's diversity rule: an IPv4
    /24 or an IPv6 /48; a hostname is its own group; None for loopback (a node's own machine,
    as a local testnet's peers are) and for no address at all."""
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "host:" + host.lower()
    if ip.is_loopback:
        return None
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


class NodesManager:
    db_path = path
    # Both loaded by init() before use.
    self_id: str = None  # type: ignore[assignment]
    peers: dict = None  # type: ignore[assignment]
    self_is_public: bool = False
    bootstrap_nodes: List[str] = BOOTSTRAP_NODES
    _bootstrap_complete: bool = False
    _last_sync: float = 0.0

    # The self-contained httpx.AsyncClient has been REMOVED from this class.
    # It will now be passed in from the main application.

    @staticmethod
    def init(self_node_id: str, bootstrap_nodes: Optional[List[str]] = None):
        """
        Initializes the manager, loading peers from the JSON file.

        Args:
            self_node_id: This node's unique identifier
            bootstrap_nodes: Optional list of bootstrap node URLs to use
        """
        NodesManager.self_id = self_node_id
        NodesManager._bootstrap_complete = False

        # Set custom bootstrap nodes if provided
        if bootstrap_nodes:
            NodesManager.bootstrap_nodes = bootstrap_nodes

        if not exists(NodesManager.db_path):
            NodesManager.purge_peers()
        else:
            with open(NodesManager.db_path, "r") as f:
                data = json.load(f)
                NodesManager.peers = data.get("peers", {})

    @staticmethod
    def purge_peers():
        """Clears the peer list and resets the JSON file."""
        NodesManager.peers = {}
        NodesManager.sync()

    @staticmethod
    def sync():
        """Saves the current peer list to the JSON file."""
        with open(NodesManager.db_path, "w") as f:
            json.dump({"peers": NodesManager.peers}, f, indent=4)
        NodesManager._last_sync = time.monotonic()

    @staticmethod
    async def bootstrap_from_nodes(
        client: httpx.AsyncClient,
        handshake_func: Callable[..., Any],
    ) -> int:
        """
        Bootstrap from configured bootstrap nodes.

        Attempts to connect to each bootstrap node and perform handshakes
        to discover initial peers.

        Args:
            client: HTTP client for making requests
            handshake_func: Async function to perform handshake with a peer URL

        Returns:
            Number of successful bootstrap connections
        """
        if NodesManager._bootstrap_complete:
            logger.debug("Bootstrap already completed, skipping")
            return 0

        successful = 0
        failed_nodes = []

        logger.info(f"Starting bootstrap from {len(NodesManager.bootstrap_nodes)} nodes...")

        for node_url in NodesManager.bootstrap_nodes:
            node_url = node_url.strip().rstrip("/")
            if not node_url:
                continue

            try:
                logger.info(f"Attempting bootstrap handshake with {node_url}")
                await handshake_func(node_url)
                successful += 1
                logger.info(f"Successfully bootstrapped from {node_url}")

            except httpx.RequestError as e:
                logger.warning(f"Bootstrap node {node_url} unreachable: {e}")
                failed_nodes.append(node_url)

            except Exception as e:
                logger.error(f"Error bootstrapping from {node_url}: {e}")
                failed_nodes.append(node_url)

            # Small delay between bootstrap attempts
            await asyncio.sleep(0.5)

        NodesManager._bootstrap_complete = True

        if successful == 0:
            logger.warning(
                f"Failed to bootstrap from any node. "
                f"Tried: {', '.join(NodesManager.bootstrap_nodes)}"
            )
        else:
            logger.info(
                f"Bootstrap complete: {successful}/{len(NodesManager.bootstrap_nodes)} nodes, "
                f"{len(NodesManager.peers)} peers discovered"
            )

        return successful

    @staticmethod
    def get_bootstrap_nodes() -> List[str]:
        """Get the list of configured bootstrap nodes."""
        return NodesManager.bootstrap_nodes.copy()

    @staticmethod
    def set_bootstrap_nodes(nodes: List[str]):
        """
        Set the list of bootstrap nodes.

        Args:
            nodes: List of bootstrap node URLs
        """
        NodesManager.bootstrap_nodes = [n.strip().rstrip("/") for n in nodes if n.strip()]
        logger.info(f"Updated bootstrap nodes: {NodesManager.bootstrap_nodes}")

    @staticmethod
    def add_bootstrap_node(url: str) -> bool:
        """
        Add a bootstrap node to the list.

        Args:
            url: Bootstrap node URL

        Returns:
            True if added, False if already exists
        """
        url = url.strip().rstrip("/")
        if url in NodesManager.bootstrap_nodes:
            return False
        NodesManager.bootstrap_nodes.append(url)
        logger.info(f"Added bootstrap node: {url}")
        return True

    @staticmethod
    def is_bootstrap_complete() -> bool:
        """Check if initial bootstrap has completed."""
        return NodesManager._bootstrap_complete

    @staticmethod
    def reset_bootstrap():
        """Reset bootstrap state to allow re-bootstrapping."""
        NodesManager._bootstrap_complete = False
        logger.info("Bootstrap state reset")

    @staticmethod
    async def request(
        client: httpx.AsyncClient,
        url: str,
        method: str = "GET",
        signed: bool = False,
        node_id: Optional[str] = None,
        **kwargs,
    ):
        """
        A wrapper for making async HTTP requests.
        It now re-raises RequestError so the caller can handle unreachability,
        while gracefully handling other response errors.
        """
        start_time = time.time()

        # Build the URL with params for logging
        log_url = url
        if "params" in kwargs and kwargs["params"]:
            params_str = urlencode(kwargs["params"], doseq=True)
            separator = "&" if "?" in url else "?"
            log_url = f"{url}{separator}{params_str}"

        # Truncate very long URLs to prevent log spam
        if len(log_url) > LOG_MAX_PATH_LENGTH:
            log_url = log_url[:LOG_MAX_PATH_LENGTH] + "...[TRUNCATED]"

        signed_marker = " [SIGNED]" if signed else ""

        # Log request body if present and has content
        body = None
        if LOG_INCLUDE_REQUEST_CONTENT:
            for body_key in ("content", "content_body", "data", "json"):
                if body_key not in kwargs:
                    continue

                value = kwargs[body_key]
                if value is None:
                    continue

                # Normalize value: parse JSON strings once, keep other types as-is
                parsed_value = None
                if isinstance(value, str):
                    if len(value) == 0:
                        continue
                    # Try to parse as JSON
                    try:
                        parsed_value = json.loads(value)
                    except (json.JSONDecodeError, ValueError):
                        parsed_value = value  # Not JSON, use string as-is
                elif isinstance(value, (dict, list)):
                    parsed_value = value
                else:
                    parsed_value = value

                # Skip empty collections
                if isinstance(parsed_value, (dict, list)) and len(parsed_value) == 0:
                    continue

                # Format the body nicely
                if isinstance(parsed_value, (dict, list)):
                    body = json.dumps(parsed_value, indent=2)
                elif isinstance(parsed_value, str):
                    body = parsed_value
                else:
                    body = str(parsed_value)

                body = f'\n\nOutgoing Request:\n"{body}"\n'
                break

        logger.info(f"--> \"{method} {log_url} HTTP/1.1\"{signed_marker}{body if body else ''}")

        try:
            response = await client.request(method, url, **kwargs)
            process_time = time.time() - start_time
            status_code = response.status_code

            # Prevents 409 from being treated as an error
            # It's a hint from the peer that we are out of sync
            if response.status_code != 409:
                response.raise_for_status()

            # Extract and format response body if present
            response_body = None
            if LOG_INCLUDE_RESPONSE_CONTENT:
                try:
                    response_text = response.text
                    if response_text:
                        try:
                            parsed_value = json.loads(response_text)
                            # Skip empty collections
                            if isinstance(parsed_value, (dict, list)) and len(parsed_value) == 0:
                                response_body = None
                            else:
                                # Format as pretty JSON
                                response_body = json.dumps(parsed_value, indent=2)
                        except (json.JSONDecodeError, ValueError):
                            # Not JSON, use raw string
                            if len(response_text) > 0:
                                response_body = response_text
                except Exception:
                    # Silently fail response body extraction
                    response_body = None

            response_body_log = (
                f'\n\nIncoming Response:\n"{response_body}"\n' if response_body else ""
            )
            logger.info(
                f'<-- "{method} {log_url} HTTP/1.1" {status_code}⁢ ({process_time:.3f}s){response_body_log}'
            )
            return response.json()

        except httpx.RequestError as e:
            process_time = time.time() - start_time
            logger.warning(f'<-- "{method} {log_url} HTTP/1.1" NETWORK_ERROR ({process_time:.3f}s)')
            raise e

        except (json.JSONDecodeError, httpx.HTTPStatusError) as e:
            process_time = time.time() - start_time
            failed_response = getattr(e, "response", None)
            failed_status = failed_response.status_code if failed_response else ""
            logger.warning(
                f'<-- "{method} {log_url} HTTP/1.1" {failed_status}⁢ ERROR ({process_time:.3f}s): {e}'
            )
            return None

    @staticmethod
    def add_or_update_peer(
        node_id: str, pubkey: str, url: str | None, is_public: bool, at_schema: str = ""
    ):
        """A peer this node dialed and handshook (``admit_peer``, outbound). Returns True if it
        is new."""
        return NodesManager.admit_peer(
            node_id, pubkey, url, is_public, at_schema=at_schema, outbound=True
        )

    @staticmethod
    def admit_peer(
        node_id: str,
        pubkey: str,
        url: str | None,
        is_public: bool,
        *,
        at_schema: str = "",
        outbound: bool = False,
        source_ip: Optional[str] = None,
        validator: Optional[str] = None,
    ) -> bool:
        """Admit a peer that proved its key in a handshake (docs/KNOWN_ISSUES.md, "Anyone could
        fill a node's peer table"), under the peer table's rules:

        * at most ``PEERS_PER_GROUP`` peers from one network group (an IPv4 /24, an IPv6 /48;
          loopback exempt), so one machine or one subnet cannot hold the table;
        * when the table is full, a newcomer takes the place of an inbound peer from the most
          crowded group (``_eviction_candidate``). Validators, peers this node dialed itself and
          the longest-connected are never displaced;
        * a peer that proved it runs a validator (``validator``: its address, proven by the
          validator's own key — p2p_handshakeResponse) is exempt from both limits.

        A peer used to be admitted by any signed request that named this chain's genesis, up
        to the limit, and once the table was full nobody else was: whoever filled it first held
        it. Returns True if the peer is new."""
        if node_id == NodesManager.self_id:
            return False
        now = int(time.time())
        url_to_store = url.strip("/") if url else None
        host = source_ip or (urlparse(url_to_store).hostname if url_to_store else None)
        existing = NodesManager.peers.get(node_id)
        if existing is not None:
            existing.update(
                {
                    "pubkey": pubkey or existing.get("pubkey"),
                    "url": url_to_store or existing.get("url"),
                    "at_schema": at_schema or existing.get("at_schema", ""),
                    "last_seen": now,
                    "is_public": is_public,
                    "outbound": bool(existing.get("outbound")) or outbound,
                    "validator": validator or existing.get("validator"),
                }
            )
            NodesManager.sync()
            return False
        group = network_group(host)
        if not validator and group is not None:
            crowd = [
                p
                for p in NodesManager.peers.values()
                if p.get("group") == group and not p.get("validator")
            ]
            if len(crowd) >= PEERS_PER_GROUP:
                logger.info(
                    "Not adding peer %s: %d peers already from %s", node_id, len(crowd), group
                )
                return False
        if len(NodesManager.peers) >= MAX_PEERS_COUNT:
            victim = NodesManager._eviction_candidate()
            if victim is None:
                logger.warning(
                    f"Peer limit reached ({MAX_PEERS_COUNT}) and no peer may be displaced: "
                    f"{node_id} not added"
                )
                return False
            logger.info("Peer table full: %s takes the place of %s", node_id, victim)
            del NodesManager.peers[victim]
        NodesManager.peers[node_id] = {
            "pubkey": pubkey,
            "url": url_to_store,
            "at_schema": at_schema,
            "last_seen": now,
            "is_public": is_public,
            "added_at": now,
            "group": group,
            "outbound": outbound,
            "validator": validator,
        }
        NodesManager.sync()
        return True

    @staticmethod
    def _eviction_candidate() -> Optional[str]:
        """The peer a newcomer displaces from a full table, or None: an inbound peer that is not
        a validator, not among the PROTECTED_LONGEST longest-connected, from the most crowded
        network group — its most recent arrival (Bitcoin Core's rule, simplified)."""
        peers = NodesManager.peers
        by_age = sorted(peers, key=lambda n: (peers[n].get("added_at") or 0, n))
        protected = set(by_age[:PROTECTED_LONGEST])
        candidates = [
            n
            for n in peers
            if n not in protected and not peers[n].get("outbound") and not peers[n].get("validator")
        ]
        if not candidates:
            return None
        groups: dict = {}
        for n in candidates:
            groups.setdefault(peers[n].get("group") or n, []).append(n)
        crowded = max(groups.values(), key=lambda members: (len(members), sorted(members)))
        return max(crowded, key=lambda n: (peers[n].get("added_at") or 0, n))

    @staticmethod
    def update_peer_last_seen(node_id: str):
        """
        Updates the 'last_seen' timestamp for an active peer. In memory at once; on disk at
        most every LAST_SEEN_PERSIST_INTERVAL seconds — it is called for every signed request,
        and rewriting the peer store each time was a third of a node's event-loop time.
        """
        peer = NodesManager.peers.get(node_id)
        if peer:
            peer["last_seen"] = int(time.time())
            if time.monotonic() - NodesManager._last_sync >= LAST_SEEN_PERSIST_INTERVAL:
                NodesManager.sync()

    @staticmethod
    def get_peer(node_id: str) -> Optional[dict]:
        """Retrieves a peer's data by their NodeID."""
        return NodesManager.peers.get(node_id)

    @staticmethod
    def get_all_peers() -> list[dict]:
        """Returns a list of all peers, with NodeID included in each dict."""
        return [
            {"node_id": node_id, **peer_data} for node_id, peer_data in NodesManager.peers.items()
        ]

    @staticmethod
    def get_recent_nodes() -> list[dict]:  # Return the full peer object
        """
        Gets a list of recently active peers.
        """
        now = int(time.time())
        all_peers = NodesManager.get_all_peers()

        active_peers = [peer for peer in all_peers if peer["last_seen"] > now - ACTIVE_NODES_DELTA]

        active_peers.sort(key=lambda p: p["last_seen"], reverse=True)
        return active_peers

    @staticmethod
    def get_propagate_peers(limit: int = 10) -> list[dict]:
        """
        Gets a list of active peer objects to propagate messages to.
        """
        now = int(time.time())
        all_peers_with_id = NodesManager.get_all_peers()

        active_and_connectable_peers = [
            peer
            for peer in all_peers_with_id
            if peer["last_seen"] > now - ACTIVE_NODES_DELTA and peer.get("url")
        ]

        if len(active_and_connectable_peers) <= limit:
            return active_and_connectable_peers
        return sample(active_and_connectable_peers, k=limit)

    @staticmethod
    def set_public_status(is_public: bool):
        """Allows the main application to set the node's public status."""
        NodesManager.self_is_public = is_public

    @staticmethod
    def remove_peer(node_id: str):
        """Removes a peer from the list and syncs the changes to the JSON file."""
        if node_id in NodesManager.peers:
            del NodesManager.peers[node_id]
            NodesManager.sync()
            return True
        return False

    @staticmethod
    def find_peer_by_url(url: str) -> Optional[str]:
        """Finds a peer's node_id by their URL."""
        if not url:
            return None
        for node_id, peer_data in NodesManager.peers.items():
            if peer_data.get("url") == url:
                return node_id
        return None


class NodeInterface:
    """
    Inter-node communication via JSON-RPC 2.0 at ``/rpc``.

    Every public method maps to a ``p2p_*`` RPC call on the remote node
    instead of hitting legacy REST endpoints.  This eliminates the
    Dilithium-signed-request overhead and the 403 errors that plagued
    REST-based propagation.
    """

    _rpc_id_counter = 0
    # async () -> this node's network identity (chain spec, genesis, fork id); set by
    # main.startup. Sent with every handshake so the remote can refuse another network.
    network_identity_provider = None
    # () -> ``{address, signature}`` or None: this node's validator vouching for it (set by
    # main.startup when it runs one), sent with every handshake (p2p_handshakeResponse).
    validator_proof_provider = None

    def __init__(self, url: str, client: httpx.AsyncClient, db):
        self.url = url.strip("/")
        self.client = client
        self.db = db

    # -----------------------------------------------------------------
    #  Where this node says it is reached
    # -----------------------------------------------------------------

    # Whether a URL's host resolves to a private, loopback or link-local address, by host
    # (resolved once: every signed call asks).
    _host_is_local: dict = {}

    @classmethod
    async def _url_is_local(cls, url: str) -> bool:
        host = urlparse(url).hostname
        if not host:
            return False
        known = cls._host_is_local.get(host)
        if known is None:
            try:
                info = await asyncio.get_running_loop().getaddrinfo(
                    host, None, family=socket.AF_INET
                )
                ip = ipaddress.ip_address(info[0][4][0])
                known = ip.is_private or ip.is_loopback or ip.is_link_local
            except (socket.gaierror, ValueError, IndexError, OSError):
                return False  # (not remembered: the name may resolve later)
            if len(cls._host_is_local) > 1024:
                cls._host_is_local.clear()
            cls._host_is_local[host] = known
        return known

    @classmethod
    async def _advertised_url(cls, target_url: Optional[str]) -> Optional[str]:
        """The URL this node gives a peer it calls (QRDX_SELF_URL), signed with the call: the
        peer records it, dials it back and pushes blocks to it. A public URL goes to everyone;
        a private one only to a peer on a private network too (to a public peer it is
        unreachable, and refused as an unsafe URL). None for a node with no URL, and for a
        broadcast (``target_url`` None) from a node whose URL is private."""
        if not DENARO_SELF_URL:
            return None
        if not await cls._url_is_local(DENARO_SELF_URL):
            return DENARO_SELF_URL
        if target_url and await cls._url_is_local(target_url):
            return DENARO_SELF_URL
        return None

    @classmethod
    async def _signed_headers(cls, body: str, target_url: Optional[str]) -> dict:
        """The headers that sign ``body`` as this node, with its URL when it gives one: signed
        (x-denaro-url) and, for nodes of earlier releases, as x-peer-url. Empty in a process
        with no node identity (a tool, not a node): its calls go unsigned."""
        url = await cls._advertised_url(target_url)
        try:
            headers = await cls._identity_headers(body, {"url": url} if url else None)
        except RuntimeError:
            return {}
        if url:
            headers["x-peer-url"] = url
        return headers

    # -----------------------------------------------------------------
    #  Low-level JSON-RPC transport
    # -----------------------------------------------------------------

    @classmethod
    def _next_id(cls) -> int:
        cls._rpc_id_counter += 1
        return cls._rpc_id_counter

    async def _rpc_call(self, method: str, params=None) -> Optional[Any]:
        """
        Send a JSON-RPC 2.0 request to the peer's ``/rpc`` endpoint.

        Returns the parsed JSON response dict (the *full* response
        including ``jsonrpc``, ``id``, ``result``/``error`` keys) or
        ``None`` on network / parse failure.  Callers that need the
        legacy ``{ok, result}`` shape should use the wrapper helpers.
        """
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "id": self._next_id(),
        }
        if params is not None:
            payload["params"] = params

        rpc_url = f"{self.url}/rpc"
        # Signed by this node, over these exact bytes: the receiver attributes the call to us
        # and refuses a peer-only method (a block, a transaction, a handshake) without it.
        body = fastjson.dumps(payload)
        headers = {"Content-Type": "application/json"}
        headers.update(await self._signed_headers(body, self.url))
        start_time = time.time()
        try:
            response = await self.client.post(rpc_url, content=body, headers=headers)
            elapsed = time.time() - start_time
            logger.debug(f"RPC {method} → {self.url} [{response.status_code}] ({elapsed:.3f}s)")
            response.raise_for_status()
            return fastjson.loads(response.content)
        except httpx.RequestError as exc:
            elapsed = time.time() - start_time
            logger.warning(f"RPC {method} → {self.url} NETWORK_ERROR ({elapsed:.3f}s)")
            raise exc
        except (json.JSONDecodeError, httpx.HTTPStatusError) as exc:
            elapsed = time.time() - start_time
            logger.warning(f"RPC {method} → {self.url} ERROR ({elapsed:.3f}s): {exc}")
            return None

    @staticmethod
    async def prepare_rpc(method: str, params: Any) -> Tuple[str, dict]:
        """One JSON-RPC request, encoded and signed once, for ``post_prepared`` to send to any
        number of peers: a block is a megabyte to encode, and its signature is valid for every
        receiver (each sees its nonce once)."""
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": NodeInterface._next_id(),
        }
        body = fastjson.dumps(payload)
        headers = {"Content-Type": "application/json"}
        headers.update(await NodeInterface._signed_headers(body, None))
        return body, headers

    async def post_prepared(self, prepared: Tuple[str, dict]) -> Optional[dict]:
        """Send a ``prepare_rpc`` request; its result in the ``{ok, result}`` shape."""
        body, headers = prepared
        try:
            response = await self.client.post(f"{self.url}/rpc", content=body, headers=headers)
            response.raise_for_status()
            return self._unwrap(fastjson.loads(response.content))
        except (json.JSONDecodeError, httpx.HTTPStatusError) as exc:
            logger.warning(f"RPC → {self.url} ERROR: {exc}")
            return None

    @staticmethod
    async def prepare_batch(calls: List[Tuple[str, Any]]) -> Tuple[str, dict]:
        """A JSON-RPC batch, encoded and signed once, for ``post_prepared_batch`` to send to any
        number of peers (gossip sends each peer the same transactions)."""
        payload = [
            {"jsonrpc": "2.0", "method": method, "params": params, "id": NodeInterface._next_id()}
            for method, params in calls
        ]
        body = fastjson.dumps(payload)
        headers = {"Content-Type": "application/json"}
        headers.update(await NodeInterface._signed_headers(body, None))
        return body, headers

    async def _rpc_batch(self, calls: List[Tuple[str, Any]]) -> Optional[List[Any]]:
        """Several JSON-RPC calls in one signed request (a JSON-RPC batch): the responses, or
        None on a network or parse failure. One signature and one round trip for all of them —
        what transaction gossip sends, a batch at a time."""
        return await self.post_prepared_batch(await self.prepare_batch(calls))

    async def post_prepared_batch(self, prepared: Tuple[str, dict]) -> Optional[List[Any]]:
        """Send a ``prepare_batch`` request: the responses, or None on a network or parse
        failure."""
        body, headers = prepared
        try:
            response = await self.client.post(f"{self.url}/rpc", content=body, headers=headers)
            response.raise_for_status()
            out = fastjson.loads(response.content)
        except (httpx.RequestError, httpx.HTTPStatusError, json.JSONDecodeError) as exc:
            logger.debug("RPC batch → %s failed: %s", self.url, exc)
            return None
        return out if isinstance(out, list) else [out]

    def _unwrap(self, rpc_resp: Optional[dict]) -> Optional[dict]:
        """
        Convert a raw JSON-RPC response into the ``{ok, result}`` dict
        that callers throughout the codebase expect.

        - On success the ``result`` field of the RPC response already
          contains the ``{ok, result, ...}`` dict produced by P2PModule.
        - On JSON-RPC-level errors we synthesise ``{ok: False, error: …}``.
        """
        if rpc_resp is None:
            return None

        if "error" in rpc_resp and rpc_resp["error"] is not None:
            err = rpc_resp["error"]
            return {"ok": False, "error": err.get("message", str(err))}

        inner = rpc_resp.get("result")
        if isinstance(inner, dict):
            return inner

        # Scalar result — wrap in ok envelope
        return {"ok": True, "result": inner}

    # -----------------------------------------------------------------
    #  Handshake helpers  (still uses REST for the signed exchange)
    # -----------------------------------------------------------------

    async def _signed_request(
        self,
        path: str,
        data: Optional[dict] = None,
        method: str = "POST",
        signed_headers_data: Optional[dict] = None,
    ) -> Optional[Any]:
        """
        Creates and sends a cryptographically signed REST request.
        Kept for the handshake flow which needs Dilithium-signed auth.
        """
        body_str = json.dumps(data if data is not None else {})
        headers = {"Content-Type": "application/json"}
        url = await self._advertised_url(self.url)
        if url:
            signed_headers_data = {**(signed_headers_data or {}), "url": url}
        headers.update(await self._identity_headers(body_str, signed_headers_data))
        if url:
            headers["x-peer-url"] = url

        full_url = f"{self.url}/{path}"
        result = await NodesManager.request(
            self.client, full_url, method=method, content=body_str, headers=headers, signed=True
        )
        return result

    @staticmethod
    async def _identity_headers(body: str, signed_headers_data: Optional[dict] = None) -> dict:
        """Headers that sign ``body`` (the exact bytes sent) as this node: its id, public key,
        a Dilithium signature over {body, timestamp, nonce, x-denaro-* values} and that
        timestamp and nonce (the receiver refuses stale or replayed ones). Raises RuntimeError
        when this process has no node identity."""
        current_time = int(time.time())
        nonce = os.urandom(16).hex()
        # The body's hash is signed, not the body (the receiver hashes what it received): a
        # block's body is a megabyte, and canonicalizing it to sign cost as much as sending it.
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        payload_to_sign: dict = {
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "timestamp": current_time,
            "nonce": nonce,
        }
        # Name our genesis block (signed, as x-denaro-genesis): the receiver adds an unknown
        # caller as a peer only if it is on the same chain.
        if NodeInterface.network_identity_provider is not None:
            try:
                ident = await NodeInterface.network_identity_provider()
                signed_headers_data = {
                    **(signed_headers_data or {}),
                    "genesis": ident["genesis_hash"],
                }
            except Exception:
                pass
        if signed_headers_data:
            payload_to_sign.update(signed_headers_data)

        signature = sign_message(get_canonical_json_bytes(payload_to_sign))
        headers = {
            "x-node-id": get_node_id(),
            "x-public-key": get_public_key_hex(),
            "x-signature": signature,
            "x-timestamp": str(current_time),
            "x-nonce": nonce,
            "x-body-hash": "sha256",
        }
        for key, value in (signed_headers_data or {}).items():
            headers[f"x-denaro-{key}"] = str(value)
        return headers

    async def is_url_local(self, url: str) -> bool:
        """Resolves a URL's hostname and returns True if the IP is private/local."""
        try:
            parsed_url = urlparse(url)
            hostname = parsed_url.hostname
            if not hostname:
                return False
            addr_info = await asyncio.get_event_loop().getaddrinfo(
                hostname, None, family=socket.AF_INET
            )
            ip_str = addr_info[0][4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
        except (socket.gaierror, ValueError, IndexError):
            return False

    # -----------------------------------------------------------------
    #  P2P RPC methods  (all via JSON-RPC at /rpc)
    # -----------------------------------------------------------------

    async def push_tx(self, tx_hex: str):
        resp = await self._rpc_call("p2p_pushTx", [tx_hex])
        return self._unwrap(resp)

    async def push_attestation(self, attestation: dict):
        # Tag the sender so the receiver excludes us from its re-gossip.
        att = {**attestation, "_sender_node_id": get_node_id()}
        resp = await self._rpc_call("p2p_pushAttestation", [att])
        return self._unwrap(resp)

    async def submit_block(self, block_data: dict):
        # Tag the sender so the receiver can do a follow-up sync
        block_data_with_sender = {**block_data, "_sender_node_id": get_node_id()}
        resp = await self._rpc_call("p2p_submitBlock", [block_data_with_sender])
        return self._unwrap(resp)

    async def submit_blocks(self, blocks_payload: list):
        resp = await self._rpc_call("p2p_submitBlocks", [blocks_payload])
        return self._unwrap(resp)

    async def get_block(self, block: str):
        resp = await self._rpc_call("p2p_getBlock", [block])
        return self._unwrap(resp)

    async def get_blocks(self, offset: int, limit: int):
        resp = await self._rpc_call("p2p_getBlocks", [offset, limit])
        return self._unwrap(resp)

    async def get_block_hashes(self, start: int, end: int):
        resp = await self._rpc_call("p2p_getBlockHashes", [start, end])
        return self._unwrap(resp)

    async def get_status(self):
        resp = await self._rpc_call("p2p_getStatus")
        # Wrap in the {ok, result} envelope callers expect
        if resp is None:
            return None
        if "error" in resp and resp["error"] is not None:
            return {"ok": False, "error": resp["error"].get("message", "")}
        return {"ok": True, "result": resp.get("result")}

    async def get_peers(self):
        resp = await self._rpc_call("p2p_getPeers")
        return self._unwrap(resp)

    async def handshake_challenge(self, client_nonce: str):
        """Initiates a handshake — uses RPC instead of REST. ``client_nonce`` is what the peer
        must sign to prove its identity (rpc.modules.p2p.verify_handshake_proof)."""
        resp = await self._rpc_call("p2p_handshakeChallenge", [client_nonce])
        return self._unwrap(resp)

    async def handshake_response(self, challenge: str):
        """
        Responds to a challenge to prove identity.
        Includes our chain state so the remote can negotiate sync direction.
        """
        current_height = await self.db.get_next_block_id() - 1
        last_block_hash = None
        if current_height > -1:
            read = getattr(self.db, "get_block_header", None) or self.db.get_block_by_id
            last_block = await read(current_height)
            if last_block:
                last_block_hash = last_block.get("hash") or last_block.get("block_hash")

        network = None
        if NodeInterface.network_identity_provider is not None:
            network = await NodeInterface.network_identity_provider()
        params = [challenge, current_height, last_block_hash, network]
        if NodeInterface.validator_proof_provider is not None:
            # A validator's node proves it, so the peer keeps its place (NodesManager.admit_peer).
            try:
                proof = NodeInterface.validator_proof_provider()
            except Exception as e:  # noqa: BLE001
                logger.debug("no validator proof for the handshake: %s", e)
                proof = None
            if proof:
                params.append(proof)
        resp = await self._rpc_call("p2p_handshakeResponse", params)
        return self._unwrap(resp)

    async def check_peer_reachability(self, url_to_check: str) -> bool:
        """Still uses signed REST — reachability checks need auth."""
        payload = {"url_to_check": url_to_check}
        resp = await self._signed_request("check_reachability", data=payload)
        if resp and resp.get("ok"):
            return resp.get("result", {}).get("reachable", False)
        return False

    async def get_mempool_hashes(self) -> Optional[dict]:
        resp = await self._rpc_call("p2p_getMempoolHashes")
        return self._unwrap(resp)

    async def get_transactions_by_hash(self, hashes: List[str]) -> Optional[dict]:
        resp = await self._rpc_call("p2p_getTransactionsByHash", [hashes])
        return self._unwrap(resp)
