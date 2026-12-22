"""
A node's address is its URL (``QRDX_SELF_URL``): REST, JSON-RPC (``/rpc``), the handshake, the
reachability check and the DHT all ride on it — a node behind a Cloudflare tunnel or any HTTPS
proxy is reachable at ``https://host`` and nowhere else.

Where an address travels as a host and a port (the DHT's messages and routing table, the
@-schema ``algo@id@host:port``), these turn one into the other. The port says the scheme: 443 is
HTTPS, every other port plain HTTP. (A node served over HTTPS on another port is dialled as
plain HTTP by peers that learned it from the DHT: serve HTTPS on 443.)

The DHT used to default a URL without a port to 30303 and dial ``http://host:port`` — a node
bootstrapping from ``https://test.qrdx.org`` dialled ``http://test.qrdx.org:30303/rpc``, a port
nothing listens on and a tunnel does not carry.
"""

from typing import Optional, Tuple
from urllib.parse import urlparse

# The node's HTTP port when nothing names one (QRDX_NODE_PORT's default).
DEFAULT_NODE_PORT = 3007

_SCHEME_PORT = {"http": 80, "https": 443}


def endpoint_of(url: str) -> Optional[Tuple[str, int]]:
    """The (host, port) a URL is dialled at: its port, or its scheme's (443 for https, 80 for
    http). None unless it is an http(s) URL with a host."""
    if not isinstance(url, str):
        return None
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in _SCHEME_PORT or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return parsed.hostname, port or _SCHEME_PORT[scheme]


def same_endpoint(a: str, b: str) -> bool:
    """Whether two URLs are dialled at the same (host, port): ``https://test.qrdx.org/`` and
    ``https://TEST.qrdx.org:443`` are one node."""
    at = endpoint_of(a)
    return at is not None and at == endpoint_of(b)


def url_of(host: str, port: int) -> str:
    """The base URL to dial (host, port) at: ``https://host`` on 443, ``http://host`` on 80,
    ``http://host:port`` otherwise."""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # an IPv6 literal
    port = int(port)
    if port == 443:
        return f"https://{host}"
    if port == 80:
        return f"http://{host}"
    return f"http://{host}:{port}"


def rpc_url_of(host: str, port: int) -> str:
    """The JSON-RPC endpoint of the node at (host, port)."""
    return url_of(host, port) + "/rpc"
