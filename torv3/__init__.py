"""Native Tor v3 client for clearnet and onion HTTP requests."""

from __future__ import annotations

from .bridge_discovery import discover_webtunnel_bridges
from .bridges import (
    BridgeLine,
    default_snowflake_bridge,
    load_bridges,
    parse_bridge_line,
    parse_bridge_lines,
)
from .client import GuardSet, TorClient, fetch
from .decoding import CookieJar
from .errors import (
    TorBridgeDiscoveryError,
    TorConnectionError,
    TorDirectoryError,
    TorError,
    TorNetworkError,
    TorOnionError,
    TorProtocolError,
    TorStreamError,
)
from .onion import OnionV3, encode_address, parse_address
from .pool import Channel, CircuitPool
from .post import TorHTTPClient, TorPostClient
from .service import (
    IntroductionPoint,
    OnionService,
    ServiceIdentity,
    TorOnionService,
    build_descriptor,
    build_rendezvous1,
    process_introduce2,
)
from .shared_link import SharedLink, SharedLinkCircuit
from .snowflake import SnowflakeStream
from .snowflake_tunnel import SnowflakeTunnel
from .socks import Socks5Server
from .stream import TorSocket
from .streaming import StreamedResponse
from .webtunnel import WebTunnelStream

__all__ = [
    "TorClient",
    "TorHTTPClient",
    "TorPostClient",
    "TorSocket",
    "CircuitPool",
    "Channel",
    "Socks5Server",
    "SnowflakeStream",
    "SnowflakeTunnel",
    "SharedLink",
    "SharedLinkCircuit",
    "WebTunnelStream",
    "BridgeLine",
    "parse_bridge_line",
    "parse_bridge_lines",
    "load_bridges",
    "default_snowflake_bridge",
    "discover_webtunnel_bridges",
    "StreamedResponse",
    "CookieJar",
    "GuardSet",
    "fetch",
    "OnionV3",
    "encode_address",
    "parse_address",
    "TorOnionService",
    "OnionService",
    "ServiceIdentity",
    "IntroductionPoint",
    "build_descriptor",
    "process_introduce2",
    "build_rendezvous1",
    "TorError",
    "TorBridgeDiscoveryError",
    "TorProtocolError",
    "TorConnectionError",
    "TorDirectoryError",
    "TorNetworkError",
    "TorOnionError",
    "TorStreamError",
]

__version__ = "1.0.0"
