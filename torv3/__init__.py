"""Native Tor v3 client for clearnet and onion HTTP requests."""

from __future__ import annotations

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
from .snowflake import SnowflakeStream
from .socks import Socks5Server
from .streaming import StreamedResponse
from .stream import TorSocket

__all__ = [
    "TorClient",
    "TorHTTPClient",
    "TorPostClient",
    "TorSocket",
    "CircuitPool",
    "Channel",
    "Socks5Server",
    "SnowflakeStream",
    "BridgeLine",
    "parse_bridge_line",
    "parse_bridge_lines",
    "load_bridges",
    "default_snowflake_bridge",
    "StreamedResponse",
    "CookieJar",
    "GuardSet",
    "fetch",
    "OnionV3",
    "encode_address",
    "parse_address",
    "TorError",
    "TorProtocolError",
    "TorConnectionError",
    "TorDirectoryError",
    "TorNetworkError",
    "TorOnionError",
    "TorStreamError",
]

__version__ = "1.0.0"
