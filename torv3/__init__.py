"""Native Tor v3 client for clearnet and onion HTTP requests."""

from __future__ import annotations

from .client import GuardSet, TorClient, fetch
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
from .post import TorHTTPClient, TorPostClient
from .stream import TorSocket

__all__ = [
    "TorClient",
    "TorHTTPClient",
    "TorPostClient",
    "TorSocket",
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
