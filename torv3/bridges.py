"""Bridge lines and the embedded transport that reaches a bridge.

A bridge line is what a user is handed instead of a consensus entry::

    Bridge obfs4 192.0.2.10:443 4C17FB532E20B2A8AC199441ECD2B0177B39E4B1 \
        cert=... iat-mode=0
    Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
        url=https://snowflake-broker.torproject.net/ ice=stun:...

This module parses either form, keeps the transport parameters, and opens a
byte stream to the bridge's ORPort.  Only transports implemented inside this
package are accepted: ``direct`` (a plain TCP bridge), ``snowflake``, whose
WebRTC stack lives in :mod:`torv3.snowflake`, and ``webtunnel``, whose TLS and
raw-byte HTTP Upgrade client lives in :mod:`torv3.webtunnel`.  Requiring an
external binary (obfs4proxy, snowy) is deliberately not supported.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

from .errors import TorError
from .transport import SocketStream
from .webtunnel import normalize_webtunnel_url

DEFAULT_SNOWFLAKE_BROKER = "https://snowflake-broker.torproject.net/"
DEFAULT_SNOWFLAKE_ICE = (
    "stun:stun.l.google.com:19302",
    "stun:stun.antisip.com:3478",
    "stun:stun.voip.blackberry.com:3478",
    "stun:stun.nextcloud.com:3478",
    "stun:stun.sipnet.ru:3478",
)
# Tor's public Snowflake bridge: the address is a placeholder, because the
# Snowflake data channel already terminates at the bridge's ORPort.
SNOWFLAKE_BRIDGE_FINGERPRINT = "2B280B23E1107BB62ABFC40DDCC8824814F80A72"
_TRANSPORT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
_FINGERPRINT = re.compile(r"[0-9A-Fa-f]{40}")


def normalize_fingerprint(value: str | None) -> str | None:
    """Return 40 upper-case hex digits, or ``None`` for an absent/odd value."""
    if not value:
        return None
    compact = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(compact) != 40:
        return None
    return compact.upper()


def split_host_port(value: str) -> tuple[str, int]:
    """Split ``host:port`` or ``[v6]:port``."""
    host, separator, port_text = value.rpartition(":")
    if not separator or not host or not port_text:
        raise TorError(f"Bridge address must be HOST:PORT, got {value!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        port = int(port_text)
    except ValueError as exc:
        raise TorError(f"Bridge port is not a number: {port_text!r}") from exc
    if not 0 < port < 65536:
        raise TorError(f"Bridge port is out of range: {port}")
    if not host or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in host):
        raise TorError(f"Invalid bridge host: {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "/" in host or not re.fullmatch(r"[A-Za-z0-9._-]+", host):
            raise TorError(f"Invalid bridge host: {host!r}") from None
    return host, port


@dataclass(slots=True)
class BridgeLine:
    """One parsed bridge, with its transport parameters."""

    transport: str | None
    address: str
    port: int
    fingerprint: str | None = None
    params: dict[str, str] = field(default_factory=dict)
    raw: str = ""

    @property
    def method(self) -> str:
        return self.transport or "direct"

    @property
    def endpoint(self) -> str:
        display = f"[{self.address}]" if ":" in self.address else self.address
        return f"{display}:{self.port}"

    def ice_servers(self) -> tuple[str, ...]:
        value = self.params.get("ice", "")
        servers = tuple(item.strip() for item in value.split(",") if item.strip())
        return servers or DEFAULT_SNOWFLAKE_ICE

    def broker_url(self) -> str:
        return self.params.get("url") or DEFAULT_SNOWFLAKE_BROKER

    def webtunnel_url(self) -> str:
        """Return the validated HTTPS URL for a WebTunnel bridge."""
        return normalize_webtunnel_url(self.params.get("url", ""))

    def __str__(self) -> str:
        return self.raw or f"{self.method} {self.endpoint} {self.fingerprint or ''}".strip()


def parse_bridge_line(line: str) -> BridgeLine:
    """Parse one ``Bridge ...`` line (the ``Bridge`` prefix is optional)."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        raise TorError("Empty bridge line")
    tokens = raw.split()
    if tokens and tokens[0].lower() == "bridge":
        tokens = tokens[1:]
    if not tokens:
        raise TorError("Bridge line has no address")

    transport: str | None = None
    first = tokens.pop(0)
    if _looks_like_address(first):
        address, port = split_host_port(first)
    else:
        if not _TRANSPORT.fullmatch(first):
            raise TorError(f"Invalid bridge transport name: {first!r}")
        transport = first.lower()
        if transport == "direct":
            transport = None
        if not tokens:
            raise TorError(f"Bridge line for {first} has no address")
        address, port = split_host_port(tokens.pop(0))

    fingerprint: str | None = None
    params: dict[str, str] = {}
    for token in tokens:
        if "=" in token:
            name, value = token.split("=", 1)
            if not name or "=" in name:
                raise TorError(f"Malformed bridge parameter: {token!r}")
            params[name.lower()] = value
            continue
        if fingerprint is None and _FINGERPRINT.fullmatch(token):
            fingerprint = token.upper()
            continue
        raise TorError(f"Unexpected bridge line token: {token!r}")

    if fingerprint is None:
        fingerprint = normalize_fingerprint(params.pop("fingerprint", None))
    else:
        params.pop("fingerprint", None)

    if transport == "webtunnel":
        if fingerprint is None:
            raise TorError("WebTunnel bridge lines need a 40-hex fingerprint")
        try:
            params["url"] = normalize_webtunnel_url(params.get("url", ""))
        except TorError as exc:
            raise TorError(f"Invalid WebTunnel bridge line: {exc}") from exc

    return BridgeLine(
        transport=transport,
        address=address,
        port=port,
        fingerprint=fingerprint,
        params=params,
        raw=raw,
    )


def _looks_like_address(token: str) -> bool:
    if token.startswith("["):
        return token.endswith("]") or "]" in token
    return token.count(":") == 1 and token.rsplit(":", 1)[1].isdigit()


def parse_bridge_lines(text: str) -> list[BridgeLine]:
    """Parse a bridge database (one line per bridge, ``#`` comments allowed)."""
    bridges: list[BridgeLine] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            bridges.append(parse_bridge_line(stripped))
        except TorError as exc:
            raise TorError(f"Bridge database line {number}: {exc}") from exc
    return bridges


def load_bridges(path: str) -> list[BridgeLine]:
    """Read bridges from *path* (``bridges.txt``-style, mode 0600 expected)."""
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise TorError(f"Cannot read bridge file {path}: {exc}") from exc
    return parse_bridge_lines(text)


def normalize_bridges(value) -> list[BridgeLine]:
    """Accept strings, bridge lines, lists, or ``None``."""
    if value is None:
        return []
    if isinstance(value, (str, BridgeLine)):
        value = [value]
    bridges: list[BridgeLine] = []
    for item in value:
        if isinstance(item, BridgeLine):
            bridges.append(item)
        elif isinstance(item, str):
            for line in item.splitlines() or [item]:
                if line.strip():
                    bridges.append(parse_bridge_line(line))
        else:
            raise TorError(f"Not a bridge line: {item!r}")
    return bridges


def default_snowflake_bridge() -> BridgeLine:
    """Tor's public Snowflake bridge, reached through the embedded client."""
    return BridgeLine(
        transport="snowflake",
        address="192.0.2.3",
        port=80,
        fingerprint=SNOWFLAKE_BRIDGE_FINGERPRINT,
        params={"url": DEFAULT_SNOWFLAKE_BROKER},
        raw=(
            f"Bridge snowflake 192.0.2.3:80 {SNOWFLAKE_BRIDGE_FINGERPRINT} "
            f"url={DEFAULT_SNOWFLAKE_BROKER}"
        ),
    )


def bridge_stream(
    bridge: BridgeLine,
    timeout: float = 30.0,
    *,
    ssl_context=None,
):
    """Open a byte stream to the bridge's ORPort through its transport.

    The returned object has ``write``/``read_available``/``close``, the same
    interface the TLS link layer uses for a plain socket or a circuit stream.
    ``ssl_context`` is primarily for a loopback test; production WebTunnel
    uses the system trust store.
    """
    method = bridge.method
    if method == "direct":
        try:
            sock = socket.create_connection(
                (bridge.address, bridge.port), timeout=timeout
            )
        except OSError as exc:
            raise TorError(
                f"Cannot reach bridge {bridge.endpoint}: {exc}"
            ) from exc
        return SocketStream(sock)

    if method == "snowflake":
        from .snowflake_tunnel import SnowflakeTunnel

        return SnowflakeTunnel(
            broker_url=bridge.broker_url(),
            fingerprint=bridge.fingerprint,
            ice_servers=bridge.ice_servers(),
            timeout=timeout,
        )

    if method == "webtunnel":
        from .webtunnel import webtunnel_stream

        return webtunnel_stream(
            bridge, timeout=timeout, ssl_context=ssl_context
        )

    raise TorError(
        f"Bridge transport {method!r} is not embedded; this client only runs "
        "transports implemented in Python (direct, snowflake, webtunnel)"
    )
