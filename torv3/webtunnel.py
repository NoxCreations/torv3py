"""Embedded WebTunnel transport: TLS plus a raw-byte HTTP Upgrade.

WebTunnel deliberately resembles an ordinary HTTPS WebSocket request, but it
does **not** use the WebSocket framing protocol.  After the server answers with
``101 Switching Protocols`` the TCP connection carries raw Tor link bytes in
both directions.

The bridge line advertises the real HTTPS endpoint and a secret path::

    webtunnel 192.0.2.10:443 <fingerprint> url=https://example.com/secret

The address in the bridge line is only a placeholder required by the bridge
line format; the URL supplies the web server host, port and secret path.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .errors import TorConnectionError, TorError

if TYPE_CHECKING:  # avoid a bridge -> transport import cycle
    from .bridges import BridgeLine

MAX_UPGRADE_HEADER = 64 * 1024
MAX_UPGRADE_LINES = 256
MAX_UPGRADE_LINE = 8 * 1024
DEFAULT_WEBTUNNEL_PORT = 443


def _has_control(value: str) -> bool:
    return any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value)


@dataclass(frozen=True, slots=True)
class WebTunnelEndpoint:
    """The URL details needed for a WebTunnel connection."""

    url: str
    host: str
    port: int
    path: str
    authority: str

    @property
    def server_name(self) -> str:
        return self.host


def normalize_webtunnel_url(value: str) -> str:
    """Validate and normalize a WebTunnel ``url=`` parameter.

    The bridge database format sometimes omits ``https://``; accept that form
    but store the canonical HTTPS URL.  Credentials and fragments are refused
    because they have no meaning for this transport.
    """
    if not isinstance(value, str) or not value.strip():
        raise TorError("WebTunnel bridge lines need a url=")
    candidate = value.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
        port = parts.port or DEFAULT_WEBTUNNEL_PORT
    except ValueError as exc:
        raise TorError(f"Invalid WebTunnel URL: {exc}") from exc

    if parts.scheme.lower() != "https":
        raise TorError("WebTunnel URL must use https://")
    if parts.username is not None or parts.password is not None:
        raise TorError("WebTunnel URL must not contain credentials")
    if parts.fragment:
        raise TorError("WebTunnel URL must not contain a fragment")

    host = parts.hostname
    if not host or _has_control(host):
        raise TorError("WebTunnel URL has no valid host")
    path = parts.path or "/"
    if not path.startswith("/") or _has_control(path):
        raise TorError("WebTunnel URL has an invalid path")
    if _has_control(parts.query):
        raise TorError("WebTunnel URL has an invalid query")

    authority = f"[{host}]" if ":" in host else host
    if port != DEFAULT_WEBTUNNEL_PORT:
        authority = f"{authority}:{port}"
    path_and_query = path + (f"?{parts.query}" if parts.query else "")
    try:
        authority.encode("ascii")
        path_and_query.encode("ascii")
    except UnicodeEncodeError as exc:
        raise TorError(
            "WebTunnel URL must use ASCII or percent-encoded characters"
        ) from exc
    return f"https://{authority}{path_and_query}"


def parse_webtunnel_endpoint(value: str) -> WebTunnelEndpoint:
    """Return the TLS endpoint for one normalized WebTunnel URL."""
    normalized = normalize_webtunnel_url(value)
    parts = urlsplit(normalized)
    assert parts.hostname is not None
    port = parts.port or DEFAULT_WEBTUNNEL_PORT
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    host = parts.hostname
    authority = f"[{host}]" if ":" in host else host
    if port != DEFAULT_WEBTUNNEL_PORT:
        authority = f"{authority}:{port}"
    return WebTunnelEndpoint(
        url=normalized,
        host=host,
        port=port,
        path=path,
        authority=authority,
    )


def _parse_headers(raw: bytes) -> tuple[int, dict[str, str]]:
    head = raw.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    if not lines:
        raise TorConnectionError("WebTunnel server returned no response headers")
    if len(lines) > MAX_UPGRADE_LINES or any(
        len(line) > MAX_UPGRADE_LINE for line in lines
    ):
        raise TorConnectionError("WebTunnel server sent oversized response headers")
    try:
        status_line = lines[0].decode("latin-1")
        parts = status_line.split(" ", 2)
        status = int(parts[1])
    except (IndexError, UnicodeDecodeError, ValueError) as exc:
        raise TorConnectionError(
            "WebTunnel server returned a malformed status line"
        ) from exc

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        try:
            key = name.decode("ascii").strip().lower()
            headers[key] = value.decode("latin-1").strip()
        except UnicodeDecodeError:
            continue
    return status, headers


class WebTunnelStream:
    """A raw byte stream over a TLS connection upgraded with HTTP/1.1."""

    def __init__(
        self,
        sock: ssl.SSLSocket,
        *,
        endpoint: WebTunnelEndpoint,
        pending: bytes = b"",
        timeout: float = 30.0,
    ) -> None:
        self.sock = sock
        self.endpoint = endpoint
        self._pending = bytearray(pending)
        self.timeout = timeout
        self.eof = False

    @classmethod
    def open(
        cls,
        endpoint: WebTunnelEndpoint,
        *,
        timeout: float = 30.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> "WebTunnelStream":
        """Connect, perform the HTTP Upgrade, and return the raw stream."""
        context = ssl_context or ssl.create_default_context()
        raw: socket.socket | None = None
        tls: ssl.SSLSocket | None = None
        try:
            raw = socket.create_connection((endpoint.host, endpoint.port), timeout=timeout)
            tls = context.wrap_socket(
                raw,
                server_hostname=endpoint.server_name,
                do_handshake_on_connect=True,
            )
            raw = None  # owned by tls now
            tls.settimeout(timeout)
            request = (
                f"GET {endpoint.path} HTTP/1.1\r\n"
                f"Host: {endpoint.authority}\r\n"
                "User-Agent: torv3-python/1.0\r\n"
                "Accept-Encoding: identity\r\n"
                "Connection: Upgrade\r\n"
                "Upgrade: websocket\r\n"
                "\r\n"
            ).encode("ascii")
            tls.sendall(request)

            received = bytearray()
            while b"\r\n\r\n" not in received:
                chunk = tls.recv(4096)
                if not chunk:
                    raise TorConnectionError(
                        "WebTunnel server closed before the HTTP Upgrade response"
                    )
                received += chunk
                if len(received) > MAX_UPGRADE_HEADER:
                    raise TorConnectionError(
                        "WebTunnel server sent an oversized Upgrade response"
                    )

            head, _, pending = bytes(received).partition(b"\r\n\r\n")
            status, headers = _parse_headers(head + b"\r\n\r\n")
            upgrade = headers.get("upgrade", "").lower()
            connection = headers.get("connection", "").lower()
            if status != 101:
                raise TorConnectionError(
                    f"WebTunnel server returned HTTP {status} instead of 101"
                )
            if upgrade != "websocket" or "upgrade" not in {
                token.strip() for token in connection.split(",")
            }:
                raise TorConnectionError(
                    "WebTunnel server did not confirm the HTTP Upgrade"
                )
            tls.settimeout(timeout)
            return cls(tls, endpoint=endpoint, pending=pending, timeout=timeout)
        except TorConnectionError:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()
            raise
        except (OSError, ssl.SSLError) as exc:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()
            raise TorConnectionError(
                f"WebTunnel connection to {endpoint.authority} failed: {exc}"
            ) from exc
        except BaseException:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()
            raise

    def write(self, data: bytes) -> None:
        if not data:
            return
        try:
            self.sock.settimeout(self.timeout)
            self.sock.sendall(data)
        except (OSError, ssl.SSLError) as exc:
            raise TorConnectionError(
                f"WebTunnel write to {self.endpoint.authority} failed: {exc}"
            ) from exc

    def read_available(self, timeout: float) -> bytes | None:
        """Return available bytes, ``None`` on timeout, or ``b""`` at EOF."""
        if self._pending:
            data = bytes(self._pending)
            self._pending.clear()
            return data
        try:
            self.sock.settimeout(max(0.01, timeout))
            data = self.sock.recv(65536)
        except (TimeoutError, socket.timeout):
            return None
        except (OSError, ssl.SSLError) as exc:
            raise TorConnectionError(
                f"WebTunnel read from {self.endpoint.authority} failed: {exc}"
            ) from exc
        if not data:
            self.eof = True
        return data

    def read(self, timeout: float) -> bytes:
        return self.read_available(timeout) or b""

    def close(self) -> None:
        self.eof = True
        try:
            self.sock.close()
        except OSError:
            pass


def webtunnel_stream(
    bridge: "BridgeLine",
    *,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
) -> WebTunnelStream:
    """Open a WebTunnel stream for *bridge*."""
    url = bridge.webtunnel_url()
    endpoint = parse_webtunnel_endpoint(url)
    return WebTunnelStream.open(
        endpoint, timeout=timeout, ssl_context=ssl_context
    )


__all__ = [
    "WebTunnelEndpoint",
    "WebTunnelStream",
    "normalize_webtunnel_url",
    "parse_webtunnel_endpoint",
    "webtunnel_stream",
]
