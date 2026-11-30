"""One persistent bridge connection and directory circuit.

The bridge descriptor, authority certificates, consensus and microdescriptors
are all fetched over the same ``BEGIN_DIR`` stream family.  Keeping one
transport (for Snowflake, one WebRTC peer connection) and one one-hop
``CREATE_FAST`` circuit alive avoids paying the broker/ICE handshake and the
circuit build for every document.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from .bridges import BridgeLine, bridge_stream
from .circuit import Circuit
from .directory import RelayInfo, parse_http_response
from .errors import (
    TorConnectionError,
    TorDirectoryError,
    TorError,
    TorProtocolError,
    TorStreamError,
)
from .link import LinkSession

MAX_BRIDGE_RESPONSE = 20 * 1024 * 1024


class BridgeSession:
    """A reusable byte-stream connection and one-hop circuit to a bridge."""

    def __init__(
        self,
        bridge: BridgeLine,
        *,
        timeout: float = 30.0,
        connector: Callable[[], Circuit] | None = None,
    ) -> None:
        self.bridge = bridge
        self.timeout = timeout
        self._connector = connector
        self._lock = threading.RLock()
        self._circuit: Circuit | None = None
        self._closed = False
        self.requests = 0

    @property
    def circuit(self) -> Circuit | None:
        return self._circuit

    def _open(self) -> Circuit:
        if self._connector is not None:
            return self._connector()

        stream = bridge_stream(self.bridge, timeout=self.timeout)
        try:
            link = LinkSession.from_stream(
                stream,
                self.bridge.address,
                self.bridge.port,
                timeout=self.timeout,
            )
            link.negotiate(None, timeout=self.timeout)
            fingerprint = self.bridge.fingerprint or "0" * 40
            placeholder = RelayInfo(
                nickname="bridge",
                fingerprint=fingerprint,
                identity_digest=bytes.fromhex(fingerprint),
                address=self.bridge.address,
                or_port=self.bridge.port,
                dir_port=0,
                flags=[],
            )
            return Circuit.create_fast(link, placeholder, timeout=self.timeout)
        except BaseException:
            stream.close()
            raise

    def request(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        max_bytes: int = MAX_BRIDGE_RESPONSE,
    ) -> bytes:
        """GET one directory document over the persistent circuit."""
        with self._lock:
            if self._closed:
                raise TorConnectionError("Bridge session is closed")
            if self._circuit is None or self._circuit.closed:
                self._circuit = self._open()
            self.requests += 1
            try:
                return self._exchange(
                    self._circuit,
                    path,
                    headers or {},
                    self.timeout if timeout is None else timeout,
                    max_bytes,
                )
            except (TorConnectionError, TorProtocolError, TorStreamError, OSError):
                # A broken link must not be handed to the next document.
                self.close()
                raise

    def _exchange(
        self,
        circuit: Circuit,
        path: str,
        headers: dict[str, str],
        timeout: float,
        max_bytes: int,
    ) -> bytes:
        extra = "".join(
            f"{name}: {value}\r\n" for name, value in headers.items()
        )
        request = (
            f"GET {path} HTTP/1.0\r\n"
            f"Host: {self.bridge.endpoint}\r\n"
            "User-Agent: torv3-python/1.0\r\n"
            "Accept-Encoding: identity\r\n"
            f"{extra}"
            "Connection: close\r\n\r\n"
        ).encode()

        stream_id = circuit.begin_stream("", 0, begin_dir=True, timeout=timeout)
        try:
            circuit.send_data(stream_id, request)
            raw = bytearray()
            header_end = -1
            body_length: int | None = None
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and len(raw) < max_bytes:
                try:
                    chunk = circuit.read_stream_data(
                        stream_id, max(0.25, deadline - time.monotonic())
                    )
                except TorStreamError:
                    break
                if not chunk:
                    continue
                raw += chunk
                if header_end < 0:
                    position = raw.find(b"\r\n\r\n")
                    if position >= 0:
                        header_end = position + 4
                        parsed_head = parse_http_response(bytes(raw[:header_end]))
                        length = (
                            parsed_head["headers"].get("content-length") or [None]
                        )[0]
                        if length is not None and str(length).isdigit():
                            body_length = int(length)
                if (
                    body_length is not None
                    and header_end >= 0
                    and len(raw) - header_end >= body_length
                ):
                    break
        finally:
            try:
                circuit.close_stream(stream_id)
            except TorError:
                pass

        if not raw:
            raise TorConnectionError("Bridge returned no directory response")
        response = parse_http_response(bytes(raw))
        if response["status"] != 200:
            # 304 is a normal answer to X-Or-Diff-From-Consensus and must not
            # tear down the circuit.
            raise TorDirectoryError(
                f"Bridge returned HTTP {response['status']} for {path}"
            )
        if not response["body"]:
            raise TorDirectoryError("Bridge returned an empty directory response")
        return response["body"]

    def close(self) -> None:
        with self._lock:
            self._closed = True
            circuit, self._circuit = self._circuit, None
        if circuit is not None:
            circuit.close()
