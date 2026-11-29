"""Adapters between a Tor circuit, byte streams, and TLS."""

from __future__ import annotations

import socket
import ssl
import time
from typing import TYPE_CHECKING

from .errors import TorConnectionError, TorStreamError

if TYPE_CHECKING:  # avoid importing circuit -> link -> transport at runtime
    from .circuit import Circuit


class CircuitStream:
    """One Tor stream exposed as a byte stream."""

    def __init__(self, circuit: Circuit, stream_id: int) -> None:
        self.circuit = circuit
        self.stream_id = stream_id

    def write(self, data: bytes) -> None:
        self.circuit.send_data(self.stream_id, data)

    def read(self, timeout: float) -> bytes:
        data = self.circuit.read_stream_data_if_available(self.stream_id, max(0.01, timeout))
        return data or b""

    def close(self) -> None:
        self.circuit.close_stream(self.stream_id)


class SocketStream:
    """A plain TCP socket exposed like a circuit stream.

    ``read_available`` returns ``None`` when the timeout expires and ``b""``
    only at end of stream, which the link layer needs to tell a quiet relay
    from a closed one.
    """

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.eof = False

    def write(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise TorConnectionError(f"Failed to write to the relay connection: {exc}") from exc

    def read_available(self, timeout: float) -> bytes | None:
        try:
            self.sock.settimeout(max(0.01, timeout))
            data = self.sock.recv(65536)
        except (TimeoutError, socket.timeout):
            return None
        except OSError as exc:
            raise TorConnectionError(f"Failed to read from the relay connection: {exc}") from exc
        if not data:
            self.eof = True
        return data

    def read(self, timeout: float) -> bytes:
        return self.read_available(timeout) or b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class TLSStream:
    """TLS over a byte stream using an SSL memory BIO."""

    def __init__(self, transport: CircuitStream, host: str, verify: bool, timeout: float) -> None:
        self.transport = transport
        self.host = host
        self.timeout = timeout
        if verify:
            self.context = ssl.create_default_context()
        else:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE

        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.ssl_object = self.context.wrap_bio(
            self.incoming,
            self.outgoing,
            server_side=False,
            server_hostname=host if verify else None,
        )
        self.eof = False
        self._handshake()

    def _flush(self) -> None:
        data = self.outgoing.read()
        if data:
            self.transport.write(data)

    def _pump(self, timeout: float) -> None:
        data = self.transport.read(timeout)
        if not data:
            return
        self.incoming.write(data)

    def _handshake(self) -> None:
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                self.ssl_object.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                if time.monotonic() >= deadline:
                    raise TorConnectionError(f"TLS handshake with {self.host} timed out")
                self._pump(max(0.05, deadline - time.monotonic()))
            except ssl.SSLWantWriteError:
                self._flush()
            except ssl.SSLError as exc:
                raise TorConnectionError(f"TLS handshake with {self.host} failed: {exc}") from exc

    def write(self, data: bytes) -> None:
        deadline = time.monotonic() + self.timeout
        view = memoryview(data)
        while view:
            try:
                written = self.ssl_object.write(view)
                view = view[written:]
                self._flush()
            except ssl.SSLWantWriteError:
                self._flush()
            except ssl.SSLWantReadError:
                self._flush()
                if time.monotonic() >= deadline:
                    raise TorConnectionError(f"TLS write to {self.host} timed out")
                self._pump(max(0.05, deadline - time.monotonic()))
            except ssl.SSLError as exc:
                raise TorConnectionError(f"TLS write to {self.host} failed: {exc}") from exc

    def read_available(self, timeout: float) -> bytes | None:
        """Return available plaintext, ``b""`` at EOF, or ``None`` on timeout."""
        deadline = time.monotonic() + max(0.01, timeout)
        while True:
            try:
                data = self.ssl_object.read(16384)
                self._flush()
                if not data:
                    self.eof = True
                return data
            except ssl.SSLWantReadError:
                self._flush()
                if time.monotonic() >= deadline:
                    return None
                self._pump(max(0.05, deadline - time.monotonic()))
            except ssl.SSLWantWriteError:
                self._flush()
                if time.monotonic() >= deadline:
                    return None
            except ssl.SSLZeroReturnError:
                self.eof = True
                return b""
            except ssl.SSLError as exc:
                raise TorStreamError(f"TLS read from {self.host} failed: {exc}") from exc

    def read(self, timeout: float) -> bytes:
        return self.read_available(timeout) or b""

    def close(self) -> None:
        try:
            self.ssl_object.unwrap()
        except (ssl.SSLError, ValueError):
            pass
        try:
            self._flush()
        except TorStreamError:
            pass
