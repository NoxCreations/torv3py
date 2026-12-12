"""TLS link session to a Tor relay (tor-spec §4)."""

from __future__ import annotations

import socket
import struct
import time

from .cells import Cell, Commands
from .certs import verify_link_certs
from .errors import TorConnectionError, TorProtocolError
from .transport import SocketStream, TLSStream


class LinkSession:
    """A TLS connection speaking the Tor link protocol.

    The underlying byte stream may be a plain TCP socket (``connect``), a
    circuit stream, or an embedded pluggable transport such as Snowflake
    (``from_stream``); the link protocol is identical in every case.
    """

    def __init__(self, stream, address: str, port: int) -> None:
        self.stream = stream
        self.peer_address = address
        self.peer_port = port
        self.link_version = 0
        self.circ_id_width = 2
        self.timeout = 15.0
        self._buffer = bytearray()

    @classmethod
    def connect(cls, address: str, port: int, timeout: float = 15.0) -> "LinkSession":
        try:
            raw = socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            raise TorConnectionError(
                f"Unable to open TLS connection to {address}:{port} ({exc})"
            ) from exc
        return cls.from_stream(SocketStream(raw), address, port, timeout)

    @classmethod
    def from_stream(
        cls, stream, address: str, port: int, timeout: float = 15.0
    ) -> "LinkSession":
        """TLS-wrap an arbitrary byte stream and return a link session."""
        try:
            tls = TLSStream(stream, address, verify=False, timeout=timeout)
        except BaseException:
            stream.close()
            raise
        session = cls(tls, address, port)
        session.timeout = timeout
        return session

    def recv_exact(self, n: int) -> bytes:
        chunks: list[bytes] = []
        remaining = n
        while remaining:
            if self._buffer:
                take = bytes(self._buffer[:remaining])
                del self._buffer[: len(take)]
                chunks.append(take)
                remaining -= len(take)
                continue
            data = self.stream.read_available(self.timeout)
            if data is None:
                raise TimeoutError("Timed out reading cell data")
            if not data:
                raise TorConnectionError("Connection closed while reading cell data")
            if len(data) > remaining:
                self._buffer += data[remaining:]
                data = data[:remaining]
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)

    def send_raw(self, data: bytes) -> None:
        try:
            self.stream.write(data)
        except OSError as exc:
            raise TorConnectionError(f"Failed to write to relay connection: {exc}") from exc

    def send_cell(self, cell: Cell) -> None:
        self.send_raw(cell.encode(self.circ_id_width))

    def read_cell(self, timeout: float = 15.0) -> Cell:
        self.timeout = max(0.1, timeout)
        return Cell.read(self, self.circ_id_width)

    def negotiate(
        self, expected_ed25519_id: bytes | None = None, timeout: float = 30.0
    ) -> None:
        payload = b"".join(struct.pack(">H", version) for version in Commands.LINK_VERSIONS)
        self.send_raw(Cell(0, Commands.VERSIONS, payload, True).encode(2))

        deadline = time.monotonic() + timeout
        saw_netinfo = False
        certs_payload = b""
        peer_versions: list[int] | None = None

        while time.monotonic() < deadline:
            try:
                cell = self.read_cell(max(0.1, deadline - time.monotonic()))
            except TimeoutError:
                break

            if cell.command == Commands.VERSIONS:
                if peer_versions is None:
                    peer_versions = self._parse_versions(cell.payload)
                    common = sorted(set(Commands.LINK_VERSIONS) & set(peer_versions))
                    if not common:
                        raise TorProtocolError("No common link protocol version with relay")
                    self.link_version = common[-1]
                    self.circ_id_width = 4 if self.link_version >= 4 else 2
                continue

            if cell.command == Commands.NETINFO:
                saw_netinfo = True
                break

            if cell.command == Commands.CERTS:
                certs_payload += cell.payload
                continue

            if cell.command == Commands.DESTROY:
                raise TorConnectionError("Relay sent DESTROY during handshake")

        if self.link_version == 0:
            raise TorProtocolError("Relay did not send VERSIONS")
        if not saw_netinfo:
            raise TorProtocolError("Relay did not send NETINFO")

        if expected_ed25519_id is not None:
            if not certs_payload:
                raise TorProtocolError("Relay did not present link certificates")
            if not verify_link_certs(certs_payload, expected_ed25519_id):
                raise TorProtocolError(
                    "Relay link certificate is not signed by the expected identity"
                )

        self.send_cell(
            Cell.fixed(
                0,
                Commands.NETINFO,
                struct.pack(">I", int(time.time()) & 0xFFFFFFFF)
                + b"\x04\x04"
                + b"\x00\x00\x00\x00"
                + b"\x00",
            )
        )

    @staticmethod
    def _parse_versions(payload: bytes) -> list[int]:
        if len(payload) % 2:
            raise TorProtocolError("Malformed VERSIONS cell (odd length)")
        return [
            struct.unpack(">H", payload[index : index + 2])[0]
            for index in range(0, len(payload), 2)
        ]

    def close(self) -> None:
        try:
            self.stream.close()
        except OSError:
            pass
