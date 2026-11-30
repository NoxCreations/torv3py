"""Turbo Tunnel framing for the embedded Snowflake transport.

Current Snowflake servers expect a Turbo Tunnel session on top of the WebRTC
data channel: the client first sends an 8-byte magic token and an 8-byte client
ID, then carries length-prefixed KCP packets, with an smux stream inside KCP.
The Tor link protocol runs over that smux stream.

``SnowflakeStream`` in :mod:`torv3.snowflake` remains the raw WebRTC data
channel used by the loopback test.  This module adds the session layer used by
real Snowflake bridges.
"""

from __future__ import annotations

import secrets
import struct
import threading
import time

from .errors import TorConnectionError
from .snowflake import SnowflakeStream

TURBO_TOKEN = bytes((0x12, 0x93, 0x60, 0x5D, 0x27, 0x81, 0x75, 0xF5))

SMUX_VERSION = 2
SMUX_SYN = 0
SMUX_FIN = 1
SMUX_PSH = 2
SMUX_NOP = 3
SMUX_UPD = 4
SMUX_STREAM_ID = 2
SMUX_WINDOW = 1 << 20
SMUX_HEADER = struct.Struct("<BBHI")

MAX_KCP_PAYLOAD = 1400
MAX_STREAM_CHUNK = 16 * 1024


def encode_encapsulation(data: bytes) -> bytes:
    """Encode one Turbo Tunnel data frame.

    Length prefixes use the Snowflake ``dcxxxxxx`` format: ``d`` says data
    (not padding), and ``c`` says another length byte follows.
    """
    length = len(data)
    if length <= 0x3F:
        return bytes((0x80 | length,)) + data
    if length <= 0x3FFF:
        return bytes(
            (0xC0 | ((length >> 7) & 0x3F), length & 0x7F)
        ) + data
    if length <= 0xFFFFF:
        return bytes(
            (
                0xC0 | ((length >> 14) & 0x3F),
                0x80 | ((length >> 7) & 0x7F),
                length & 0x7F,
            )
        ) + data
    raise ValueError("Snowflake encapsulation frame is too long")


class SnowflakeTunnel:
    """A Tor byte stream over Snowflake's Turbo Tunnel (KCP + smux)."""

    def __init__(
        self,
        broker_url: str,
        fingerprint: str | None = None,
        ice_servers: tuple[str, ...] | list[str] = (),
        timeout: float = 30.0,
        broker_timeout: float = 15.0,
    ) -> None:
        try:
            from kcp import KCP
        except ImportError as exc:
            raise TorConnectionError(
                "Snowflake Turbo Tunnel needs the optional kcp package "
                "(pip install 'torv3[snowflake]')"
            ) from exc

        self._raw = SnowflakeStream(
            broker_url=broker_url,
            fingerprint=fingerprint,
            ice_servers=ice_servers,
            timeout=timeout,
            broker_timeout=broker_timeout,
        )
        self._kcp = KCP(
            conv_id=0,
            max_transmission=MAX_KCP_PAYLOAD,
            no_delay=True,
            update_interval=10,
            resend_count=2,
            no_congestion_control=True,
            send_window_size=65535,
            receive_window_size=65535,
        )
        self._kcp.include_outbound_handler(self._outbound)
        self._lock = threading.RLock()
        self._cond = threading.Condition()
        self._raw_buffer = bytearray()
        self._smux_buffer = bytearray()
        self._data = bytearray()
        self._consumed = 0
        self._eof = False
        self._closed = False
        self._error: BaseException | None = None
        self._reader = threading.Thread(
            target=self._read_loop, name="torv3-snowflake-tunnel-reader", daemon=True
        )
        self._updater = threading.Thread(
            target=self._update_loop, name="torv3-snowflake-tunnel-kcp", daemon=True
        )
        try:
            # Opt into Turbo Tunnel mode before the first KCP packet.
            self._raw.write(TURBO_TOKEN + secrets.token_bytes(8))
            self._reader.start()
            self._updater.start()
            self._smux(SMUX_SYN, b"")
        except BaseException:
            self.close()
            raise

    # -- outbound ---------------------------------------------------------

    def _outbound(self, _kcp, data: bytes) -> None:
        try:
            with self._lock:
                self._raw.write(encode_encapsulation(data))
        except BaseException as exc:  # noqa: BLE001 - KCP callback boundary
            self._set_error(exc)

    def _smux(self, command: int, data: bytes) -> None:
        header = SMUX_HEADER.pack(
            SMUX_VERSION, command, len(data), SMUX_STREAM_ID
        )
        with self._lock:
            if self._closed:
                raise TorConnectionError("Snowflake tunnel is closed")
            self._kcp.enqueue(header + data)
            self._kcp.flush()

    def write(self, data: bytes) -> None:
        with self._cond:
            if self._closed:
                raise TorConnectionError("Snowflake tunnel is closed")
            if self._error is not None:
                raise TorConnectionError(
                    f"Snowflake tunnel failed: {self._error}"
                ) from self._error
        for start in range(0, len(data), MAX_STREAM_CHUNK):
            self._smux(SMUX_PSH, data[start : start + MAX_STREAM_CHUNK])

    # -- inbound ----------------------------------------------------------

    def _read_loop(self) -> None:
        try:
            while not self._closed:
                chunk = self._raw.read_available(0.2)
                if chunk is None:
                    continue
                if chunk == b"":
                    break
                self._raw_buffer += chunk
                self._parse_encapsulation()
                self._drain_kcp()
        except BaseException as exc:  # noqa: BLE001 - surface on next read
            self._set_error(exc)
        finally:
            with self._cond:
                self._eof = True
                self._cond.notify_all()

    def _update_loop(self) -> None:
        try:
            while not self._closed:
                with self._lock:
                    self._kcp.update()
                    self._kcp.flush()
                self._drain_kcp()
                time.sleep(0.01)
        except BaseException as exc:  # noqa: BLE001 - surface on next read
            self._set_error(exc)

    def _parse_encapsulation(self) -> None:
        while self._raw_buffer:
            first = self._raw_buffer[0]
            is_data = bool(first & 0x80)
            more = bool(first & 0x40)
            length = first & 0x3F
            offset = 1
            while more:
                if offset >= len(self._raw_buffer):
                    return
                byte = self._raw_buffer[offset]
                offset += 1
                more = bool(byte & 0x80)
                length = (length << 7) | (byte & 0x7F)
            if len(self._raw_buffer) < offset + length:
                return
            payload = bytes(self._raw_buffer[offset : offset + length])
            del self._raw_buffer[: offset + length]
            if is_data:
                with self._lock:
                    self._kcp.receive(payload)

    def _drain_kcp(self) -> None:
        while True:
            with self._lock:
                if not self._kcp.next_packet_available:
                    return
                packet = bytes(self._kcp.get_received())
            self._parse_smux(packet)

    def _parse_smux(self, payload: bytes) -> None:
        self._smux_buffer += payload
        while len(self._smux_buffer) >= SMUX_HEADER.size:
            version, command, length, stream_id = SMUX_HEADER.unpack(
                self._smux_buffer[: SMUX_HEADER.size]
            )
            if len(self._smux_buffer) < SMUX_HEADER.size + length:
                return
            body = bytes(
                self._smux_buffer[
                    SMUX_HEADER.size : SMUX_HEADER.size + length
                ]
            )
            del self._smux_buffer[: SMUX_HEADER.size + length]
            if version != SMUX_VERSION or stream_id != SMUX_STREAM_ID:
                continue
            if command == SMUX_PSH:
                with self._cond:
                    self._data += body
                    self._cond.notify_all()
            elif command == SMUX_FIN:
                with self._cond:
                    self._eof = True
                    self._cond.notify_all()

    def _set_error(self, exc: BaseException) -> None:
        with self._cond:
            if self._error is None:
                self._error = exc
            self._cond.notify_all()

    def _send_window_update(self) -> None:
        payload = struct.pack("<II", self._consumed, SMUX_WINDOW)
        try:
            self._smux(SMUX_UPD, payload)
        except TorConnectionError:
            pass

    def read_available(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + max(0.01, timeout)
        with self._cond:
            while not self._data and not self._eof and self._error is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)
            if not self._data:
                if self._error is not None:
                    raise TorConnectionError(
                        f"Snowflake tunnel failed: {self._error}"
                    ) from self._error
                if self._eof:
                    return b""
                return None
            data = bytes(self._data)
            self._data.clear()
            self._consumed += len(data)
        self._send_window_update()
        return data

    def read(self, timeout: float) -> bytes:
        return self.read_available(timeout) or b""

    def close(self) -> None:
        try:
            self._smux(SMUX_FIN, b"")
        except (TorConnectionError, OSError):
            pass
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        self._raw.close()
        for thread in (self._reader, self._updater):
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=2.0)
