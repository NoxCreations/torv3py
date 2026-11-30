"""Raw byte streams over a Tor circuit: TCP connections and DNS lookups.

Tor relays forward TCP streams (``RELAY_BEGIN``/``RELAY_DATA``) and answer
hostname lookups (``RELAY_RESOLVE``/``RELAY_RESOLVED``).  They do **not**
forward UDP datagrams: the datagram commands are reserved for prop339, which
is not deployed, so a UDP socket cannot be tunnelled.  ``parse_resolve_response``
covers the part of that space Tor does provide -- resolving names through an
exit relay instead of the local resolver.
"""

from __future__ import annotations

import socket
import time

from .circuit import Circuit, format_addr_port
from .errors import TorError, TorStreamError

# RELAY_END reason codes (tor-spec §6.3, closing-streams).
REASON_MISC = 1
REASON_RESOLVEFAILED = 2
REASON_CONNECTREFUSED = 3
REASON_EXITPOLICY = 4
REASON_DESTROY = 5
REASON_DONE = 6
REASON_TIMEOUT = 7
REASON_NOROUTE = 8
REASON_HIBERNATING = 9
REASON_INTERNAL = 10
REASON_RESOURCELIMIT = 11
REASON_CONNRESET = 12
REASON_TORPROTOCOL = 13
REASON_NOTDIRECTORY = 14

REASON_NAMES = {
    REASON_MISC: "misc",
    REASON_RESOLVEFAILED: "resolve failed",
    REASON_CONNECTREFUSED: "connection refused",
    REASON_EXITPOLICY: "exit policy refused the target",
    REASON_DESTROY: "circuit destroyed",
    REASON_DONE: "done",
    REASON_TIMEOUT: "timeout",
    REASON_NOROUTE: "no route",
    REASON_HIBERNATING: "relay hibernating",
    REASON_INTERNAL: "internal error",
    REASON_RESOURCELIMIT: "resource limit",
    REASON_CONNRESET: "connection reset",
    REASON_TORPROTOCOL: "protocol error",
    REASON_NOTDIRECTORY: "not a directory",
}

# Reasons where another exit may still succeed.  RESOLVEFAILED, EXITPOLICY,
# NOTDIRECTORY and TORPROTOCOL are answers about the target or the relay itself
# and would only waste a circuit on retry.
RETRYABLE_REASONS = frozenset(
    {
        REASON_MISC,
        REASON_CONNECTREFUSED,
        REASON_TIMEOUT,
        REASON_NOROUTE,
        REASON_HIBERNATING,
        REASON_INTERNAL,
        REASON_RESOURCELIMIT,
        REASON_CONNRESET,
    }
)


def is_retryable(reason: int | None) -> bool:
    """Whether a RELAY_END reason is worth retrying on a different exit."""
    return reason in RETRYABLE_REASONS

# RELAY_RESOLVED answer types (tor-spec §6.4).
ANSWER_HOSTNAME = 0x00
ANSWER_IPV4 = 0x04
ANSWER_IPV6 = 0x06
ANSWER_ERROR_TRANSIENT = 0xF0
ANSWER_ERROR_NONTRANSIENT = 0xF1

MAX_RESOLVE_BYTES = 64 * 1024
MAX_RESOLVE_ANSWERS = 64
MAX_RESOLVE_HOSTNAME = 255


def describe_reason(reason: int) -> str:
    return REASON_NAMES.get(reason, f"reason {reason}")


class TorSocket:
    """A TCP byte stream carried by one stream on one Tor circuit.

    The socket owns its circuit: closing it closes the stream and the circuit.
    ``recv`` matches ``socket.socket`` semantics -- it returns ``b""`` once the
    peer closes the stream and raises ``TimeoutError`` when the timeout
    expires.
    """

    def __init__(
        self,
        circuit: Circuit,
        stream_id: int,
        host: str,
        port: int,
        timeout: float | None = None,
        on_close=None,
    ) -> None:
        self.circuit = circuit
        self.stream_id = stream_id
        self.host = host
        self.port = port
        self.timeout = timeout
        self.on_close = on_close
        self.closed = False

    def __enter__(self) -> "TorSocket":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<TorSocket {self.endpoint} stream={self.stream_id} {state}>"

    @property
    def endpoint(self) -> str:
        return format_addr_port(self.host, self.port)

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout

    def gettimeout(self) -> float | None:
        return self.timeout

    def sendall(self, data: bytes | bytearray | memoryview) -> None:
        if self.closed:
            raise TorStreamError("Socket is closed")
        payload = bytes(data)
        if not payload:
            return
        self.circuit.send_data(self.stream_id, payload)

    def send(self, data: bytes | bytearray | memoryview) -> int:
        payload = bytes(data)
        self.sendall(payload)
        return len(payload)

    def recv(self, bufsize: int = 65536) -> bytes:
        if self.closed:
            raise TorStreamError("Socket is closed")
        if bufsize <= 0:
            raise ValueError("bufsize must be positive")

        timeout = 30.0 if self.timeout is None else self.timeout
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out reading from {self.endpoint}")
            try:
                # Poll briefly so a writer on another thread can acquire the
                # circuit I/O lock; blocking for the whole deadline would
                # starve the SOCKS/duplex sender and stall TLS handshakes.
                chunk = self.circuit.read_stream_data_if_available(
                    self.stream_id, min(remaining, 0.1)
                )
            except TorStreamError as exc:
                if exc.reason == REASON_DONE:
                    return b""
                raise TorStreamError(
                    f"Stream to {self.endpoint} closed: {describe_reason(exc.reason)}",
                    exc.reason,
                ) from None
            if chunk:
                return chunk[:bufsize]
            time.sleep(0.001)

    def recv_all(self, limit: int | None = None) -> bytes:
        """Read until the peer closes the stream, optionally capped by *limit*."""
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = self.recv()
            except TorStreamError as exc:
                # Exits sometimes report a timeout (rather than DONE) when a
                # peer that already sent its data keeps the connection open.
                # After the first byte that is a clean end of file; before any
                # data it still means the stream itself timed out.
                if exc.reason == REASON_TIMEOUT and chunks:
                    return b"".join(chunks)
                raise
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
            if limit is not None and total >= limit:
                return b"".join(chunks)[:limit]

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.circuit.close_stream(self.stream_id)
        except TorError:
            pass
        # A pooled socket must not destroy the circuit it borrowed; the client
        # hands it back instead so the next stream can reuse it.
        if self.on_close is not None:
            self.on_close()
        else:
            self.circuit.close()


def parse_resolve_response(payload: bytes) -> list[str]:
    """Decode a RELAY_RESOLVED payload into IP addresses (or hostnames)."""
    if len(payload) > MAX_RESOLVE_BYTES:
        raise TorError("RELAY_RESOLVED payload exceeded the size limit")
    answers: list[str] = []
    offset = 0
    while offset < len(payload):
        if len(answers) >= MAX_RESOLVE_ANSWERS:
            raise TorError("RELAY_RESOLVED returned too many answers")
        if offset + 2 > len(payload):
            raise TorError("Truncated RELAY_RESOLVED answer")
        answer_type = payload[offset]
        length = payload[offset + 1]
        offset += 2
        if offset + length + 4 > len(payload):
            raise TorError("Truncated RELAY_RESOLVED answer")
        value = payload[offset : offset + length]
        offset += length + 4  # every answer carries a 4-byte TTL

        if answer_type == ANSWER_IPV4:
            if len(value) != 4:
                raise TorError("Malformed IPv4 answer in RELAY_RESOLVED")
            answers.append(socket.inet_ntop(socket.AF_INET, value))
        elif answer_type == ANSWER_IPV6:
            if len(value) != 16:
                raise TorError("Malformed IPv6 answer in RELAY_RESOLVED")
            answers.append(socket.inet_ntop(socket.AF_INET6, value))
        elif answer_type == ANSWER_HOSTNAME:
            if len(value) > MAX_RESOLVE_HOSTNAME:
                raise TorError("RELAY_RESOLVED hostname is too long")
            answers.append(value.decode("ascii", "replace"))
        elif answer_type in (ANSWER_ERROR_TRANSIENT, ANSWER_ERROR_NONTRANSIENT):
            kind = "transient" if answer_type == ANSWER_ERROR_TRANSIENT else "nontransient"
            raise TorError(f"Exit relay reported a {kind} resolution failure")
        else:
            raise TorError(f"Unknown RELAY_RESOLVED answer type 0x{answer_type:02x}")

    if not answers:
        raise TorError("Exit relay returned no answers")
    return answers
