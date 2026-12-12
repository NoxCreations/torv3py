"""A small SOCKS5 front end (RFC 1928) over :class:`torv3.client.TorClient`.

Any program that speaks SOCKS5 -- curl, ssh, git, a browser, requests with
``socks5h://`` -- can use these circuits.  ``CONNECT`` is tunnelled through
``TorClient.connect``; ``UDP ASSOCIATE`` is refused because Tor relays do not
forward datagrams (see :mod:`torv3.stream`).

Authentication follows Tor's SOCKS conventions: ``user:pass`` is accepted and
the username doubles as the circuit isolation key, so two clients with
different credentials never share a circuit.  Without credentials each
connection gets its own fresh circuit.
"""

from __future__ import annotations

import socket
import struct
import threading

from .errors import TorError, TorStreamError
from .stream import (
    REASON_CONNECTREFUSED,
    REASON_EXITPOLICY,
    REASON_NOROUTE,
    REASON_RESOLVEFAILED,
    REASON_TIMEOUT,
)

METHOD_NO_AUTH = 0x00
METHOD_USERPASS = 0x02
METHOD_NONE_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REPLY_SUCCEEDED = 0x00
REPLY_GENERAL_FAILURE = 0x01
REPLY_NOT_ALLOWED = 0x02
REPLY_NETWORK_UNREACHABLE = 0x03
REPLY_HOST_UNREACHABLE = 0x04
REPLY_CONNECTION_REFUSED = 0x05
REPLY_COMMAND_NOT_SUPPORTED = 0x07
REPLY_ADDRESS_NOT_SUPPORTED = 0x08

_REASON_REPLIES = {
    REASON_CONNECTREFUSED: REPLY_CONNECTION_REFUSED,
    REASON_RESOLVEFAILED: REPLY_HOST_UNREACHABLE,
    REASON_EXITPOLICY: REPLY_NOT_ALLOWED,
    REASON_NOROUTE: REPLY_NETWORK_UNREACHABLE,
    REASON_TIMEOUT: REPLY_HOST_UNREACHABLE,
}


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("SOCKS client closed the connection")
        data += chunk
    return data


def reply(code: int, atyp: int = ATYP_IPV4, addr: bytes = b"\x00\x00\x00\x00", port: int = 0) -> bytes:
    return bytes([0x05, code, 0x00, atyp]) + addr + struct.pack(">H", port)


class Socks5Server:
    """Threaded SOCKS5 server tunnelling ``CONNECT`` through Tor."""

    def __init__(
        self,
        client,
        host: str = "127.0.0.1",
        port: int = 9050,
        *,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        on_listen=None,
    ) -> None:
        self.client = client
        self.host = host
        self.port = port
        self.allow_clearnet = allow_clearnet
        self.timeout = timeout
        self.on_listen = on_listen
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._workers: set[threading.Thread] = set()
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> tuple[str, int]:
        """Bind, listen and start accepting in a background thread."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(64)
        sock.settimeout(0.5)
        self._sock = sock
        self.host, self.port = sock.getsockname()[:2]
        self._thread = threading.Thread(
            target=self._accept_loop, name="torv3-socks", daemon=True
        )
        self._thread.start()
        if self.on_listen is not None:
            self.on_listen(self.host, self.port)
        return self.host, self.port

    def serve_forever(self) -> None:
        if self._sock is None:
            self.start()
        assert self._thread is not None
        try:
            self._thread.join()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop.set()
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            worker.join(timeout=2.0)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                connection, address = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            worker = threading.Thread(
                target=self._serve, args=(connection, address), daemon=True
            )
            with self._lock:
                self._workers.add(worker)
            worker.start()

    def _serve(self, connection: socket.socket, address) -> None:
        try:
            self.handle(connection, address)
        finally:
            try:
                connection.close()
            except OSError:
                pass
            with self._lock:
                self._workers.discard(threading.current_thread())

    # -- protocol ----------------------------------------------------------

    def handle(self, connection: socket.socket, address=None) -> None:
        """Serve one SOCKS5 client; split out so tests can use a socketpair."""
        connection.settimeout(self.timeout)
        try:
            isolation = self._handshake(connection)
            host, port = self._read_request(connection)
            if not host.endswith(".onion") and not self.allow_clearnet:
                connection.sendall(reply(REPLY_NOT_ALLOWED))
                return
            try:
                stream = self.client.connect(
                    host,
                    port,
                    allow_clearnet=self.allow_clearnet,
                    timeout=self.timeout,
                    isolation_key=isolation,
                )
            except TorStreamError as exc:
                connection.sendall(reply(_REASON_REPLIES.get(exc.reason, REPLY_GENERAL_FAILURE)))
                return
            except TorError:
                connection.sendall(reply(REPLY_GENERAL_FAILURE))
                return
            connection.sendall(reply(REPLY_SUCCEEDED))
            try:
                self._pump(connection, stream)
            finally:
                stream.close()
        except (ConnectionError, OSError):
            return

    def _handshake(self, connection: socket.socket) -> str | None:
        version, count = recv_exact(connection, 2)
        if version != 0x05:
            raise ConnectionError(f"Unsupported SOCKS version {version}")
        methods = set(recv_exact(connection, count))
        if METHOD_USERPASS in methods:
            connection.sendall(bytes([0x05, METHOD_USERPASS]))
            return self._read_credentials(connection)
        if METHOD_NO_AUTH in methods:
            connection.sendall(bytes([0x05, METHOD_NO_AUTH]))
            return ""
        connection.sendall(bytes([0x05, METHOD_NONE_ACCEPTABLE]))
        raise ConnectionError("No acceptable SOCKS authentication method")

    @staticmethod
    def _read_credentials(connection: socket.socket) -> str:
        version, length = recv_exact(connection, 2)
        if version != 0x01:
            raise ConnectionError(f"Unsupported username/password version {version}")
        username = recv_exact(connection, length).decode("latin-1")
        (password_length,) = recv_exact(connection, 1)
        recv_exact(connection, password_length)
        connection.sendall(b"\x01\x00")
        if not username:
            return ""
        return f"socks:{username}"

    @staticmethod
    def _read_request(connection: socket.socket) -> tuple[str, int]:
        version, command, _reserved, atyp = recv_exact(connection, 4)
        if version != 0x05:
            raise ConnectionError(f"Unsupported SOCKS version {version}")
        if atyp == ATYP_IPV4:
            host = socket.inet_ntop(socket.AF_INET, recv_exact(connection, 4))
        elif atyp == ATYP_IPV6:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(connection, 16))
        elif atyp == ATYP_DOMAIN:
            length = recv_exact(connection, 1)[0]
            host = recv_exact(connection, length).decode("idna")
        else:
            connection.sendall(reply(REPLY_ADDRESS_NOT_SUPPORTED))
            raise ConnectionError(f"Unsupported SOCKS address type {atyp}")
        (port,) = struct.unpack(">H", recv_exact(connection, 2))
        if command == CMD_UDP_ASSOCIATE:
            # Tor forwards TCP and hostname lookups only; datagrams need prop339.
            connection.sendall(reply(REPLY_COMMAND_NOT_SUPPORTED))
            raise ConnectionError("UDP ASSOCIATE is not supported over Tor")
        if command != CMD_CONNECT:
            connection.sendall(reply(REPLY_COMMAND_NOT_SUPPORTED))
            raise ConnectionError(f"Unsupported SOCKS command {command}")
        return host, port

    def _pump(self, connection: socket.socket, stream) -> None:
        done = threading.Event()

        def client_to_tor() -> None:
            try:
                while not done.is_set():
                    data = connection.recv(65536)
                    if not data:
                        break
                    stream.sendall(data)
            except (OSError, TorError):
                pass
            finally:
                done.set()
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        worker = threading.Thread(target=client_to_tor, daemon=True)
        worker.start()
        try:
            while not done.is_set():
                try:
                    data = stream.recv()
                except TorStreamError:
                    break
                except TimeoutError:
                    continue
                if not data:
                    break
                connection.sendall(data)
        except OSError:
            pass
        finally:
            done.set()
            worker.join(timeout=2.0)
