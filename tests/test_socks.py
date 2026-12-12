"""Offline tests for the SOCKS5 front end (RFC 1928)."""

from __future__ import annotations

import socket
import struct
import threading
import time
import unittest

from torv3.errors import TorError, TorStreamError
from torv3.socks import (
    ATYP_IPV4,
    ATYP_IPV6,
    REPLY_COMMAND_NOT_SUPPORTED,
    REPLY_CONNECTION_REFUSED,
    REPLY_GENERAL_FAILURE,
    REPLY_NOT_ALLOWED,
    REPLY_SUCCEEDED,
    Socks5Server,
)


class FakeStream:
    """TorSocket stand-in: replays chunks towards the client and records writes."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False

    def sendall(self, data) -> None:  # noqa: ANN001
        self.sent.append(bytes(data))

    def recv(self, bufsize: int = 65536) -> bytes:
        if self.chunks:
            return self.chunks.pop(0)
        time.sleep(0.01)
        raise TimeoutError("idle")

    def close(self) -> None:
        self.closed = True


class FakeClient:
    def __init__(self, chunks: list[bytes] | None = None, error: Exception | None = None) -> None:
        self.connects: list[dict] = []
        self.stream = FakeStream(chunks if chunks is not None else [b"hello from tor"])
        self.error = error

    def connect(self, host, port, **kwargs):  # noqa: ANN001, ANN003
        self.connects.append({"host": host, "port": port, **kwargs})
        if self.error is not None:
            raise self.error
        return self.stream


class SocksHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.client = FakeClient()
        self.server = Socks5Server(self.client, timeout=3.0, allow_clearnet=True)
        self.guest, self.peer = socket.socketpair()
        self.peer.settimeout(3.0)
        self.thread = threading.Thread(
            target=self.server.handle, args=(self.guest, ("127.0.0.1", 4242)), daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        for sock in (self.guest, self.peer):
            try:
                sock.close()
            except OSError:
                pass
        self.thread.join(timeout=3.0)

    def greet(self, methods: bytes = b"\x00") -> bytes:
        self.peer.sendall(bytes([0x05, len(methods)]) + methods)
        return self.peer.recv(2)

    def connect_request(self, atyp: int, addr: bytes, port: int = 80) -> bytes:
        self.peer.sendall(bytes([0x05, 0x01, 0x00, atyp]) + addr + struct.pack(">H", port))
        return self.peer.recv(10)


class SocksConnectTests(SocksHarness):
    def test_no_auth_and_ipv4_connect(self) -> None:
        self.assertEqual(self.greet(), b"\x05\x00")
        reply = self.connect_request(ATYP_IPV4, socket.inet_aton("93.184.215.14"))
        self.assertEqual(reply[:4], bytes([0x05, REPLY_SUCCEEDED, 0x00, ATYP_IPV4]))
        connect = self.client.connects[0]
        self.assertEqual((connect["host"], connect["port"]), ("93.184.215.14", 80))
        # Without credentials each connection gets its own circuit.
        self.assertEqual(connect["isolation_key"], "")
        self.assertTrue(connect["allow_clearnet"])

    def test_domain_name_is_forwarded(self) -> None:
        self.greet()
        name = b"abc.onion"
        self.connect_request(0x03, bytes([len(name)]) + name, port=8080)
        connect = self.client.connects[0]
        self.assertEqual((connect["host"], connect["port"]), ("abc.onion", 8080))

    def test_ipv6_literal_is_forwarded(self) -> None:
        self.greet()
        self.connect_request(ATYP_IPV6, socket.inet_pton(socket.AF_INET6, "2001:db8::5"))
        self.assertEqual(self.client.connects[0]["host"], "2001:db8::5")

    def test_data_flows_both_ways(self) -> None:
        self.greet()
        self.connect_request(ATYP_IPV4, socket.inet_aton("93.184.215.14"))
        self.assertEqual(self.peer.recv(64), b"hello from tor")
        self.peer.sendall(b"ping")
        deadline = time.monotonic() + 2.0
        while not self.client.stream.sent and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.client.stream.sent, [b"ping"])

    def test_clearnet_is_refused_without_the_flag(self) -> None:
        self.server.allow_clearnet = False
        self.greet()
        reply = self.connect_request(0x03, bytes([len(b"example.com")]) + b"example.com")
        self.assertEqual(reply[1], REPLY_NOT_ALLOWED)
        self.assertEqual(self.client.connects, [])

    def test_clearnet_allowed_with_the_flag(self) -> None:
        self.server.allow_clearnet = True
        self.greet()
        reply = self.connect_request(0x03, bytes([len(b"example.com")]) + b"example.com")
        self.assertEqual(reply[1], REPLY_SUCCEEDED)
        self.assertTrue(self.client.connects[0]["allow_clearnet"])

    def test_udp_associate_is_refused(self) -> None:
        self.greet()
        self.peer.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
        self.assertEqual(self.peer.recv(10)[1], REPLY_COMMAND_NOT_SUPPORTED)

    def test_unsupported_address_type(self) -> None:
        self.greet()
        self.peer.sendall(b"\x05\x01\x00\x09" + b"\x00" * 4 + b"\x00\x50")
        self.assertEqual(self.peer.recv(10)[1], 0x08)

    def test_no_acceptable_method(self) -> None:
        self.peer.sendall(b"\x05\x01\x01")  # GSSAPI only
        self.assertEqual(self.peer.recv(2), bytes([0x05, 0xFF]))

    def test_username_becomes_the_isolation_key(self) -> None:
        self.assertEqual(self.greet(b"\x00\x02"), bytes([0x05, 0x02]))
        self.peer.sendall(b"\x01\x05alice\x02pw")
        self.assertEqual(self.peer.recv(2), b"\x01\x00")
        self.connect_request(0x03, bytes([len(b"abc.onion")]) + b"abc.onion")
        self.assertEqual(self.client.connects[0]["isolation_key"], "socks:alice")

    def test_refused_stream_maps_to_socks_reply(self) -> None:
        self.client.error = TorStreamError("refused", 3)
        self.greet()
        reply = self.connect_request(0x03, bytes([len(b"abc.onion")]) + b"abc.onion")
        self.assertEqual(reply[1], REPLY_CONNECTION_REFUSED)

    def test_generic_tor_error_maps_to_failure(self) -> None:
        self.client.error = TorError("boom")
        self.greet()
        reply = self.connect_request(0x03, bytes([len(b"abc.onion")]) + b"abc.onion")
        self.assertEqual(reply[1], REPLY_GENERAL_FAILURE)


class SocksListenerTests(unittest.TestCase):
    def test_start_binds_an_ephemeral_port_and_stops(self) -> None:
        listened = []
        server = Socks5Server(
            FakeClient(), port=0, on_listen=lambda host, port: listened.append((host, port))
        )
        host, port = server.start()
        try:
            self.assertEqual(listened, [(host, port)])
            self.assertGreater(port, 0)
        finally:
            server.stop()

    def test_serve_forever_stops_after_stop(self) -> None:
        server = Socks5Server(FakeClient(), port=0)
        server.start()
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        server.stop()
        worker.join(timeout=3.0)
        self.assertFalse(worker.is_alive())


if __name__ == "__main__":
    unittest.main()
