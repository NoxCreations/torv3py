"""Tests for the embedded WebTunnel transport.

The real protocol is a TLS connection followed by an HTTP/1.1 Upgrade.  After
``101 Switching Protocols`` the socket carries raw Tor bytes; it is *not* a
WebSocket frame stream.  The loopback server below verifies that distinction by
echoing raw bytes.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from torv3.bridges import (
    BridgeLine,
    bridge_stream,
    parse_bridge_line,
)
from torv3.client import TorClient
from torv3.directory import RelayInfo
from torv3.errors import TorConnectionError, TorError
from torv3.webtunnel import normalize_webtunnel_url

FINGERPRINT = "4C17FB532E20B2A8AC199441ECD2B0177B39E4B1"
WEBTUNNEL_FP = "AB" * 20


def make_certificate(directory: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_file = os.path.join(directory, "webtunnel-cert.pem")
    key_file = os.path.join(directory, "webtunnel-key.pem")
    with open(cert_file, "wb") as handle:
        handle.write(certificate.public_bytes(serialization.Encoding.PEM))
    with open(key_file, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_file, key_file


class LoopbackUpgradeServer:
    """One-shot TLS server that speaks the WebTunnel HTTP Upgrade."""

    def __init__(
        self,
        cert_file: str,
        key_file: str,
        *,
        status: int = 101,
    ) -> None:
        self.status = status
        self.requests: list[str] = []
        self.errors: list[BaseException] = []
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert_file, key_file)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            connection, _ = self.listener.accept()
            with self.context.wrap_socket(connection, server_side=True) as tls:
                received = bytearray()
                while b"\r\n\r\n" not in received:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    received += chunk
                head, _, rest = bytes(received).partition(b"\r\n\r\n")
                self.requests.append(head.decode("latin-1"))

                if self.status != 101:
                    tls.sendall(
                        f"HTTP/1.1 {self.status} Forbidden\r\n"
                        "Content-Length: 0\r\n\r\n".encode("ascii")
                    )
                    return

                tls.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Upgrade: websocket\r\n\r\n"
                )
                if rest:
                    tls.sendall(b"echo:" + rest)
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    tls.sendall(b"echo:" + chunk)
        except BaseException as exc:  # recorded for the test thread
            self.errors.append(exc)
        finally:
            try:
                self.listener.close()
            except OSError:
                pass

    def close(self) -> None:
        self.thread.join(timeout=5)
        try:
            self.listener.close()
        except OSError:
            pass


class WebTunnelLineTests(unittest.TestCase):
    def test_parse_and_normalize(self) -> None:
        bridge = parse_bridge_line(
            f"Bridge webtunnel 192.0.2.10:443 {FINGERPRINT} "
            "url=https://example.com/secret"
        )
        self.assertEqual(bridge.method, "webtunnel")
        self.assertEqual(bridge.fingerprint, FINGERPRINT)
        self.assertEqual(bridge.webtunnel_url(), "https://example.com/secret")

    def test_url_without_scheme_is_accepted(self) -> None:
        self.assertEqual(
            normalize_webtunnel_url("example.com/secret"),
            "https://example.com/secret",
        )

    def test_parser_requires_url_and_fingerprint(self) -> None:
        with self.assertRaises(TorError):
            parse_bridge_line(f"webtunnel 192.0.2.10:443 {FINGERPRINT}")
        with self.assertRaises(TorError):
            parse_bridge_line("webtunnel 192.0.2.10:443 url=https://example.com/x")

    def test_parser_rejects_invalid_urls(self) -> None:
        for url in (
            "http://example.com/secret",
            "https://user:pass@example.com/secret",
            "https://example.com/secret#fragment",
        ):
            with self.subTest(url=url):
                with self.assertRaises(TorError):
                    parse_bridge_line(
                        f"webtunnel 192.0.2.10:443 {FINGERPRINT} url={url}"
                    )


class WebTunnelLoopbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.cert_file, cls.key_file = make_certificate(cls.tempdir.name)
        cls.client_context = ssl.create_default_context(cafile=cls.cert_file)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def make_bridge(self, port: int) -> BridgeLine:
        return parse_bridge_line(
            f"webtunnel 192.0.2.10:443 {WEBTUNNEL_FP} "
            f"url=https://127.0.0.1:{port}/secret"
        )

    def test_bridge_stream_upgrades_and_carries_raw_bytes(self) -> None:
        server = LoopbackUpgradeServer(self.cert_file, self.key_file)
        stream = bridge_stream(
            self.make_bridge(server.port),
            timeout=5.0,
            ssl_context=self.client_context,
        )
        try:
            stream.write(b"tor-cells")
            data = b""
            deadline = time.monotonic() + 5.0
            while len(data) < len(b"echo:tor-cells") and time.monotonic() < deadline:
                chunk = stream.read_available(1.0)
                if chunk is None:
                    continue
                self.assertNotEqual(chunk, b"")
                data += chunk
            self.assertEqual(data, b"echo:tor-cells")
        finally:
            stream.close()
            server.close()

        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertTrue(request.startswith("GET /secret HTTP/1.1"))
        self.assertIn("Upgrade: websocket", request)
        self.assertIn("Connection: Upgrade", request)
        self.assertFalse(server.errors)

    def test_non_101_response_is_rejected(self) -> None:
        server = LoopbackUpgradeServer(
            self.cert_file, self.key_file, status=403
        )
        with self.assertRaises(TorConnectionError):
            bridge_stream(
                self.make_bridge(server.port),
                timeout=5.0,
                ssl_context=self.client_context,
            )
        server.close()
        self.assertEqual(len(server.requests), 1)
        self.assertFalse(server.errors)


class BridgeFallbackTests(unittest.TestCase):
    @staticmethod
    def relay(name: str) -> RelayInfo:
        fingerprint = (name.encode().hex() * 40)[:40].upper()
        return RelayInfo(
            nickname=name,
            fingerprint=fingerprint,
            identity_digest=bytes.fromhex(fingerprint),
            address="192.0.2.1",
            or_port=9001,
            dir_port=0,
            flags=["Guard", "Fast", "Running"],
            ntor_onion_key=b"k" * 32,
            ed25519_id=b"e" * 32,
        )

    def test_snowflake_failure_retries_the_webtunnel_bridge(self) -> None:
        snowflake_relay = self.relay("snowflake")
        webtunnel_relay = self.relay("webtunnel")
        snowflake = BridgeLine(
            transport="snowflake",
            address="192.0.2.10",
            port=443,
            fingerprint=snowflake_relay.fingerprint,
            params={"url": "https://snowflake-broker.example/"},
        )
        webtunnel = BridgeLine(
            transport="webtunnel",
            address="192.0.2.11",
            port=443,
            fingerprint=webtunnel_relay.fingerprint,
            params={"url": "https://example.com/secret"},
        )
        client = TorClient(None, guard_file=None)
        client._bridge_relays = {
            snowflake.fingerprint: (snowflake_relay, snowflake),
            webtunnel.fingerprint: (webtunnel_relay, webtunnel),
        }

        calls: list[str] = []

        class FakeStream:
            def close(self) -> None:
                pass

        class FakeLink:
            def negotiate(self, expected, timeout=30.0) -> None:  # noqa: ANN001
                pass

        class FakeCircuit:
            def extend(self, relay, timeout=20.0) -> None:  # noqa: ANN001
                pass

        def open_stream(bridge, timeout=30.0):
            calls.append(bridge.method)
            if bridge.method == "snowflake":
                raise TorError("WebRTC data channel timed out")
            return FakeStream()

        with patch("torv3.client.bridge_stream", side_effect=open_stream):
            with patch(
                "torv3.client.LinkSession.from_stream", return_value=FakeLink()
            ):
                with patch(
                    "torv3.client.Circuit.create", return_value=FakeCircuit()
                ):
                    circuit = client.build_circuit([snowflake_relay])

        self.assertIsInstance(circuit, FakeCircuit)
        self.assertEqual(calls, ["snowflake", "webtunnel"])
        self.assertIn(snowflake.fingerprint, client._bridge_failures)
        self.assertTrue(
            any("falling back to webtunnel" in note for note in client.bridge_notes)
        )

        # Later circuits bypass the failed Snowflake bridge and use WebTunnel.
        with patch("torv3.client.bridge_stream", side_effect=open_stream):
            with patch(
                "torv3.client.LinkSession.from_stream", return_value=FakeLink()
            ):
                with patch(
                    "torv3.client.Circuit.create", return_value=FakeCircuit()
                ):
                    client.build_circuit([client._bridge_guard()])
        self.assertEqual(calls[-1], "webtunnel")

    def test_cli_snowflake_keeps_a_webtunnel_fallback(self) -> None:
        from torv3.__main__ import _make_client

        bridge = (
            f"webtunnel 192.0.2.11:443 {WEBTUNNEL_FP} "
            "url=https://example.com/secret"
        )
        args = Namespace(
            bridge=[bridge],
            bridges=None,
            snowflake=True,
            cache=None,
            no_reuse=False,
            padding=False,
            exit_attempts=3,
        )
        import argparse

        client = _make_client(argparse.ArgumentParser(), args)
        try:
            self.assertEqual(
                [item.method for item in client.bridges],
                ["snowflake", "webtunnel"],
            )
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
