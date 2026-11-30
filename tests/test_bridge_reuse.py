import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

try:  # unittest discovery from the repository root vs. the tests directory
    from tests.test_server_descriptor import build_descriptor
except ImportError:  # pragma: no cover - discovery-dependent import path
    from test_server_descriptor import build_descriptor

from torv3.bridge_session import BridgeSession
from torv3.bridges import BridgeLine
from torv3.client import BRIDGE_DESCRIPTOR_TTL, TorClient


class FakeCircuit:
    def __init__(self) -> None:
        self.closed = False
        self.streams: list[int] = []

    def begin_stream(self, host, port, begin_dir=False, timeout=15.0) -> int:
        stream_id = len(self.streams) + 1
        self.streams.append(stream_id)
        return stream_id

    def send_data(self, stream_id: int, data: bytes) -> None:
        pass

    def read_stream_data(self, stream_id: int, timeout: float = 15.0) -> bytes:
        return b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"

    def close_stream(self, stream_id: int) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class FakeBridgeSession:
    def __init__(self, bridge: BridgeLine, descriptor: bytes = b"") -> None:
        self.bridge = bridge
        self.circuit = FakeCircuit()
        self.descriptor = descriptor
        self.paths: list[str] = []
        self.closed = False

    def request(self, path, *, headers=None, timeout=30.0, max_bytes=0) -> bytes:
        self.paths.append(path)
        if path == "/tor/server/authority":
            return self.descriptor
        return b"ok"

    def close(self) -> None:
        self.closed = True


class BridgeSessionReuseTests(unittest.TestCase):
    def test_one_circuit_carries_every_directory_document(self) -> None:
        bridge = BridgeLine(None, "192.0.2.10", 443, "AB" * 20)
        circuit = FakeCircuit()
        opened: list[int] = []

        def connector() -> FakeCircuit:
            opened.append(1)
            return circuit

        session = BridgeSession(bridge, connector=connector)
        paths = (
            "/tor/server/authority",
            "/tor/keys/all",
            "/tor/consensus-microdesc",
            "/tor/micro/d/abcdef",
        )
        for path in paths:
            self.assertEqual(session.request(path), b"ok")

        self.assertEqual(len(opened), 1)
        self.assertEqual(len(circuit.streams), len(paths))
        self.assertEqual(session.requests, len(paths))
        self.assertFalse(circuit.closed)


class DefaultBridgeConnectionReuseTests(unittest.TestCase):
    def test_default_transport_and_create_fast_are_opened_once(self) -> None:
        bridge = BridgeLine(None, "192.0.2.10", 443, "AB" * 20)
        circuit = FakeCircuit()
        transport_calls: list[int] = []
        create_fast_calls: list[int] = []

        class FakeStream:
            def close(self) -> None:
                pass

        class FakeLink:
            def negotiate(self, expected, timeout=30.0) -> None:
                pass

        def make_stream(*args, **kwargs):
            transport_calls.append(1)
            return FakeStream()

        def make_circuit(*args, **kwargs):
            create_fast_calls.append(1)
            return circuit

        session = BridgeSession(bridge)
        with patch("torv3.bridge_session.bridge_stream", side_effect=make_stream):
            with patch(
                "torv3.bridge_session.LinkSession.from_stream",
                return_value=FakeLink(),
            ):
                with patch(
                    "torv3.bridge_session.Circuit.create_fast",
                    side_effect=make_circuit,
                ):
                    for path in (
                        "/tor/server/authority",
                        "/tor/keys/all",
                        "/tor/consensus-microdesc",
                        "/tor/micro/d/abcdef",
                    ):
                        self.assertEqual(session.request(path), b"ok")

        self.assertEqual(len(transport_calls), 1)
        self.assertEqual(len(create_fast_calls), 1)
        self.assertFalse(circuit.closed)


class BridgeDescriptorCacheTests(unittest.TestCase):
    def test_directory_path_reuses_one_session_and_restart_uses_cache(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        bridge = BridgeLine(None, "192.0.2.10", 443, fingerprint)
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            client = TorClient(cache, guard_file=None, bridges=[bridge])
            session = FakeBridgeSession(bridge, document.encode())
            client._bridge_sessions[fingerprint] = session

            client._prepare_bridges()
            for path in (
                "/tor/keys/all",
                "/tor/consensus-microdesc",
                "/tor/micro/d/abcdef",
            ):
                self.assertEqual(
                    client._fetch_directory("192.0.2.10", 80, path), b"ok"
                )

            self.assertEqual(
                session.paths,
                [
                    "/tor/server/authority",
                    "/tor/keys/all",
                    "/tor/consensus-microdesc",
                    "/tor/micro/d/abcdef",
                ],
            )
            self.assertEqual(len(client._bridge_sessions), 1)
            self.assertTrue(os.path.exists(os.path.join(temporary, "bridges.json")))

            restarted = TorClient(cache, guard_file=None, bridges=[bridge])
            restarted._prepare_bridges()
            self.assertIn(fingerprint, restarted._bridge_relays)
            self.assertIn("cached descriptor", restarted.bridge_notes[0])
            self.assertEqual(restarted._bridge_sessions, {})
            client.close()

    def test_bridge_failure_invalidates_its_cached_descriptor(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        bridge = BridgeLine(None, "192.0.2.10", 443, fingerprint)
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            client = TorClient(cache, guard_file=None, bridges=[bridge])
            client._cache_bridge_descriptor(bridge, document)
            client._bridge_relays[fingerprint] = (
                client._cached_bridge_descriptor(bridge),
                bridge,
            )
            client._mark_bridge_failed(bridge)
            self.assertNotIn(fingerprint, client._bridge_relays)
            self.assertEqual(client._bridge_failure_counts[fingerprint], 1)
            with open(os.path.join(temporary, "bridges.json"), encoding="utf-8") as handle:
                self.assertNotIn(fingerprint, json.load(handle)["bridges"])
            client.close()

    def test_stale_cached_descriptor_is_refetched(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        bridge = BridgeLine(None, "192.0.2.10", 443, fingerprint)
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            client = TorClient(cache, guard_file=None, bridges=[bridge])
            client._cache_bridge_descriptor(bridge, document)
            cache_path = os.path.join(temporary, "bridges.json")
            with open(cache_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            payload["bridges"][fingerprint]["saved_at"] = int(
                time.time() - BRIDGE_DESCRIPTOR_TTL - 30
            )
            with open(cache_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)

            session = FakeBridgeSession(bridge, document.encode())
            client._bridge_sessions[fingerprint] = session
            client._prepare_bridges()
            self.assertEqual(session.paths[0], "/tor/server/authority")
            self.assertFalse(
                any("cached descriptor" in note for note in client.bridge_notes)
            )
            client.close()

    def test_fake_session_is_not_closed_between_documents(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        bridge = BridgeLine(None, "192.0.2.10", 443, fingerprint)
        with tempfile.TemporaryDirectory() as temporary:
            client = TorClient(
                os.path.join(temporary, "consensus.json"),
                guard_file=None,
                bridges=[bridge],
            )
            session = FakeBridgeSession(bridge, document.encode())
            client._bridge_sessions[fingerprint] = session
            client._prepare_bridges()
            self.assertFalse(session.closed)
            client.close()
            self.assertTrue(session.closed)


if __name__ == "__main__":
    unittest.main()
