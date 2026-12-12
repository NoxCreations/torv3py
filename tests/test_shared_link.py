import queue
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from torv3.bridges import BridgeLine
from torv3.cells import Cell, Commands
from torv3.client import TorClient
from torv3.directory import RelayInfo
from torv3.errors import TorError
from torv3.pool import Channel
from torv3.shared_link import SharedLink


class FakeLink:
    circuit_id_width = 4

    def __init__(self) -> None:
        self.cells: queue.Queue[Cell] = queue.Queue()
        self.sent: list[Cell] = []
        self.closed = False

    def negotiate(self, expected, timeout=30.0) -> None:  # noqa: ANN001
        pass

    def read_cell(self, timeout: float = 15.0) -> Cell:
        try:
            return self.cells.get(timeout=min(timeout, 0.05))
        except queue.Empty:
            raise TimeoutError from None

    def send_cell(self, cell: Cell) -> None:
        self.sent.append(cell)

    def close(self) -> None:
        self.closed = True


class FakeStream:
    def close(self) -> None:
        pass


class FakeCircuit:
    def __init__(self, relay: RelayInfo | None = None) -> None:
        self.closed = False
        self.hops = [relay] if relay is not None else []

    def extend(self, relay, timeout=20.0) -> None:  # noqa: ANN001
        self.hops.append(relay)

    def close(self) -> None:
        self.closed = True


class SharedLinkTests(unittest.TestCase):
    def test_cells_are_routed_to_the_right_circuit(self) -> None:
        fake = FakeLink()
        link = SharedLink(fake)
        first = link.circuit(1)
        second = link.circuit(2)
        fake.cells.put(Cell.fixed(1, Commands.RELAY, b"one"))
        fake.cells.put(Cell.fixed(2, Commands.RELAY, b"two"))

        self.assertEqual(first.read_cell(2.0).circuit_id, 1)
        self.assertEqual(second.read_cell(2.0).circuit_id, 2)

        first.send_cell(Cell.fixed(1, Commands.RELAY, b"out"))
        self.assertEqual(fake.sent[-1].circuit_id, 1)
        first.close()
        self.assertNotIn(1, link._views)
        link.close()
        self.assertTrue(fake.closed)


class SharedBridgeCircuitTests(unittest.TestCase):
    @staticmethod
    def relay() -> RelayInfo:
        identity = b"b" * 20
        return RelayInfo(
            nickname="bridge",
            fingerprint=identity.hex().upper(),
            identity_digest=identity,
            address="192.0.2.10",
            or_port=443,
            dir_port=0,
            flags=["Guard", "Fast", "Running"],
            ntor_onion_key=b"n" * 32,
            ed25519_id=b"e" * 32,
        )

    def test_two_data_circuits_reuse_one_transport(self) -> None:
        relay = self.relay()
        bridge = BridgeLine("direct", "192.0.2.10", 443, relay.fingerprint)
        fake_link = FakeLink()
        stream_calls: list[int] = []
        circuit_calls: list[int] = []

        def make_stream(*args, **kwargs):  # noqa: ANN002, ANN003
            stream_calls.append(1)
            return FakeStream()

        def make_circuit(*args, **kwargs):  # noqa: ANN002, ANN003
            circuit_calls.append(1)
            return FakeCircuit(relay)

        client = TorClient(None, guard_file=None)
        client._bridge_relays[relay.fingerprint] = (relay, bridge)
        try:
            with patch("torv3.client.bridge_stream", side_effect=make_stream):
                with patch(
                    "torv3.client.LinkSession.from_stream",
                    return_value=fake_link,
                ):
                    with patch(
                        "torv3.client.Circuit.create", side_effect=make_circuit
                    ):
                        with ThreadPoolExecutor(max_workers=2) as pool:
                            one, two = list(
                                pool.map(
                                    client.build_circuit,
                                    [[relay], [relay]],
                                )
                            )
        finally:
            client.close()

        self.assertEqual(len(stream_calls), 1)
        self.assertEqual(len(circuit_calls), 2)
        self.assertIsNot(one, two)
        self.assertFalse(one.closed)
        self.assertFalse(two.closed)
        self.assertTrue(fake_link.closed)


class BridgeCircuitFailoverTests(unittest.TestCase):
    @staticmethod
    def relay(name: str) -> RelayInfo:
        identity = (name.encode().hex() * 20)[:40]
        return RelayInfo(
            nickname=name,
            fingerprint=identity.upper(),
            identity_digest=bytes.fromhex(identity),
            address=f"192.0.2.{len(name) + 10}",
            or_port=9001,
            dir_port=0,
            flags=["Guard", "Fast", "Running"],
            ntor_onion_key=b"n" * 32,
            ed25519_id=b"e" * 32,
        )

    def test_circuit_failure_retries_the_other_bridge(self) -> None:
        first = self.relay("first")
        second = self.relay("second")
        first_bridge = BridgeLine("direct", "192.0.2.10", 443, first.fingerprint)
        second_bridge = BridgeLine("direct", "192.0.2.11", 443, second.fingerprint)
        fake_link = FakeLink()
        transports: list[str] = []
        failures = 0

        def make_stream(bridge, timeout=30.0):  # noqa: ANN001
            transports.append(bridge.endpoint)
            return FakeStream()

        def make_circuit(*args, **kwargs):  # noqa: ANN002, ANN003
            nonlocal failures
            failures += 1
            if failures == 1:
                raise TorError("circuit handshake failed")
            return FakeCircuit(second)

        client = TorClient(None, guard_file=None)
        client._bridge_relays[first.fingerprint] = (first, first_bridge)
        client._bridge_relays[second.fingerprint] = (second, second_bridge)
        try:
            with patch("torv3.client.bridge_stream", side_effect=make_stream):
                with patch(
                    "torv3.client.LinkSession.from_stream", return_value=fake_link
                ):
                    with patch(
                        "torv3.client.Circuit.create", side_effect=make_circuit
                    ):
                        circuit = client.build_circuit([first])
        finally:
            client.close()

        self.assertEqual(len(transports), 2)
        self.assertIsInstance(circuit, FakeCircuit)
        self.assertIn(first.fingerprint, client._bridge_failures)
        self.assertTrue(
            any("falling back to second" in note for note in client.bridge_notes)
        )


class PrebuildTests(unittest.TestCase):
    @staticmethod
    def relay() -> RelayInfo:
        identity = b"c" * 20
        return RelayInfo(
            nickname="exit",
            fingerprint=identity.hex().upper(),
            identity_digest=identity,
            address="192.0.2.20",
            or_port=9001,
            dir_port=0,
            flags=["Exit", "Fast", "Running"],
        )

    def test_bootstrap_schedules_prebuild(self) -> None:
        client = TorClient(None, guard_file=None)
        relay = self.relay()
        try:
            with patch.object(
                client.directory,
                "relays",
                return_value={
                    "relays": {relay.fingerprint: relay},
                    "params": {},
                    "valid_after": 1,
                },
            ):
                with patch.object(client, "_schedule_prebuild") as schedule:
                    client.bootstrap()
                    schedule.assert_called_once_with()
        finally:
            client.close()

    def test_prebuilt_channel_is_handed_to_a_default_request(self) -> None:
        client = TorClient(None, guard_file=None)
        relay = self.relay()
        channel = Channel(FakeCircuit(relay))
        try:
            with patch.object(
                client, "_build_any_exit_channel", return_value=channel
            ):
                client._prebuild_worker()
            self.assertIs(client._prebuilt_channel, channel)
            taken = client._take_prebuilt("example.com", 80)
            self.assertIs(taken, channel)
            self.assertIsNone(client._prebuilt_channel)
        finally:
            client.close()

    def test_prebuild_failure_is_silent(self) -> None:
        client = TorClient(None, guard_file=None)
        try:
            with patch.object(
                client,
                "_build_any_exit_channel",
                side_effect=RuntimeError("no exits"),
            ):
                client._prebuild_worker()
            self.assertIsNone(client._prebuilt_channel)
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
