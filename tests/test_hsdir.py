import unittest

from torv3.client import TorClient
from torv3.directory import RelayInfo
from torv3.errors import TorOnionError


class FakeDirectoryFetcher:
    def __init__(self) -> None:
        self.calls: list[list[RelayInfo]] = []

    def fetch_microdescriptors(self, relays) -> None:
        self.calls.append(list(relays))


class FakeCircuit:
    def __init__(self, name: str) -> None:
        self.name = name
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakeOnion:
    blinded = b"b" * 32

    def __init__(self, replies: dict[str, bytes]) -> None:
        self.replies = replies
        self.fetch_order: list[str] = []

    def hostname(self) -> str:
        return "example.onion"

    def fetch_descriptor(self, circuit, timeout: float) -> bytes:
        self.fetch_order.append(circuit.name)
        return self.replies[circuit.name]

    def decrypt_descriptor(self, descriptor: bytes) -> dict:
        if descriptor == b"invalid":
            raise TorOnionError("descriptor signature is invalid")
        return {"revision": int(descriptor.decode())}


def make_relay(name: str) -> RelayInfo:
    return RelayInfo(
        nickname=name,
        fingerprint=(name.encode().hex() * 40)[:40].upper(),
        identity_digest=bytes(20),
        address="192.0.2.1",
        or_port=9001,
        dir_port=0,
    )


class HSDirFetchTests(unittest.TestCase):
    def make_client(self, replies: dict[str, bytes]) -> tuple[TorClient, FakeOnion]:
        client = TorClient(None, guard_file=None)
        client.params = {}
        client.relays = {}
        client.directory = FakeDirectoryFetcher()
        relays = {name: make_relay(name) for name in replies}
        client.responsible_hsdirs = lambda onion, replica: list(relays.values())
        client._build_circuit_to = (
            lambda relay, exclude=None, attempts=3: FakeCircuit(relay.nickname)
        )
        return client, FakeOnion(replies)

    def test_takes_first_valid_answer_and_skips_a_bad_one(self) -> None:
        replies = {"alpha": b"invalid", "beta": b"7"}
        client, onion = self.make_client(replies)
        descriptor, parsed = client._fetch_onion_descriptor(onion, 10.0)
        self.assertEqual(descriptor, b"7")
        self.assertEqual(parsed, {"revision": 7})
        self.assertEqual(set(onion.fetch_order), {"alpha", "beta"})
        # Every HSDir's microdescriptor is fetched in one batch up front.
        self.assertEqual(len(client.directory.calls), 1)
        self.assertEqual(
            {relay.nickname for relay in client.directory.calls[0]}, {"alpha", "beta"}
        )

    def test_ignores_answers_older_than_an_accepted_revision(self) -> None:
        client, onion = self.make_client({"alpha": b"3", "beta": b"3"})
        client.descriptor_revisions[onion.blinded] = 4
        with self.assertRaises(TorOnionError) as caught:
            client._fetch_onion_descriptor(onion, 10.0)
        self.assertIn("older than 4", str(caught.exception))

    def test_reports_every_failure_when_no_answer_validates(self) -> None:
        client, onion = self.make_client({"alpha": b"invalid", "beta": b"invalid"})
        with self.assertRaises(TorOnionError) as caught:
            client._fetch_onion_descriptor(onion, 10.0)
        message = str(caught.exception)
        self.assertIn("alpha", message)
        self.assertIn("beta", message)


if __name__ == "__main__":
    unittest.main()
