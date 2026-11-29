import unittest

from torv3.bridges import BridgeLine
from torv3.client import TorClient, link_specifiers_for
from torv3.directory import RelayInfo
from torv3.errors import TorDirectoryError


def relay(name: str, flags=("Fast", "Running")) -> RelayInfo:
    fingerprint = (name.encode().hex() * 40)[:40].upper()
    return RelayInfo(
        nickname=name,
        fingerprint=fingerprint,
        identity_digest=bytes.fromhex(fingerprint),
        address="192.0.2.1",
        or_port=9001,
        dir_port=0,
        flags=list(flags),
        ntor_onion_key=b"k" * 32,
        ed25519_id=b"e" * 32,
    )


class BridgeGuardTests(unittest.TestCase):
    def make_client(self) -> TorClient:
        client = TorClient(None, guard_file=None)
        bridge = BridgeLine(
            transport=None,
            address="192.0.2.1",
            port=9001,
            fingerprint="AB" * 20,
        )
        client._bridge_relays[bridge.fingerprint] = (relay("bridge", ("Guard",)), bridge)
        client.relays = {item.fingerprint: item for item in (relay("middle"), relay("exit", ("Exit",)))}
        return client

    def test_bridge_is_the_first_hop(self) -> None:
        client = self.make_client()
        target = relay("exit", ("Exit",))
        path = client._path_to(target)
        self.assertEqual(path[0].nickname, "bridge")
        self.assertEqual(path[-1].nickname, "exit")
        self.assertEqual(len(path), client.path_length)

    def test_excluded_bridge_leaves_no_guard(self) -> None:
        client = self.make_client()
        with self.assertRaises(TorDirectoryError):
            client._path_to(relay("exit", ("Exit",)), exclude=["AB" * 20])

    def test_bridge_link_specifier_uses_its_fingerprint(self) -> None:
        specs = link_specifiers_for(self.make_client()._bridge_relays["AB" * 20][0])
        types = {spec["type"] for spec in specs}
        self.assertIn(0x02, types)
        self.assertIn(0x03, types)


if __name__ == "__main__":
    unittest.main()
