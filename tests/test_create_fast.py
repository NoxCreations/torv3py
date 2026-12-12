import hashlib
import unittest

from torv3.cells import Cell, Commands
from torv3.circuit import Circuit, CircuitLayer
from torv3.crypto import kdf_tor
from torv3.directory import RelayInfo
from torv3.errors import TorProtocolError


class FakeLink:
    def __init__(self, corrupt_proof: bool = False) -> None:
        self.sent: list[Cell] = []
        self.corrupt_proof = corrupt_proof
        self.server_nonce = b"y" * 20

    def send_cell(self, cell: Cell) -> None:
        self.sent.append(cell)

    def read_cell(self, timeout: float) -> Cell:
        circuit_id = self.sent[-1].circuit_id
        client_nonce = self.sent[-1].payload[:20]
        proof = kdf_tor(client_nonce + self.server_nonce)["kh"]
        if self.corrupt_proof:
            proof = bytes(20)
        payload = (self.server_nonce + proof).ljust(509, b"\x00")
        return Cell(circuit_id, Commands.CREATED_FAST, payload)

    def close(self) -> None:
        pass


def relay() -> RelayInfo:
    return RelayInfo(
        nickname="bridge",
        fingerprint="AB" * 20,
        identity_digest=bytes.fromhex("AB" * 20),
        address="192.0.2.1",
        or_port=443,
        dir_port=0,
    )


class CreateFastTests(unittest.TestCase):
    def test_kdf_tor_layout(self) -> None:
        material = b"m" * 40
        stream = b"".join(
            hashlib.sha1(material + bytes([counter])).digest() for counter in range(5)
        )
        keys = kdf_tor(material)
        self.assertEqual(keys["kh"], stream[0:20])
        self.assertEqual(keys["df"], stream[20:40])
        self.assertEqual(keys["db"], stream[40:60])
        self.assertEqual(keys["kf"], stream[60:76])
        self.assertEqual(keys["kb"], stream[76:92])

    def test_create_fast_derives_the_same_layer(self) -> None:
        link = FakeLink()
        circuit = Circuit.create_fast(link, relay(), timeout=1.0)
        client_nonce = link.sent[0].payload[:20]
        keys = kdf_tor(client_nonce + link.server_nonce)
        expected = CircuitLayer(keys["df"], keys["db"], keys["kf"], keys["kb"])
        self.assertEqual(len(circuit.layers), 1)
        self.assertEqual(circuit.hops[0].nickname, "bridge")
        self.assertEqual(
            circuit.layers[0].forward_cipher.process(b"cells"),
            expected.forward_cipher.process(b"cells"),
        )

    def test_rejects_a_bad_handshake_proof(self) -> None:
        with self.assertRaises(TorProtocolError):
            Circuit.create_fast(FakeLink(corrupt_proof=True), relay(), timeout=1.0)


if __name__ == "__main__":
    unittest.main()
