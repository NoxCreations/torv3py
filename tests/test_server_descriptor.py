import base64
import hashlib
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from torv3.directory import fingerprint_of, verify_server_descriptor
from torv3.errors import TorDirectoryError


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip("=")


def _rsa_sign_raw(key, digest: bytes) -> bytes:
    """Tor's RSA signature: PKCS#1 v1.5 padding over the bare hash, no DigestInfo."""
    numbers = key.private_numbers()
    size = (numbers.public_numbers.n.bit_length() + 7) // 8
    block = b"\x00\x01" + b"\xff" * (size - 3 - len(digest)) + b"\x00" + digest
    signature = pow(int.from_bytes(block, "big"), numbers.d, numbers.public_numbers.n)
    return signature.to_bytes(size, "big")


def _identity_cert(identity_key, signing_key: bytes) -> bytes:
    expires = int(time.time() // 3600) + 24
    body = (
        bytes([1, 4])
        + expires.to_bytes(4, "big")
        + bytes([1])
        + signing_key
        + bytes([1])
        + (32).to_bytes(2, "big")
        + bytes([4, 0])
        + identity_key.public_key().public_bytes_raw()
    )
    return body + identity_key.sign(body)


def build_descriptor(ntor: bytes = b"n" * 32):
    identity_key = ed25519.Ed25519PrivateKey.generate()
    signing_key = ed25519.Ed25519PrivateKey.generate()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (
        rsa_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.PKCS1,
        )
        .decode()
    )
    fingerprint = fingerprint_of(public_pem)
    cert = _identity_cert(identity_key, signing_key.public_key().public_bytes_raw())

    prefix = (
        "router testbridge 192.0.2.10 443 0 0\n"
        "signing-key\n" + public_pem + "identity-ed25519\n"
        "-----BEGIN ED25519 CERT-----\n"
        + _b64(cert)
        + "\n-----END ED25519 CERT-----\n"
        "master-key-ed25519 "
        + _b64(identity_key.public_key().public_bytes_raw())
        + "\n"
        "ntor-onion-key " + _b64(ntor) + "\n"
    )
    signed_ed = prefix + "router-sig-ed25519 "
    digest = hashlib.sha256(
        b"Tor router descriptor signature v1" + signed_ed.encode()
    ).digest()
    prefix += "router-sig-ed25519 " + _b64(signing_key.sign(digest)) + "\n"
    prefix += "router-signature\n"
    rsa_digest = hashlib.sha1(prefix.encode()).digest()
    signature = _rsa_sign_raw(rsa_key, rsa_digest)
    document = (
        prefix
        + "-----BEGIN SIGNATURE-----\n"
        + base64.b64encode(signature).decode()
        + "\n-----END SIGNATURE-----\n"
    )
    return document, fingerprint, identity_key, signing_key, ntor


class ServerDescriptorTests(unittest.TestCase):
    def test_verifies_a_signed_bridge_descriptor(self) -> None:
        document, fingerprint, identity_key, signing_key, ntor = build_descriptor()
        relay = verify_server_descriptor(document, fingerprint)
        self.assertEqual(relay.nickname, "testbridge")
        self.assertEqual(relay.fingerprint, fingerprint)
        self.assertEqual(relay.identity_digest.hex().upper(), fingerprint)
        self.assertEqual(relay.address, "192.0.2.10")
        self.assertEqual(relay.or_port, 443)
        self.assertEqual(relay.ntor_onion_key, ntor)
        self.assertEqual(
            relay.ed25519_id, identity_key.public_key().public_bytes_raw()
        )
        self.assertEqual(relay.flags, ["Guard", "Running"])

    def test_rejects_a_descriptor_from_another_identity(self) -> None:
        document, _, _, _, _ = build_descriptor()
        with self.assertRaises(TorDirectoryError):
            verify_server_descriptor(document, "00" * 20)

    def test_rejects_tampering(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        tampered = document.replace("ntor-onion-key ", "ntor-onion-key X", 1)
        with self.assertRaises(TorDirectoryError):
            verify_server_descriptor(tampered, fingerprint)

    def test_rejects_a_tampered_ed25519_signature(self) -> None:
        document, fingerprint, _, _, _ = build_descriptor()
        marker = "router-sig-ed25519 "
        position = document.index(marker) + len(marker)
        signature = document[position : position + 86]
        replacement = ("A" if signature[0] != "A" else "B") + signature[1:]
        tampered = document[:position] + replacement + document[position + 86 :]
        with self.assertRaises(TorDirectoryError):
            verify_server_descriptor(tampered, fingerprint)


if __name__ == "__main__":
    unittest.main()
