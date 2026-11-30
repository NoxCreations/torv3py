"""Onion descriptor caching with single-use introduction circuits.

The test drives the real rendezvous orchestration with fake circuits, so it
proves the HSDir fetch is skipped across repeated requests without touching the
Tor network.  Introduction circuits are deliberately not cached: Tor's
rend-spec says the client should close them after a successful INTRODUCE_ACK.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from torv3.cells import Commands
from torv3.client import TorClient
from torv3.errors import TorOnionError


class FakeOnion:
    blinded = b"b" * 32
    client_auth_key = None

    def __init__(self) -> None:
        self.decrypt_calls = 0

    def hostname(self) -> str:
        return "example.onion"

    def decrypt_descriptor(self, descriptor: bytes) -> dict:
        self.decrypt_calls += 1
        if descriptor != b"persisted descriptor":
            raise TorOnionError("descriptor signature is invalid")
        return {
            "revision": 7,
            "lifetime": 60,
            "introduction_points": [{"link_specifiers": []}],
        }

    def build_introduce1(self, point, rendezvous_key, specs, cookie):  # noqa: ANN001, ARG002
        return {"body": b"introduce"}

    def process_rend2(self, context, payload):  # noqa: ANN001, ARG002
        return {
            "df": b"d" * 32,
            "db": b"e" * 32,
            "kf": b"f" * 32,
            "kb": b"g" * 32,
        }


class FakeRendezvousCircuit:
    def __init__(self) -> None:
        self.closed = False

    def send_relay(self, command, stream_id, data, hop=None, early=False):  # noqa: ANN001, ARG002
        pass

    def wait_for_relay(self, expected_command, timeout):  # noqa: ANN001, ARG002
        if expected_command == Commands.RELAY_RENDEZVOUS_ESTABLISHED:
            return (expected_command, 0, b"", 2)
        if expected_command == Commands.RELAY_RENDEZVOUS2:
            return (expected_command, 0, b"\x00" * 64, 2)
        raise AssertionError(f"unexpected relay command {expected_command}")

    def hop_count(self) -> int:
        return 3

    def add_rendezvous_layer(self, df, db, kf, kb):  # noqa: ANN001, ARG002
        pass

    def close(self) -> None:
        self.closed = True


class FakeIntroCircuit:
    def __init__(self, fail: bool) -> None:
        self.fail = fail
        self.closed = False

    def send_relay(self, command, stream_id, data, hop=None, early=False):  # noqa: ANN001, ARG002
        pass

    def wait_for_relay(self, expected_command, timeout):  # noqa: ANN001, ARG002
        if self.fail:
            raise TorOnionError("introduction circuit failed")
        return (expected_command, 0, b"\x00\x00", 2)

    def hop_count(self) -> int:
        return 3

    def close(self) -> None:
        self.closed = True


class FakeRelay:
    def __init__(self, fingerprint: str) -> None:
        self.fingerprint = fingerprint
        self.ntor_onion_key = b"k" * 32


class OnionCacheTests(unittest.TestCase):
    def make_client(self):
        client = TorClient(None, guard_file=None)
        rendezvous = FakeRelay("RV" * 20)
        intro = FakeRelay("IN" * 20)
        state = {"fail_intro": False}
        builds = {"rendezvous": 0, "intro": 0}
        fetches = {"count": 0}

        client.pick_path = lambda hops, flags=(), exclude=(): [rendezvous]  # noqa: ARG005
        client.relay_from_link_specifiers = lambda specs: intro  # noqa: ARG005

        def build(target, exclude=None, attempts=3):  # noqa: ANN001, ARG001
            if target is rendezvous:
                builds["rendezvous"] += 1
                return FakeRendezvousCircuit()
            builds["intro"] += 1
            return FakeIntroCircuit(state["fail_intro"])

        def fetch(onion, timeout):  # noqa: ANN001, ARG001
            fetches["count"] += 1
            return (
                b"descriptor",
                {
                    "revision": 1,
                    "introduction_points": [{"link_specifiers": []}],
                },
            )

        client._build_circuit_to = build
        client._fetch_onion_descriptor = fetch
        return client, state, builds, fetches

    def test_repeated_requests_skip_hsdir_fetch_until_failure(self) -> None:
        client, state, builds, fetches = self.make_client()
        onion = FakeOnion()

        with patch("torv3.client.link_specifiers_for", return_value=[]):
            _, first_intro = client._onion_rendezvous(onion, 1.0)
            first_intro.close()
            _, second_intro = client._onion_rendezvous(onion, 1.0)
            second_intro.close()

            self.assertIsNot(first_intro, second_intro)
            self.assertTrue(first_intro.closed)
            self.assertTrue(second_intro.closed)
            self.assertEqual(fetches["count"], 1)
            self.assertEqual(builds["intro"], 2)
            self.assertEqual(builds["rendezvous"], 2)

            # A failed introduction invalidates the descriptor, so the next
            # attempt must go back to the HSDirs.
            state["fail_intro"] = True
            with self.assertRaises(TorOnionError):
                client._onion_rendezvous(onion, 1.0)
            self.assertEqual(len(client._onion_descriptors), 0)

            state["fail_intro"] = False
            _, third_intro = client._onion_rendezvous(onion, 1.0)
            third_intro.close()

        self.assertEqual(fetches["count"], 2)
        self.assertEqual(builds["intro"], 4)


class PersistedOnionCacheTests(unittest.TestCase):
    parsed = {
        "revision": 7,
        "lifetime": 60,
        "introduction_points": [{"link_specifiers": []}],
    }

    def test_public_descriptor_survives_restart_and_is_reverified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            onion = FakeOnion()
            first = TorClient(cache, guard_file=None)
            try:
                first._remember_onion_descriptor(
                    onion, b"persisted descriptor", self.parsed
                )
            finally:
                first.close()

            path = os.path.join(temporary, "onions.json")
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["version"], 1)
            self.assertIn(
                base64.b64encode(onion.blinded).decode(), payload["descriptors"]
            )

            second = TorClient(cache, guard_file=None)
            try:
                cached = second._cached_onion_descriptor(onion)
                self.assertIsNotNone(cached)
                self.assertEqual(cached[0], b"persisted descriptor")
                self.assertEqual(cached[1]["revision"], 7)
                # Loading the file does not bypass the descriptor signature
                # check: the first use decrypts/verifies the raw bytes again.
                self.assertEqual(onion.decrypt_calls, 1)
            finally:
                second.close()

    def test_client_auth_descriptor_is_not_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            onion = FakeOnion()
            onion.client_auth_key = b"k" * 32
            client = TorClient(
                os.path.join(temporary, "consensus.json"), guard_file=None
            )
            try:
                client._remember_onion_descriptor(
                    onion, b"persisted descriptor", self.parsed
                )
                self.assertFalse(
                    os.path.exists(os.path.join(temporary, "onions.json"))
                )
                self.assertIn(
                    client._onion_descriptor_key(onion), client._onion_descriptors
                )
            finally:
                client.close()

    def test_corrupt_persisted_descriptor_is_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            onion = FakeOnion()
            first = TorClient(cache, guard_file=None)
            try:
                first._remember_onion_descriptor(
                    onion, b"persisted descriptor", self.parsed
                )
            finally:
                first.close()

            path = os.path.join(temporary, "onions.json")
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
            for entry in payload["descriptors"].values():
                entry["descriptor"] = base64.b64encode(b"corrupt").decode()
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)

            second = TorClient(cache, guard_file=None)
            try:
                self.assertIsNone(second._cached_onion_descriptor(onion))
                self.assertEqual(second._onion_cache, {})
            finally:
                second.close()

    def test_expired_persisted_descriptor_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cache = os.path.join(temporary, "consensus.json")
            onion = FakeOnion()
            first = TorClient(cache, guard_file=None)
            try:
                first._remember_onion_descriptor(
                    onion, b"persisted descriptor", self.parsed
                )
            finally:
                first.close()

            path = os.path.join(temporary, "onions.json")
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
            for entry in payload["descriptors"].values():
                entry["expires_at"] = 1
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)

            second = TorClient(cache, guard_file=None)
            try:
                self.assertIsNone(second._cached_onion_descriptor(onion))
                self.assertEqual(onion.decrypt_calls, 0)
            finally:
                second.close()


if __name__ == "__main__":
    unittest.main()
