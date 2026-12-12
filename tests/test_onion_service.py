import hashlib
import os
import re
import secrets
import socket
import tempfile
import threading
import time
import unittest

from torv3.cells import Commands
from torv3.certs import parse_ed25519_cert
from torv3.circuit import Circuit
from torv3.crypto import ed25519_blind_public_key, mac_sha3
from torv3.directory import RelayInfo
from torv3.errors import TorConnectionError, TorDirectoryError, TorOnionError
from torv3.onion import OnionV3
from torv3.service import (
    IntroductionPoint,
    ServiceIdentity,
    TorOnionService,
    build_descriptor,
    build_rendezvous1,
    process_introduce2,
)


def make_relay(name: str = "intro") -> RelayInfo:
    return RelayInfo(
        nickname=name,
        fingerprint=hashlib.sha1(name.encode()).hexdigest().upper(),
        identity_digest=hashlib.sha1(name.encode()).digest(),
        address="192.0.2.10",
        or_port=9001,
        dir_port=0,
        flags=["Fast", "Running"],
        ntor_onion_key=secrets.token_bytes(32),
        ed25519_id=secrets.token_bytes(32),
    )


class OnionServiceProtocolTests(unittest.TestCase):
    def test_identity_is_persisted_and_has_a_valid_hostname(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = ServiceIdentity.load_or_create(directory)
            second = ServiceIdentity.load_or_create(directory)
            self.assertEqual(first.hostname, second.hostname)
            self.assertEqual(first.identity_seed, second.identity_seed)
            self.assertEqual(first.signing_seed, second.signing_seed)
            self.assertTrue(first.hostname.endswith(".onion"))
            self.assertEqual(len(first.identity_public), 32)
            self.assertTrue(os.path.exists(os.path.join(directory, "identity.key")))
            self.assertTrue(os.path.exists(os.path.join(directory, "signing.key")))

    def test_descriptor_round_trips_through_the_client_parser(self) -> None:
        identity = ServiceIdentity.generate()
        points = [
            IntroductionPoint.generate(make_relay("intro-a")),
            IntroductionPoint.generate(make_relay("intro-b")),
        ]
        descriptor = build_descriptor(identity, points, revision=7, lifetime=120)
        onion = OnionV3(identity.hostname)
        parsed = onion.decrypt_descriptor(descriptor)
        self.assertEqual(parsed["revision"], 7)
        self.assertEqual(parsed["lifetime"], 120)
        self.assertEqual(len(parsed["introduction_points"]), 2)
        for point, parsed_point in zip(points, parsed["introduction_points"], strict=True):
            self.assertEqual(parsed_point["auth_key"], point.auth_public)
            self.assertEqual(parsed_point["enc_key"], point.enc_public)
            self.assertEqual(parsed_point["onion_key"], point.relay.ntor_onion_key)
            self.assertTrue(parsed_point["link_specifiers"])

    def test_descriptor_is_signed_by_the_blinded_identity(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        descriptor = build_descriptor(identity, [point])
        text = descriptor.decode("latin-1")
        cert_text = re.search(
            r"-----BEGIN ED25519 CERT-----.*?-----END ED25519 CERT-----", text, re.S
        )
        self.assertIsNotNone(cert_text)
        cert = parse_ed25519_cert(cert_text.group(0))
        self.assertEqual(cert.type, 8)
        onion = OnionV3(identity.hostname)
        self.assertEqual(cert.extensions[4], onion.blinded)
        self.assertEqual(
            cert.extensions[4],
            ed25519_blind_public_key(
                identity.identity_public, onion.period_num, onion.period_length
            ),
        )
        # The client's verifier checks the blinded signature and extension.
        self.assertGreater(len(cert.raw), 64)

    def test_tampered_descriptor_is_rejected(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        descriptor = build_descriptor(identity, [point])
        tampered = descriptor.replace(b"revision-counter 1", b"revision-counter 2")
        with self.assertRaises(TorOnionError):
            OnionV3(identity.hostname).decrypt_descriptor(tampered)

    def test_hs_ntor_round_trip_matches_client_keys(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        descriptor = build_descriptor(identity, [point])
        onion = OnionV3(identity.hostname)
        parsed = onion.decrypt_descriptor(descriptor)
        rendezvous_key = secrets.token_bytes(32)
        cookie = secrets.token_bytes(20)
        specs = [{"type": 2, "data": b"\x02" * 20}]
        introduce = onion.build_introduce1(
            parsed["introduction_points"][0], rendezvous_key, specs, cookie
        )
        context = process_introduce2(point, onion, introduce["body"])
        self.assertEqual(context["cookie"], cookie)
        self.assertEqual(context["rendezvous_key"], rendezvous_key)
        self.assertEqual(context["rendezvous_specs"], specs)
        rendezvous = build_rendezvous1(context)
        keys = onion.process_rend2(introduce, rendezvous["payload"][20:])
        for name in ("df", "db", "kf", "kb"):
            self.assertEqual(keys[name], rendezvous["keys"][name])

    def test_official_hs_ntor_introduce1_test_vector(self) -> None:
        # rend-spec-v3 Appendix G: H | X | C | M.  The service must accept the
        # exact header and MAC produced by Tor's implementation.
        body = bytes.fromhex(
            "000000000000000000000000000000000000000002002034E171E4358E501BFF"
            "21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00"
            "BF04348B46D09AED726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5D"
            "ADBECCCB38E378304DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175F"
            "A446525C1B9D5530563C362FDFFB802DAB8CD9EBC7A5EE17DA62E37DEEB0EB18"
            "7FBB48C63298B0E83F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDA"
            "E31EF5F0913B9A9C7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3F"
            "C37CD95E5B8BFB3E35717012B78B4930569F895CB349A07538E42309C993223A"
            "EA77EF8AEA64F25DDEE97DA623F1AEC0A47F150002150455845C385E5606E41A"
            "9A199E7111D54EF2D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8"
        )
        point = IntroductionPoint.generate(make_relay())
        point.auth_public = bytes.fromhex(
            "34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F"
        )
        point.enc_private = bytes.fromhex(
            "A0ED5DBF94EEB2EDB3B514E4CF6ABFF6022051CC5F103391F1970A3FCD15296A"
        )
        point.enc_public = bytes.fromhex(
            "8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979"
        )
        onion = OnionV3(ServiceIdentity.generate().hostname)
        onion.subcred = bytes.fromhex(
            "0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57"
        )
        context = process_introduce2(point, onion, body)
        self.assertEqual(
            context["cookie"].hex().upper(),
            "6BD364C12638DD5C3BE23D76ACA05B04E6CE932C",
        )

    def test_a_tampered_introduce2_mac_is_rejected(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        onion = OnionV3(identity.hostname)
        introduce = onion.build_introduce1(
            {
                "auth_key": point.auth_public,
                "enc_key": point.enc_public,
            },
            secrets.token_bytes(32),
            [{"type": 2, "data": b"\x02" * 20}],
            secrets.token_bytes(20),
        )
        body = bytearray(introduce["body"])
        body[-1] ^= 1
        with self.assertRaises(TorOnionError):
            process_introduce2(point, onion, bytes(body))


class _FakeRendezvous:
    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.relay_events = [(Commands.RELAY_BEGIN, 1, b"", 0)]
        self.stream_events = [(Commands.RELAY_DATA, b"hello")]
        self.connected = False
        self.closed = False
        self.sent_lock = threading.Lock()

    def hop_count(self) -> int:
        return 3

    def next_relay_event(self, timeout: float):
        if self.relay_events:
            return self.relay_events.pop(0)
        time.sleep(min(timeout, 0.01))
        return None

    def send_relay(self, command, stream_id, data, hop) -> None:
        if command == Commands.RELAY_CONNECTED:
            self.connected = True

    def next_stream_event(self, stream_id, timeout):
        if self.stream_events:
            return self.stream_events.pop(0)
        if any(b"hello" in item for item in self.sent):
            return Commands.RELAY_END, b"\x00"
        time.sleep(min(timeout, 0.01))
        return None

    def send_data(self, stream_id, data) -> None:
        with self.sent_lock:
            self.sent.append(data)

    def close_stream(self, stream_id) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _RecordingCircuit:
    """Minimal circuit used by the live-found service regressions."""

    def __init__(self, kh: bytes = b"K" * 20, reply: bytes = b"\x00") -> None:
        self.kh = kh
        self.reply = reply
        self.sent: list[tuple[int, int, bytes, int]] = []
        self.closed = False
        self.hops: list[RelayInfo] = []

    def handshake_digest(self) -> bytes:
        return self.kh

    def hop_count(self) -> int:
        return 3

    def send_relay(self, command, stream_id, data, hop) -> None:
        self.sent.append((command, stream_id, data, hop))

    def wait_for_relay(self, command, timeout):
        return (command, 0, self.reply, 2)

    def next_relay_event(self, timeout):
        time.sleep(min(timeout, 0.01))
        return None

    def add_rendezvous_layer(self, *keys) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _RecordingClient:
    def __init__(self, circuit: _RecordingCircuit, relay: RelayInfo) -> None:
        self.circuit = circuit
        self.relay = relay

    def _build_circuit_to(self, target, *args, **kwargs):
        return self.circuit

    def relay_from_link_specifiers(self, specs):
        return self.relay


class _RefusingClient:
    """Client stub whose first relay refuses the ORPort on every build."""

    def __init__(self, relays: list[RelayInfo]) -> None:
        self.relays = relays
        self.picks: list[tuple[str, ...]] = []
        self.built: list[RelayInfo] = []

    def pick_path(self, hops, flags=(), exclude=()):  # noqa: ANN001, ARG002
        self.picks.append(tuple(exclude))
        for candidate in self.relays:
            if candidate.fingerprint not in exclude:
                return [candidate]
        raise TorDirectoryError("no usable relay left")

    def _build_circuit_to(self, target, *args, **kwargs):  # noqa: ANN002, ARG002
        self.built.append(target)
        if target is self.relays[0]:
            error = TorConnectionError("[Errno 111] Connection refused")
            error.failed_relay = target
            raise error
        return _RecordingCircuit()


class IntroPointFailoverTests(unittest.TestCase):
    """A refused introduction-point relay is not picked again."""

    def test_refused_introduction_relay_is_not_picked_again(self) -> None:
        refused = make_relay("refuser")
        healthy = make_relay("healthy")
        client = _RefusingClient([refused, healthy])
        service = TorOnionService(
            client,
            "127.0.0.1",
            1,
            identity=ServiceIdentity.generate(),
            intro_points=1,
        )
        try:
            service._refresh_introduction_points()
            self.assertEqual(
                [point.relay.fingerprint for point in service.intro_points],
                [healthy.fingerprint],
            )
            self.assertEqual(client.built, [refused, healthy])
            self.assertEqual(client.picks[0], ())
            self.assertIn(refused.fingerprint, client.picks[1])
        finally:
            service.stop()


class OnionServiceRegressionTests(unittest.TestCase):
    def test_descriptor_signature_is_unpadded_base64(self) -> None:
        identity = ServiceIdentity.generate()
        descriptor = build_descriptor(
            identity, [IntroductionPoint.generate(make_relay())]
        )
        signature = re.search(rb"^signature (\S+)$", descriptor, re.M)
        assert signature is not None
        self.assertEqual(len(signature.group(1)), 86)
        self.assertNotIn(b"=", signature.group(1))
        OnionV3(identity.hostname).decrypt_descriptor(descriptor)

    def test_establish_intro_uses_tor_sha3_mac_and_one_byte_status(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        circuit = _RecordingCircuit(reply=b"\x00")
        service = TorOnionService(
            _RecordingClient(circuit, point.relay),
            "127.0.0.1",
            1,
            identity=identity,
            intro_points=1,
        )
        try:
            service._establish_intro(point)
            self.assertTrue(point.established)
            command, stream_id, payload, hop = circuit.sent[-1]
            self.assertEqual(command, Commands.RELAY_ESTABLISH_INTRO)
            self.assertEqual((stream_id, hop), (0, 2))
            prefix = payload[: 1 + 2 + 32 + 1]
            self.assertEqual(payload[len(prefix) : len(prefix) + 32], mac_sha3(circuit.kh, prefix))
        finally:
            service.stop()

    def test_service_sends_rendezvous1_without_reestablishing_the_cookie(self) -> None:
        identity = ServiceIdentity.generate()
        point = IntroductionPoint.generate(make_relay())
        onion = OnionV3(identity.hostname)
        parsed = onion.decrypt_descriptor(build_descriptor(identity, [point]))
        cookie = secrets.token_bytes(20)
        introduce = onion.build_introduce1(
            parsed["introduction_points"][0],
            secrets.token_bytes(32),
            [{"type": 2, "data": b"\x02" * 20}],
            cookie,
        )
        circuit = _RecordingCircuit()
        service = TorOnionService(
            _RecordingClient(circuit, point.relay),
            "127.0.0.1",
            1,
            identity=identity,
            intro_points=1,
        )
        try:
            service._handle_introduce2(point, introduce["body"])
            commands = [item[0] for item in circuit.sent]
            self.assertEqual(commands, [Commands.RELAY_RENDEZVOUS1])
            self.assertTrue(circuit.sent[0][2].startswith(cookie))
        finally:
            service.stop()

    def test_legacy_sendme_opens_windows_without_a_tag(self) -> None:
        circuit = Circuit(object(), 1)  # type: ignore[arg-type]
        circuit.package_window[0] = 0
        circuit.sent_data_digests[0] = [b"x" * 20] * 100
        circuit.stream_package_window[7] = 0
        circuit.sent_stream_digests[7] = [b"y" * 20] * 50
        circuit._handle_sendme((Commands.RELAY_SENDME, 0, b"\x00", 0))
        circuit._handle_sendme((Commands.RELAY_SENDME, 7, b"", 0))
        self.assertEqual(circuit.package_window[0], Commands.CIRCWINDOW_INCREMENT)
        self.assertEqual(
            circuit.stream_package_window[7], Commands.STREAMWINDOW_INCREMENT
        )
        self.assertFalse(circuit.sent_data_digests[0])
        self.assertFalse(circuit.sent_stream_digests[7])


class OnionServiceForwardingTests(unittest.TestCase):
    def test_rendezvous_stream_is_forwarded_to_a_local_socket(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def echo() -> None:
            connection, _ = listener.accept()
            try:
                while not stop.is_set():
                    data = connection.recv(4096)
                    if not data:
                        break
                    connection.sendall(data)
            finally:
                connection.close()

        server_thread = threading.Thread(target=echo, daemon=True)
        server_thread.start()
        service = TorOnionService(
            None,
            "127.0.0.1",
            port,
            identity=ServiceIdentity.generate(),
        )
        circuit = _FakeRendezvous()
        worker = threading.Thread(
            target=service._serve_rendezvous, args=(circuit,), daemon=True
        )
        worker.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                with circuit.sent_lock:
                    if any(b"hello" in item for item in circuit.sent):
                        break
                time.sleep(0.01)
            self.assertTrue(circuit.connected)
            self.assertTrue(any(b"hello" in item for item in circuit.sent))
        finally:
            stop.set()
            listener.close()
            worker.join(timeout=2.0)
            service.stop()
            server_thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
