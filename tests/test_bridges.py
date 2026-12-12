import json
import unittest

from torv3.bridges import (
    BridgeLine,
    bridge_stream,
    default_snowflake_bridge,
    normalize_bridges,
    parse_bridge_line,
    parse_bridge_lines,
)
from torv3.errors import TorConnectionError, TorError
from torv3.snowflake import SnowflakeStream, encode_client_poll, parse_broker_answer

FINGERPRINT = "4C17FB532E20B2A8AC199441ECD2B0177B39E4B1"
SNOWFLAKE_FP = "2B280B23E1107BB62ABFC40DDCC8824814F80A72"


class BridgeLineTests(unittest.TestCase):
    def test_transport_bridge_line(self) -> None:
        bridge = parse_bridge_line(
            f"Bridge obfs4 192.0.2.10:443 {FINGERPRINT} cert=abc iat-mode=0"
        )
        self.assertEqual(bridge.method, "obfs4")
        self.assertEqual((bridge.address, bridge.port), ("192.0.2.10", 443))
        self.assertEqual(bridge.fingerprint, FINGERPRINT)
        self.assertEqual(bridge.params, {"cert": "abc", "iat-mode": "0"})
        self.assertEqual(bridge.endpoint, "192.0.2.10:443")

    def test_direct_bridge_without_transport(self) -> None:
        bridge = parse_bridge_line("Bridge 192.0.2.10:9001")
        self.assertIsNone(bridge.transport)
        self.assertEqual(bridge.method, "direct")
        self.assertIsNone(bridge.fingerprint)

    def test_ipv6_bridge(self) -> None:
        bridge = parse_bridge_line(f"[2001:db8::1]:9001 {FINGERPRINT}")
        self.assertEqual(bridge.address, "2001:db8::1")
        self.assertEqual(bridge.port, 9001)
        self.assertEqual(bridge.endpoint, "[2001:db8::1]:9001")

    def test_snowflake_parameters(self) -> None:
        bridge = parse_bridge_line(
            f"snowflake 192.0.2.3:80 {SNOWFLAKE_FP} "
            "url=https://snowflake-broker.torproject.net/ "
            "ice=stun:one.example:3478,stun:two.example:3478"
        )
        self.assertEqual(bridge.method, "snowflake")
        self.assertEqual(bridge.broker_url(), "https://snowflake-broker.torproject.net/")
        self.assertEqual(
            bridge.ice_servers(), ("stun:one.example:3478", "stun:two.example:3478")
        )

    def test_snowflake_defaults(self) -> None:
        bridge = default_snowflake_bridge()
        self.assertEqual(bridge.method, "snowflake")
        self.assertEqual(bridge.fingerprint, SNOWFLAKE_FP)
        self.assertTrue(bridge.broker_url().startswith("https://"))
        self.assertTrue(bridge.ice_servers())

    def test_bridge_database(self) -> None:
        text = (
            "# bridges\n\n"
            f"Bridge obfs4 192.0.2.10:443 {FINGERPRINT} cert=abc\n"
            f"Bridge snowflake 192.0.2.3:80 {SNOWFLAKE_FP}\n"
        )
        bridges = parse_bridge_lines(text)
        self.assertEqual([bridge.method for bridge in bridges], ["obfs4", "snowflake"])

    def test_normalize_accepts_strings_and_objects(self) -> None:
        parsed = parse_bridge_line(f"Bridge 192.0.2.10:9001 {FINGERPRINT}")
        self.assertEqual(len(normalize_bridges(parsed)), 1)
        self.assertEqual(
            len(normalize_bridges(f"Bridge 192.0.2.10:9001 {FINGERPRINT}\n")), 1
        )
        self.assertEqual(normalize_bridges(None), [])

    def test_rejects_invalid_lines(self) -> None:
        with self.assertRaises(TorError):
            parse_bridge_line("Bridge 192.0.2.10")  # no port
        with self.assertRaises(TorError):
            parse_bridge_line("Bridge 192.0.2.10:99999")
        with self.assertRaises(TorError):
            parse_bridge_line(f"Bridge obfs4 192.0.2.10:443 {FINGERPRINT} junk")

    def test_external_transports_are_refused(self) -> None:
        bridge = BridgeLine(
            transport="obfs4",
            address="192.0.2.10",
            port=443,
            fingerprint=FINGERPRINT,
        )
        with self.assertRaises(TorError) as caught:
            bridge_stream(bridge)
        self.assertIn("not embedded", str(caught.exception))


class SnowflakeStreamBufferTests(unittest.TestCase):
    def make_stream(self) -> SnowflakeStream:
        stream = SnowflakeStream.__new__(SnowflakeStream)
        stream._buffer = bytearray()
        stream._cond = __import__("threading").Condition()
        stream._closed = False
        stream._error = None
        return stream

    def test_messages_become_a_byte_stream(self) -> None:
        stream = self.make_stream()
        stream._on_message(b"abc")
        stream._on_message(b"def")
        self.assertEqual(stream.read_available(1.0), b"abcdef")
        self.assertIsNone(stream.read_available(0.01))

    def test_closed_stream_reports_eof(self) -> None:
        stream = self.make_stream()
        stream._closed = True
        self.assertEqual(stream.read_available(1.0), b"")

    def test_channel_error_is_raised(self) -> None:
        stream = self.make_stream()
        stream._error = RuntimeError("dtls failed")
        with self.assertRaises(TorConnectionError):
            stream.read_available(1.0)


class SnowflakeProtocolTests(unittest.TestCase):
    def test_client_poll_encoding(self) -> None:
        body = encode_client_poll("v=0\r\n...", SNOWFLAKE_FP)
        version, payload = body.split(b"\n", 1)
        self.assertEqual(version, b"1.0")
        message = json.loads(payload)
        offer = json.loads(message["offer"])
        self.assertEqual(offer, {"type": "offer", "sdp": "v=0\r\n..."})
        self.assertEqual(message["nat"], "unknown")
        self.assertEqual(message["fingerprint"], SNOWFLAKE_FP)

    def test_poll_omits_an_unknown_fingerprint(self) -> None:
        message = json.loads(encode_client_poll("v=0").split(b"\n", 1)[1])
        self.assertNotIn("fingerprint", message)

    def test_raw_sdp_answer(self) -> None:
        answer = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n"
        self.assertEqual(parse_broker_answer(200, answer.encode()), answer.strip())

    def test_json_answer(self) -> None:
        self.assertEqual(
            parse_broker_answer(200, b'{"answer":"v=0\\r\\n"}'), "v=0\r\n"
        )

    def test_nested_session_description_answer(self) -> None:
        answer = json.dumps(
            {"answer": json.dumps({"type": "answer", "sdp": "v=0\r\n"})}
        ).encode()
        self.assertEqual(parse_broker_answer(200, answer), "v=0\r\n")

    def test_broker_errors(self) -> None:
        with self.assertRaises(TorConnectionError):
            parse_broker_answer(503, b"")
        with self.assertRaises(TorConnectionError):
            parse_broker_answer(504, b"")
        with self.assertRaises(TorConnectionError):
            parse_broker_answer(200, b"not sdp")
        with self.assertRaises(TorConnectionError):
            parse_broker_answer(200, b'{"error":"no proxies"}')


if __name__ == "__main__":
    unittest.main()
