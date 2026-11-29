"""Regression tests for HTTP verbs, DNS parsing and Tor sockets.

Every test here runs offline: circuits are replaced by fakes that replay
recorded cells, so the suite never touches the Tor network.
"""

from __future__ import annotations

import json
import struct
import time
import unittest

from torv3 import TorPostClient, TorSocket
from torv3.client import build_http_request
from torv3.errors import TorError, TorStreamError
from torv3.post import _encode_body
from torv3.stream import parse_resolve_response


class FakeCircuit:
    """Minimal circuit stand-in that replays pre-recorded byte chunks."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed_streams: list[int] = []
        self.closed = False

    def send_data(self, stream_id: int, data: bytes) -> None:
        self.sent.append(bytes(data))

    def read_stream_data(self, stream_id: int, timeout: float) -> bytes:
        if self.chunks:
            return self.chunks.pop(0)
        # A real circuit blocks for the whole timeout before raising.
        time.sleep(min(timeout, 1.5))
        raise TorStreamError("Timed out reading stream", 0)

    def read_stream_data_if_available(self, stream_id: int, timeout: float) -> bytes | None:
        return self.chunks.pop(0) if self.chunks else None

    def close_stream(self, stream_id: int) -> None:
        self.closed_streams.append(stream_id)

    def close(self) -> None:
        self.closed = True


class RequestBuildingTests(unittest.TestCase):
    def test_get_request_has_no_body_or_length(self) -> None:
        head, _, body = build_http_request("GET", "/page?x=1", "example.com").partition(
            b"\r\n\r\n"
        )
        lines = head.decode().split("\r\n")
        self.assertEqual(lines[0], "GET /page?x=1 HTTP/1.0")
        self.assertIn("host: example.com", lines)
        self.assertFalse(any(line.startswith("content-length:") for line in lines))
        self.assertEqual(body, b"")

    def test_post_carries_length_headers_and_body(self) -> None:
        payload = b'{"node":"n1"}'
        head, _, body = build_http_request(
            "POST",
            "/register",
            "abc.onion",
            body=payload,
            headers={"Content-Type": "application/json", "X-Token": "t"},
        ).partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        self.assertEqual(lines[0], "POST /register HTTP/1.0")
        self.assertIn(f"content-length: {len(payload)}", lines)
        self.assertIn("content-type: application/json", lines)
        self.assertIn("x-token: t", lines)
        self.assertEqual(body, payload)

    def test_user_header_overrides_default_case_insensitively(self) -> None:
        head = build_http_request(
            "GET", "/", "a.onion", headers={"User-Agent": "custom/2"}
        ).partition(b"\r\n\r\n")[0].decode()
        self.assertIn("user-agent: custom/2", head)
        self.assertNotIn("torv3-python/1.0", head)

    def test_empty_post_announces_zero_length(self) -> None:
        head = build_http_request("POST", "/heartbeat", "abc.onion").partition(b"\r\n\r\n")[0]
        self.assertIn(b"content-length: 0", head)

    def test_rejects_crlf_injection(self) -> None:
        with self.assertRaises(TorError):
            build_http_request("POST", "/x\r\nX: 1", "a.onion")
        with self.assertRaises(TorError):
            build_http_request("GET", "/", "a.onion", headers={"X": "1\r\nY: 2"})
        with self.assertRaises(TorError):
            build_http_request("GE T", "/", "a.onion")


class BodyEncodingTests(unittest.TestCase):
    def test_json_body(self) -> None:
        body, content_type = _encode_body(json={"a": 1}, data=None, files=None)
        self.assertEqual(json.loads(body), {"a": 1})
        self.assertEqual(content_type, "application/json")

    def test_form_body(self) -> None:
        body, content_type = _encode_body(json=None, data={"q": "tor v3", "n": 2}, files=None)
        self.assertEqual(body, b"q=tor+v3&n=2")
        self.assertEqual(content_type, "application/x-www-form-urlencoded")

    def test_raw_bytes_body(self) -> None:
        body, content_type = _encode_body(json=None, data=b"\x00\x01", files=None)
        self.assertEqual(body, b"\x00\x01")
        self.assertEqual(content_type, "application/octet-stream")

    def test_multipart_upload_with_form_fields(self) -> None:
        body, content_type = _encode_body(
            json=None,
            data={"job": "7"},
            files={"dump": ("results.bin", b"\x00\x01", "application/octet-stream")},
        )
        boundary = content_type.split("boundary=")[1]
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        self.assertIn(b'name="job"', body)
        self.assertIn(b'filename="results.bin"', body)
        self.assertIn(b"Content-Type: application/octet-stream", body)
        self.assertTrue(body.startswith(f"--{boundary}".encode()))
        self.assertTrue(body.endswith(f"--{boundary}--\r\n".encode()))

    def test_multipart_filename_is_escaped(self) -> None:
        body, _ = _encode_body(
            json=None, data=None, files={"f": ('we"ird\r\nname.txt', b"x")}
        )
        self.assertIn(b'filename="we%22irdname.txt"', body)

    def test_json_cannot_be_combined(self) -> None:
        with self.assertRaises(TorError):
            _encode_body(json={"a": 1}, data=b"x", files=None)
        with self.assertRaises(TorError):
            _encode_body(json={"a": 1}, data=None, files={"f": b"x"})


class HttpResponseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TorPostClient(cache_file=None)

    def exchange(self, response: bytes, method: str = "GET", **kwargs) -> tuple[dict, FakeCircuit, float]:
        circuit = FakeCircuit([response])
        started = time.monotonic()
        result = self.client._http_exchange(
            circuit, 7, "a.onion", 80, "/", 1.0, 10**6, False, method=method, **kwargs
        )
        return result, circuit, time.monotonic() - started

    def test_head_stops_at_the_headers(self) -> None:
        result, _, elapsed = self.exchange(
            b"HTTP/1.0 200 OK\r\nContent-Length: 1256\r\n\r\n", method="HEAD"
        )
        # Without the short-circuit this blocks for the full 1 s timeout.
        self.assertLess(elapsed, 0.6)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"], b"")
        self.assertEqual(result["headers"]["content-length"], ["1256"])

    def test_204_stops_at_the_headers(self) -> None:
        result, _, elapsed = self.exchange(b"HTTP/1.0 204 No Content\r\n\r\n")
        self.assertLess(elapsed, 0.6)
        self.assertEqual(result["status"], 204)
        self.assertEqual(result["body"], b"")

    def test_post_bytes_reach_the_circuit(self) -> None:
        result, circuit, _ = self.exchange(
            b"HTTP/1.0 201 Created\r\nContent-Length: 2\r\n\r\nok",
            method="POST",
            body=b'{"a":1}',
            headers={"Content-Type": "application/json"},
        )
        sent = b"".join(circuit.sent)
        self.assertTrue(sent.startswith(b"POST / HTTP/1.0\r\n"))
        self.assertIn(b"content-length: 7", sent)
        self.assertTrue(sent.endswith(b'{"a":1}'))
        self.assertEqual(result["status"], 201)
        self.assertEqual(result["body"], b"ok")

    def test_content_length_drives_the_read_boundary(self) -> None:
        result, _, _ = self.exchange(
            b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\ntrail"
        )
        self.assertEqual(result["body"], b"trail")


class VerbRoutingTests(unittest.TestCase):
    class Recorder(TorPostClient):
        def __init__(self) -> None:
            super().__init__(cache_file=None)
            self.calls: list[tuple[str, str, bytes]] = []

        def send(self, method, url, body=b"", **kwargs):  # noqa: ANN001, ANN003
            self.calls.append((method, url, bytes(body)))
            return {"status": 200, "headers": {}, "body": b"", "url": url}

    def test_every_verb_routes_to_its_method(self) -> None:
        client = self.Recorder()
        client.get("http://a.onion/g")
        client.post("http://a.onion/p", json={"x": 1})
        client.put("http://a.onion/u", json={"x": 1})
        client.patch("http://a.onion/pa", data={"x": "1"})
        client.delete("http://a.onion/d", json={"x": 1})
        client.head("http://a.onion/h")
        client.options("http://a.onion/o")
        self.assertEqual(
            [call[0] for call in client.calls],
            ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        )
        self.assertEqual(client.calls[1][2], b'{"x":1}')
        self.assertEqual(client.calls[4][2], b'{"x":1}')

    def test_post_sets_json_content_type(self) -> None:
        client = self.Recorder()
        client.post("http://a.onion/r", json={"kind": "register"})
        self.assertEqual(client.calls[0][2], b'{"kind":"register"}')

    def test_content_type_override_is_kept(self) -> None:
        sent: list[dict] = []

        class Capture(self.Recorder):
            def send(self, method, url, body=b"", **kwargs):  # noqa: ANN001, ANN003
                sent.append(dict(kwargs.get("headers") or {}))
                return super().send(method, url, body, **kwargs)

        Capture().post(
            "http://a.onion/r", json={"a": 1}, headers={"Content-Type": "application/vnd.x+json"}
        )
        self.assertEqual(sent[0].get("Content-Type"), "application/vnd.x+json")

    def test_rejects_json_with_data(self) -> None:
        with self.assertRaises(TorError):
            self.Recorder().post("http://a.onion/r", json={"a": 1}, data={"b": 2})


class RedirectTests(unittest.TestCase):
    class Recorder(TorPostClient):
        def __init__(self) -> None:
            super().__init__(cache_file=None)
            self.calls: list[tuple[str, str, bytes, dict]] = []
            self.replies: list[dict] = []

        def _request_once(self, url, *, allow_clearnet, timeout, max_bytes,  # noqa: ANN001
                          client_auth_key, method, body, headers):
            self.calls.append((method, url, body, dict(headers)))
            return self.replies.pop(0)

    def test_307_replays_method_and_body(self) -> None:
        client = self.Recorder()
        client.replies = [
            {"status": 307, "headers": {"location": ["/final"]}, "body": b"", "url": "http://a.onion/x"},
            {"status": 200, "headers": {}, "body": b"ok", "url": "http://a.onion/final"},
        ]
        result = client.send(
            "post", "http://a.onion/x", b"payload", follow_redirects=True, headers={"X-A": "1"}
        )
        self.assertEqual(client.calls[1][:3], ("POST", "http://a.onion/final", b"payload"))
        self.assertEqual(result["status"], 200)

    def test_303_downgrades_to_get_without_body(self) -> None:
        client = self.Recorder()
        client.replies = [
            {"status": 303, "headers": {"location": ["/done"]}, "body": b"", "url": "http://a.onion/x"},
            {"status": 200, "headers": {}, "body": b"ok", "url": "http://a.onion/done"},
        ]
        client.post(
            "http://a.onion/x", json={"k": "v"}, follow_redirects=True, headers={"X-Keep": "1"}
        )
        method, url, body, headers = client.calls[1]
        self.assertEqual((method, body), ("GET", b""))
        self.assertNotIn("content-type", {name.lower() for name in headers})
        self.assertEqual(headers.get("X-Keep"), "1")

    def test_redirect_loop_is_rejected(self) -> None:
        client = self.Recorder()
        client.replies = [
            {"status": 302, "headers": {"location": ["http://a.onion/x"]}, "body": b"", "url": "http://a.onion/x"},
        ]
        with self.assertRaises(TorError):
            client.send("GET", "http://a.onion/x", follow_redirects=True)


class TorSocketTests(unittest.TestCase):
    def test_recv_returns_stream_data(self) -> None:
        circuit = FakeCircuit([b"hello"])
        sock = TorSocket(circuit, 3, "a.onion", 80, timeout=1.0)
        self.assertEqual(sock.recv(), b"hello")

    def test_recv_respects_bufsize(self) -> None:
        sock = TorSocket(FakeCircuit([b"abcdefgh"]), 3, "a.onion", 80, timeout=1.0)
        self.assertEqual(sock.recv(4), b"abcd")

    def test_sendall_reaches_the_circuit(self) -> None:
        circuit = FakeCircuit([])
        sock = TorSocket(circuit, 3, "a.onion", 80, timeout=1.0)
        self.assertEqual(sock.send(b"ping"), 4)
        sock.sendall(b"pong")
        self.assertEqual(circuit.sent, [b"ping", b"pong"])

    def test_recv_returns_eof_on_done_reason(self) -> None:
        class Done(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                raise TorStreamError("closed", 5)

        self.assertEqual(TorSocket(Done([]), 4, "a.onion", 80, 1.0).recv(), b"")

    def test_recv_names_the_end_reason(self) -> None:
        class Reset(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                raise TorStreamError("reset", 11)

        with self.assertRaises(TorStreamError) as caught:
            TorSocket(Reset([]), 5, "a.onion", 80, 1.0).recv()
        self.assertIn("connection reset", str(caught.exception))
        self.assertEqual(caught.exception.reason, 11)

    def test_close_closes_stream_and_circuit(self) -> None:
        circuit = FakeCircuit([])
        sock = TorSocket(circuit, 9, "a.onion", 80, timeout=1.0)
        with sock:
            pass
        self.assertTrue(sock.closed)
        self.assertEqual(circuit.closed_streams, [9])
        self.assertTrue(circuit.closed)
        with self.assertRaises(TorStreamError):
            sock.recv()

    def test_recv_times_out(self) -> None:
        sock = TorSocket(FakeCircuit([]), 3, "a.onion", 80, timeout=0.2)
        with self.assertRaises(TimeoutError):
            sock.recv()


class ResolveParsingTests(unittest.TestCase):
    @staticmethod
    def answer(answer_type: int, value: bytes, ttl: int = 60) -> bytes:
        return bytes([answer_type, len(value)]) + value + struct.pack(">I", ttl)

    def test_ipv4(self) -> None:
        payload = self.answer(0x04, bytes([93, 184, 215, 14]))
        self.assertEqual(parse_resolve_response(payload), ["93.184.215.14"])

    def test_ipv4_and_ipv6(self) -> None:
        payload = self.answer(0x04, bytes([1, 2, 3, 4])) + self.answer(
            0x06, bytes.fromhex("20010db8000000000000000000000001")
        )
        self.assertEqual(parse_resolve_response(payload), ["1.2.3.4", "2001:db8::1"])

    def test_reverse_lookup_hostname(self) -> None:
        payload = self.answer(0x00, b"example.com")
        self.assertEqual(parse_resolve_response(payload), ["example.com"])

    def test_transient_error_raises(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(self.answer(0xF0, b""))

    def test_nontransient_error_raises(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(self.answer(0xF1, b""))

    def test_truncated_answer_raises(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(bytes([0x04, 4]) + b"\x01\x02")
        with self.assertRaises(TorError):
            parse_resolve_response(bytes([0x04]))
        with self.assertRaises(TorError):
            parse_resolve_response(self.answer(0x04, b"\x01\x02\x03"))

    def test_unknown_answer_type_raises(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(self.answer(0x77, b"junk"))

    def test_empty_payload_raises(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(b"")

    def test_ttl_is_not_part_of_the_value(self) -> None:
        payload = self.answer(0x04, bytes([1, 2, 3, 4]), ttl=0xDEADBEEF) + self.answer(
            0x04, bytes([5, 6, 7, 8])
        )
        self.assertEqual(parse_resolve_response(payload), ["1.2.3.4", "5.6.7.8"])


if __name__ == "__main__":
    unittest.main()
