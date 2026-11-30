"""Regression tests for HTTP verbs, DNS parsing and Tor sockets.

Every test here runs offline: circuits are replaced by fakes that replay
recorded cells, so the suite never touches the Tor network.
"""

from __future__ import annotations

import json
import struct
import time
import unittest

from torv3 import TorClient, TorHTTPClient, TorPostClient, TorSocket
from torv3.cells import Commands, RelayCell
from torv3.circuit import Circuit, format_addr_port
from torv3.client import (
    HTTPConnection,
    build_http_request,
    format_authority,
    format_url,
    link_specifiers_for,
)
from torv3.directory import RelayInfo
from torv3.errors import TorError, TorStreamError
from torv3.pool import Channel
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
        self.client = TorHTTPClient(cache_file=None)

    def exchange(
        self, response: bytes, method: str = "GET", host: str = "a.onion", **kwargs
    ) -> tuple[dict, FakeCircuit, float]:
        circuit = FakeCircuit([response])
        connection = HTTPConnection(Channel(circuit), 7, host, 80, False, 1.0)
        started = time.monotonic()
        result, _reusable = self.client._http_exchange(
            connection, host, 80, "/", 1.0, 10**6, method=method, **kwargs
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
        self.assertTrue(sent.startswith(b"POST / HTTP/1.1\r\n"))
        self.assertIn(b"connection: keep-alive", sent.lower())
        self.assertIn(b"content-length: 7", sent)
        self.assertTrue(sent.endswith(b'{"a":1}'))
        self.assertEqual(result["status"], 201)
        self.assertEqual(result["body"], b"ok")

    def test_ipv6_host_header_is_bracketed(self) -> None:
        _, circuit, _ = self.exchange(
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", host="2001:db8::1"
        )
        self.assertIn(b"host: [2001:db8::1]", b"".join(circuit.sent))

    def test_content_length_drives_the_read_boundary(self) -> None:
        result, _, _ = self.exchange(
            b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\ntrail"
        )
        self.assertEqual(result["body"], b"trail")


class VerbRoutingTests(unittest.TestCase):
    class Recorder(TorHTTPClient):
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
    class Recorder(TorHTTPClient):
        def __init__(self) -> None:
            super().__init__(cache_file=None)
            self.calls: list[tuple[str, str, bytes, dict]] = []
            self.replies: list[dict] = []

        def _request_once(self, url, *, allow_clearnet, timeout, max_bytes,  # noqa: ANN001
                          client_auth_key, isolation_key=None, method, body, headers):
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

    def test_recv_all_reads_until_eof(self) -> None:
        class Eof(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                if self.chunks:
                    return self.chunks.pop(0)
                raise TorStreamError("closed", 6)  # REASON_DONE

        sock = TorSocket(Eof([b"ab", b"cd"]), 3, "a.onion", 80, 1.0)
        self.assertEqual(sock.recv_all(), b"abcd")

    def test_endpoint_and_timeout_accessors(self) -> None:
        sock = TorSocket(FakeCircuit([]), 3, "abc.onion", 443, timeout=2.5)
        self.assertEqual(sock.endpoint, "abc.onion:443")
        self.assertEqual(sock.gettimeout(), 2.5)
        sock.settimeout(7)
        self.assertEqual(sock.gettimeout(), 7)
        self.assertIn("abc.onion:443", repr(sock))

    def test_recv_all_treats_relay_timeout_as_eof_after_data(self) -> None:
        # Exit relays close finished streams with reason 6 (timeout) once the
        # peer has gone; recv_all must not turn that into a failure.
        class Timeout(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                if self.chunks:
                    return self.chunks.pop(0)
                raise TorStreamError("timeout", 7)  # REASON_TIMEOUT

        sock = TorSocket(Timeout([b"body"]), 4, "a.onion", 80, 1.0)
        self.assertEqual(sock.recv_all(), b"body")

    def test_recv_all_raises_timeout_before_any_data(self) -> None:
        class Timeout(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                raise TorStreamError("timeout", 7)  # REASON_TIMEOUT

        with self.assertRaises(TorStreamError):
            TorSocket(Timeout([]), 4, "a.onion", 80, 1.0).recv_all()

    def test_recv_returns_eof_on_done_reason(self) -> None:
        class Done(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                raise TorStreamError("closed", 6)  # REASON_DONE

        self.assertEqual(TorSocket(Done([]), 4, "a.onion", 80, 1.0).recv(), b"")

    def test_recv_names_the_end_reason(self) -> None:
        class Reset(FakeCircuit):
            def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
                raise TorStreamError("reset", 12)  # REASON_CONNRESET

        with self.assertRaises(TorStreamError) as caught:
            TorSocket(Reset([]), 5, "a.onion", 80, 1.0).recv()
        self.assertEqual(caught.exception.reason, 12)
        self.assertIn("connection reset", str(caught.exception))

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


class AliasAndRequestBodyTests(unittest.TestCase):
    def test_torpostclient_is_an_alias(self) -> None:
        self.assertIs(TorPostClient, TorHTTPClient)

    def test_request_body_encodes_json(self) -> None:
        calls: list[tuple] = []

        class Capture(TorHTTPClient):
            def __init__(self) -> None:
                super().__init__(cache_file=None)

            def send(self, method, url, body=b"", **kwargs):  # noqa: ANN001, ANN003
                calls.append((method, url, bytes(body), dict(kwargs.get("headers") or {})))
                return {"status": 200, "headers": {}, "body": b"", "url": url}

        Capture().request_body("PATCH", "http://a.onion/x", json={"a": 1})
        self.assertEqual(calls[0][0], "PATCH")
        self.assertEqual(calls[0][2], b'{"a":1}')
        self.assertEqual(calls[0][3].get("content-type"), "application/json")

    def test_request_body_without_payload(self) -> None:
        calls: list[tuple] = []

        class Capture(TorHTTPClient):
            def __init__(self) -> None:
                super().__init__(cache_file=None)

            def send(self, method, url, body=b"", **kwargs):  # noqa: ANN001, ANN003
                calls.append((method, url, bytes(body), dict(kwargs.get("headers") or {})))
                return {"status": 200, "headers": {}, "body": b"", "url": url}

        Capture().request_body("HEAD", "http://a.onion/x")
        self.assertEqual(calls[0][:3], ("HEAD", "http://a.onion/x", b""))
        self.assertNotIn("content-type", calls[0][3])

    def test_request_body_forwards_isolation_key(self) -> None:
        calls: list[dict] = []

        class Capture(TorHTTPClient):
            def __init__(self) -> None:
                super().__init__(cache_file=None)

            def send(self, method, url, body=b"", **kwargs):  # noqa: ANN001, ANN003
                calls.append(dict(kwargs))
                return {"status": 200, "headers": {}, "body": b"", "url": url}

        Capture().request_body("GET", "http://a.onion/x", isolation_key="job-1")
        self.assertEqual(calls[0]["isolation_key"], "job-1")


class StreamCircuit:
    """Circuit fake used by connect() and resolve()."""

    def __init__(self, begin_error: Exception | None = None) -> None:
        self.begins: list[tuple[str, int]] = []
        self.closed_streams: list[int] = []
        self.sent: list[bytes] = []
        self.relays: list[tuple[int, int, bytes, int | None]] = []
        self.chunks: list[bytes] = []
        self.closed = False
        self.begin_error = begin_error
        self.payload = b""
        self.reply_stream_id: int | None = None
        self._next_id = 1

    def allocate_stream_id(self) -> int:
        value = self._next_id
        self._next_id += 1
        return value

    def begin_stream(self, host, port, begin_dir=False, timeout=15.0):  # noqa: ANN001
        self.begins.append((host, port))
        if self.begin_error is not None:
            raise self.begin_error
        return self.allocate_stream_id()

    def hop_count(self) -> int:
        return 3

    def send_relay(self, command, stream_id, data, hop=None, early=False):  # noqa: ANN001
        self.relays.append((command, stream_id, bytes(data), hop))

    def wait_for_relay(self, expected_command, timeout=15.0):  # noqa: ANN001
        if self.reply_stream_id is not None:
            reply = self.reply_stream_id
        else:
            reply = self.relays[-1][1] if self.relays else 0
        return (expected_command, reply, self.payload, 2)

    def send_data(self, stream_id, data):  # noqa: ANN001
        self.sent.append(bytes(data))

    def read_stream_data(self, stream_id, timeout):  # noqa: ANN001
        return b""

    def read_stream_data_if_available(self, stream_id, timeout):  # noqa: ANN001
        return self.chunks.pop(0) if self.chunks else None

    def close_stream(self, stream_id):  # noqa: ANN001
        self.closed_streams.append(stream_id)

    def close(self) -> None:
        self.closed = True


class ConnectTests(unittest.TestCase):
    @staticmethod
    def make_client(circuit):  # noqa: ANN001
        client = TorClient(cache_file=None)
        client.pick_path = lambda hops, flags=(), exclude=(): [object()]  # noqa: ARG005
        client.pick_exit = lambda host, port, exclude=(): object()  # noqa: ARG005
        client._build_circuit_to = lambda target, exclude=None, attempts=3: circuit  # noqa: ARG005
        client.bootstrap = lambda force=False, ttl=3600: client  # noqa: ARG005
        return client

    def test_clearnet_needs_the_opt_in(self) -> None:
        with self.assertRaises(TorError):
            self.make_client(StreamCircuit()).connect("example.com", 80)

    def test_clearnet_stream_reads_and_is_pooled(self) -> None:
        circuit = StreamCircuit()
        circuit.chunks = [b"HTTP/1.1 200 OK\r\n\r\n"]
        client = self.make_client(circuit)
        sock = client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        self.assertEqual(circuit.begins, [("example.com", 80)])
        self.assertEqual(sock.recv(), b"HTTP/1.1 200 OK\r\n\r\n")
        sock.close()
        self.assertEqual(circuit.closed_streams, [1])
        # Closing the socket returns the circuit to the pool, not the network.
        self.assertFalse(circuit.closed)
        second = client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        second.close()
        self.assertEqual(circuit.begins, [("example.com", 80)] * 2)
        self.assertEqual(client.pool.stats()["reuses"], 1)

    def test_invalid_targets_are_rejected(self) -> None:
        client = self.make_client(StreamCircuit())
        for host, port in (
            ("example.com", 0),
            ("example.com", 70000),
            ("exa mple.com", 80),
            ("a/b", 80),
            ("", 80),
        ):
            with self.assertRaises(TorError):
                client.connect(host, port, allow_clearnet=True)

    def test_onion_stream_closes_the_single_use_introduction_circuit(self) -> None:
        circuit, intro = StreamCircuit(), StreamCircuit()
        client = self.make_client(circuit)
        onion = type("Onion", (), {"hostname": lambda self: "abc.onion"})()
        client._onion_for = lambda host, key: onion  # noqa: ARG005
        client._onion_rendezvous = lambda target, timeout: (circuit, intro)  # noqa: ARG005
        sock = client.connect("abc.onion", 443, timeout=5.0)
        self.assertEqual(circuit.begins, [("abc.onion", 443)])
        self.assertTrue(intro.closed)
        sock.close()
        self.assertFalse(circuit.closed)

    def test_failed_stream_closes_the_circuit(self) -> None:
        circuit = StreamCircuit(begin_error=TorStreamError("refused", 3))
        with self.assertRaises(TorStreamError):
            self.make_client(circuit).connect("example.com", 80, allow_clearnet=True)
        self.assertTrue(circuit.closed)

    def test_connect_brackets_ipv6_targets_on_the_wire(self) -> None:
        # End to end from connect() through the real Circuit into RELAY_BEGIN.
        link = FakeLink()
        circuit = Circuit(link, 0x80000001)
        circuit.next_stream_event = lambda stream_id, timeout: (  # noqa: ARG005
            Commands.RELAY_CONNECTED,
            b"",
        )
        sock = self.make_client(circuit).connect(
            "2001:db8::1", 80, allow_clearnet=True, timeout=5.0
        )
        begin = [
            cell for cell in link.cells if RelayCell.command(cell.payload) == Commands.RELAY_BEGIN
        ]
        self.assertEqual(len(begin), 1)
        self.assertEqual(RelayCell.data(begin[0].payload), b"[2001:db8::1]:80\x00")
        sock.close()


class ResolveTests(unittest.TestCase):
    @staticmethod
    def make_client(circuit):  # noqa: ANN001
        client = TorClient(cache_file=None)
        client.pick_path = lambda hops, flags=(), exclude=(): [object()]  # noqa: ARG005
        client._build_circuit_to = lambda target, exclude=None, attempts=3: circuit  # noqa: ARG005
        client.bootstrap = lambda force=False, ttl=3600: client  # noqa: ARG005
        return client

    @staticmethod
    def answer(value: bytes) -> bytes:
        return bytes([0x04, len(value)]) + value + struct.pack(">I", 60)

    def test_resolve_sends_relay_resolve_and_parses(self) -> None:
        circuit = StreamCircuit()
        circuit.payload = self.answer(bytes([1, 2, 3, 4]))
        self.assertEqual(
            self.make_client(circuit).resolve("example.com", timeout=5.0), ["1.2.3.4"]
        )
        command, stream_id, data, hop = circuit.relays[0]
        self.assertEqual(command, 11)  # RELAY_RESOLVE
        self.assertGreater(stream_id, 0)  # tor-spec requires a nonzero stream ID
        self.assertEqual(data, b"example.com\x00")
        self.assertEqual(hop, 2)
        # The circuit stays pooled for the next lookup instead of being destroyed.
        self.assertFalse(circuit.closed)

    def test_resolve_rejects_a_mismatched_stream_id(self) -> None:
        circuit = StreamCircuit()
        circuit.payload = self.answer(bytes([1, 2, 3, 4]))
        circuit.reply_stream_id = 99
        with self.assertRaises(TorError):
            self.make_client(circuit).resolve("example.com", timeout=5.0)
        self.assertTrue(circuit.closed)

    def test_resolve_reports_exit_failures(self) -> None:
        circuit = StreamCircuit()
        circuit.payload = bytes([0xF0, 0]) + struct.pack(">I", 0)
        with self.assertRaises(TorError):
            self.make_client(circuit).resolve("example.com", timeout=5.0)

    def test_resolve_rejects_bad_hostnames(self) -> None:
        client = self.make_client(StreamCircuit())
        for hostname in ("", "bad\r\nhost", "with space"):
            with self.assertRaises(TorError):
                client.resolve(hostname)


class FakeLink:
    """Link stand-in that records the cells a circuit writes."""

    def __init__(self) -> None:
        self.cells: list = []
        self.closed = False

    def send_cell(self, cell) -> None:  # noqa: ANN001
        self.cells.append(cell)

    def close(self) -> None:
        self.closed = True


class AddrPortTests(unittest.TestCase):
    def test_hostname(self) -> None:
        self.assertEqual(format_addr_port("example.com", 80), "example.com:80")

    def test_ipv4_is_unbracketed(self) -> None:
        self.assertEqual(format_addr_port("192.0.2.5", 443), "192.0.2.5:443")

    def test_ipv6_is_bracketed(self) -> None:
        # tor-spec §6.2 requires square brackets around an IPv6 ADDRESS.
        self.assertEqual(format_addr_port("2001:db8::1", 80), "[2001:db8::1]:80")

    def test_already_bracketed_is_not_doubled(self) -> None:
        self.assertEqual(format_addr_port("[2001:db8::1]", 80), "[2001:db8::1]:80")

    def test_empty_host(self) -> None:
        self.assertEqual(format_addr_port("", 0), ":0")

    def test_authority_brackets_ipv6(self) -> None:
        self.assertEqual(format_authority("2001:db8::1", 80, 80), "[2001:db8::1]")
        self.assertEqual(format_authority("2001:db8::1", 8080, 80), "[2001:db8::1]:8080")
        self.assertEqual(format_authority("example.com", 80, 80), "example.com")

    def test_url_brackets_ipv6(self) -> None:
        self.assertEqual(
            format_url("http", "2001:db8::1", 80, 80, "/x"), "http://[2001:db8::1]/x"
        )
        self.assertEqual(
            format_url("https", "2001:db8::1", 8443, 443, "/"), "https://[2001:db8::1]:8443/"
        )


class BeginStreamTests(unittest.TestCase):
    @staticmethod
    def make_circuit():
        link = FakeLink()
        circuit = Circuit(link, 0x80000001)
        circuit.next_stream_event = lambda stream_id, timeout: (  # noqa: ARG005
            Commands.RELAY_CONNECTED,
            b"",
        )
        return circuit, link

    def begin_data(self, host: str, port: int) -> bytes:
        """Run begin_stream and return the RELAY_BEGIN data field."""
        circuit, link = self.make_circuit()
        stream_id = circuit.begin_stream(host, port)
        self.assertGreater(stream_id, 0)
        cell = link.cells[0]
        self.assertEqual(cell.command, Commands.RELAY)
        self.assertEqual(RelayCell.command(cell.payload), Commands.RELAY_BEGIN)
        return RelayCell.data(cell.payload)

    def test_ipv6_begin_brackets_the_address(self) -> None:
        self.assertEqual(self.begin_data("2001:db8::1", 80), b"[2001:db8::1]:80\x00")

    def test_hostname_begin_is_unchanged(self) -> None:
        self.assertEqual(self.begin_data("example.com", 80), b"example.com:80\x00")

    def test_ipv4_begin_is_unbracketed(self) -> None:
        self.assertEqual(self.begin_data("192.0.2.5", 443), b"192.0.2.5:443\x00")

    def test_onion_begin_is_unchanged(self) -> None:
        host = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
        self.assertEqual(self.begin_data(host, 80), host.encode() + b":80\x00")


class LinkSpecifierTests(unittest.TestCase):
    @staticmethod
    def relay(address: str) -> RelayInfo:
        return RelayInfo(
            nickname="relay",
            fingerprint="AB" * 20,
            identity_digest=b"\x01" * 20,
            address=address,
            or_port=9001,
            dir_port=0,
            ed25519_id=b"\x02" * 32,
        )

    def test_ipv4_relay_uses_type_0x00(self) -> None:
        specs = link_specifiers_for(self.relay("192.0.2.5"))
        v4 = [spec for spec in specs if spec["type"] == 0x00]
        self.assertEqual(len(v4), 1)
        self.assertEqual(len(v4[0]["data"]), 6)  # 4-byte address + 2-byte port

    def test_ipv6_relay_uses_type_0x04(self) -> None:
        specs = link_specifiers_for(self.relay("2001:db8::1"))
        v6 = [spec for spec in specs if spec["type"] == 0x04]
        self.assertEqual(len(v6), 1)
        self.assertEqual(len(v6[0]["data"]), 18)  # 16-byte address + 2-byte port
        self.assertEqual(v6[0]["data"][:16], bytes.fromhex("20010db8000000000000000000000001"))
        self.assertFalse([spec for spec in specs if spec["type"] == 0x00])

    def test_identity_specifiers_are_present(self) -> None:
        types = {spec["type"] for spec in link_specifiers_for(self.relay("192.0.2.5"))}
        self.assertEqual(types, {0x00, 0x02, 0x03})


class KeepAliveTests(unittest.TestCase):
    """Framed responses keep the stream open for the next request."""

    def setUp(self) -> None:
        self.client = TorHTTPClient(cache_file=None)

    def exchange(self, raw: bytes, client=None) -> tuple[dict, bool, FakeCircuit]:
        client = client or self.client
        circuit = FakeCircuit([raw])
        connection = HTTPConnection(Channel(circuit), 3, "a.onion", 80, False, 1.0)
        response, reusable = client._http_exchange(
            connection, "a.onion", 80, "/", 1.0, 10**6
        )
        return response, reusable, circuit

    def test_content_length_response_is_reusable(self) -> None:
        response, reusable, circuit = self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        )
        self.assertEqual(response["body"], b"ok")
        self.assertTrue(reusable)
        sent = b"".join(circuit.sent).lower()
        self.assertIn(b"http/1.1", sent)
        self.assertIn(b"connection: keep-alive", sent)

    def test_connection_close_response_is_not_reusable(self) -> None:
        _, reusable, _ = self.exchange(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        self.assertFalse(reusable)

    def test_unframed_response_is_not_reusable(self) -> None:
        _, reusable, _ = self.exchange(b"HTTP/1.1 200 OK\r\n\r\nbody")
        self.assertFalse(reusable)

    def test_chunked_response_is_reusable(self) -> None:
        raw = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"2\r\nok\r\n0\r\n\r\n"
        )
        _, reusable, _ = self.exchange(raw)
        self.assertTrue(reusable)

    def test_reuse_can_be_disabled_per_client(self) -> None:
        client = TorHTTPClient(cache_file=None, reuse_circuits=False)
        _, reusable, circuit = self.exchange(
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", client
        )
        self.assertFalse(reusable)
        self.assertIn(b"HTTP/1.0", b"".join(circuit.sent))

    def test_cached_connection_is_handed_back(self) -> None:
        circuit = FakeCircuit([b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"])
        connection = HTTPConnection(Channel(circuit), 3, "a.onion", 80, False, 1.0)
        connection.cache_key = "k|a.onion:80|plain"
        self.client._release_http(connection, reuse=True)
        self.assertIn("k|a.onion:80|plain", self.client._http_cache)

        def factory() -> Channel:  # pragma: no cover - must not run
            raise AssertionError("a cached connection must be reused")

        again = self.client._open_http("a.onion", 80, False, 1.0, "k", factory)
        self.assertIs(again, connection)
        self.assertTrue(again.reused)
        again.close()

    def test_close_drops_cached_connections(self) -> None:
        circuit = FakeCircuit([b"HTTP/1.1 200 OK\r\n\r\n"])
        connection = HTTPConnection(Channel(circuit), 3, "a.onion", 80, False, 1.0)
        connection.cache_key = "k"
        self.client._release_http(connection, reuse=True)
        self.client.close()
        self.assertFalse(self.client._http_cache)
        self.assertTrue(connection.closed)


class PaddingTests(unittest.TestCase):
    """Client-side VPADDING cells (tor-spec: recipients ignore them)."""

    @staticmethod
    def make_circuit() -> tuple[Circuit, FakeLink]:
        link = FakeLink()
        return Circuit(link, 0x80000001), link

    def test_padding_is_off_by_default(self) -> None:
        circuit, link = self.make_circuit()
        circuit._maybe_pad()
        self.assertEqual(link.cells, [])

    def test_pad_sends_one_vpadding_cell(self) -> None:
        circuit, link = self.make_circuit()
        circuit.pad(7)
        self.assertEqual(link.cells[0].command, Commands.VPADDING)
        self.assertEqual(len(link.cells[0].payload), 7)
        self.assertTrue(link.cells[0].variable)

    def test_enable_padding_emits_while_waiting(self) -> None:
        circuit, link = self.make_circuit()
        circuit.enable_padding((0.0, 0.0))
        circuit._maybe_pad()
        circuit._maybe_pad()
        self.assertEqual(
            [cell.command for cell in link.cells],
            [Commands.VPADDING, Commands.VPADDING],
        )

    def test_padding_payload_is_random(self) -> None:
        circuit, link = self.make_circuit()
        circuit.pad()
        circuit.pad()
        self.assertNotEqual(link.cells[0].payload, link.cells[1].payload)

    def test_closed_circuit_cannot_pad(self) -> None:
        circuit, _ = self.make_circuit()
        circuit.closed = True
        with self.assertRaises(TorError):
            circuit.pad()


class SocketOwnershipTests(unittest.TestCase):
    def test_on_close_keeps_the_circuit_alive(self) -> None:
        circuit = FakeCircuit([])
        calls: list[bool] = []
        sock = TorSocket(
            circuit, 9, "a.onion", 80, 1.0, on_close=lambda: calls.append(True)
        )
        sock.close()
        self.assertEqual(calls, [True])
        self.assertFalse(circuit.closed)
        self.assertEqual(circuit.closed_streams, [9])

    def test_without_on_close_the_circuit_is_closed(self) -> None:
        circuit = FakeCircuit([])
        TorSocket(circuit, 9, "a.onion", 80, 1.0).close()
        self.assertTrue(circuit.closed)

    def test_ipv6_endpoint_is_bracketed(self) -> None:
        self.assertEqual(
            TorSocket(FakeCircuit([]), 1, "2001:db8::1", 80).endpoint,
            "[2001:db8::1]:80",
        )


if __name__ == "__main__":
    unittest.main()
