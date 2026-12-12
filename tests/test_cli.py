"""Offline tests for the command-line interface."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import torv3.__main__ as cli
from torv3.errors import TorBridgeDiscoveryError, TorError, TorStreamError


class FakeSocket:
    def __init__(self, chunks: list[bytes], error: Exception | None = None) -> None:
        self.chunks = list(chunks)
        self.error = error
        self.sent: list[bytes] = []
        self.closed = False

    def sendall(self, data) -> None:  # noqa: ANN001
        self.sent.append(bytes(data))

    def recv(self, bufsize: int = 65536) -> bytes:
        if self.chunks:
            return self.chunks.pop(0)
        if self.error is not None:
            raise self.error
        raise TimeoutError("timed out reading from the fake socket")

    def close(self) -> None:
        self.closed = True


class FakeClient:
    """Stand-in for TorHTTPClient that records the parsed request."""

    instances: list["FakeClient"] = []
    fail_with: Exception | None = None
    socket_chunks: list[bytes] = [b"reply"]
    socket_error: Exception | None = None
    sockets: list[FakeSocket] = []
    resolve_answers: dict[str, list[str]] = {}
    resolve_errors: dict[str, Exception] = {}
    timings: dict[str, float] = {}
    retry_notes: list[dict] = []
    pool = None

    def __init__(self, cache_file=None, **options) -> None:  # noqa: ANN003
        self.cache_file = cache_file
        self.options = options
        self.calls: list[dict] = []
        self.connects: list[dict] = []
        self.resolutions: list[dict] = []
        self.downloads: list[dict] = []
        self.timings = dict(type(self).timings)
        self.retry_notes: list[dict] = list(type(self).retry_notes)
        self.closed = False

    @classmethod
    def create(cls, cache_file=None, **options):  # noqa: ANN003
        instance = cls(cache_file, **options)
        cls.instances.append(instance)
        return instance

    def close(self) -> None:
        self.closed = True

    def request_body(self, method, url, **kwargs):  # noqa: ANN001, ANN003
        self.calls.append({"method": method, "url": url, **kwargs})
        if FakeClient.fail_with is not None:
            raise FakeClient.fail_with
        return {
            "status": 200,
            "headers": {"content-type": ["text/plain"], "x-multi": ["a", "b"]},
            "body": b"hello body",
            "url": url,
        }

    def request(self, url, *args, **kwargs):  # pragma: no cover
        raise AssertionError("the CLI must go through request_body or download")

    def download(self, url, path, **kwargs):  # noqa: ANN001, ANN003
        self.downloads.append({"url": url, "path": path, **kwargs})
        if FakeClient.fail_with is not None:
            raise FakeClient.fail_with
        with open(path, "wb") as handle:
            handle.write(b"hello body")
        return {"path": path, "bytes": 10, "status": 200, "url": url}

    def connect(self, host, port, **kwargs):  # noqa: ANN001, ANN003
        self.connects.append({"host": host, "port": port, **kwargs})
        if FakeClient.fail_with is not None:
            raise FakeClient.fail_with
        sock = FakeSocket(FakeClient.socket_chunks, FakeClient.socket_error)
        FakeClient.sockets.append(sock)
        return sock

    def resolve(self, hostname, **kwargs):  # noqa: ANN001, ANN003
        self.resolutions.append({"name": hostname, **kwargs})
        error = FakeClient.resolve_errors.get(hostname)
        if error is not None:
            raise error
        return FakeClient.resolve_answers.get(hostname, [])


class Stdout:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def write(self, value: str) -> int:
        return len(value)

    def flush(self) -> None:
        pass


class CliHarness(unittest.TestCase):
    def setUp(self) -> None:
        FakeClient.instances = []
        FakeClient.fail_with = None
        FakeClient.socket_chunks = [b"reply"]
        FakeClient.socket_error = None
        FakeClient.sockets = []
        FakeClient.resolve_answers = {"example.com": ["1.2.3.4", "2001:db8::1"]}
        FakeClient.resolve_errors = {}
        FakeClient.timings = {}
        FakeClient.retry_notes = []
        patcher = mock.patch.object(cli, "TorHTTPClient", FakeClient)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, argv: list[str], stdin: bytes | None = None):
        stdout, stderr = Stdout(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("sys.stdout", stdout))
            stack.enter_context(mock.patch("sys.stderr", stderr))
            if stdin is not None:
                fake_stdin = type("Stdin", (), {"buffer": io.BytesIO(stdin)})()
                stack.enter_context(mock.patch("sys.stdin", fake_stdin))
            try:
                code = cli.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, stdout.buffer.getvalue(), stderr.getvalue()

    @property
    def last_call(self) -> dict:
        self.assertEqual(len(FakeClient.instances), 1)
        self.assertEqual(len(FakeClient.instances[0].calls), 1)
        return FakeClient.instances[0].calls[0]


class CliTests(CliHarness):
    """HTTP mode: verbs, bodies, headers, output and validation."""

    # -- GET and output ----------------------------------------------------

    def test_get_writes_body_and_status(self) -> None:
        code, out, err = self.run_cli(["http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"hello body")
        self.assertIn("HTTP 200 http://a.onion/x (10 bytes)", err)
        call = self.last_call
        self.assertEqual(call["method"], "GET")
        self.assertIsNone(call["headers"])
        for key in ("json", "data", "files"):
            self.assertNotIn(key, call)

    def test_include_prints_headers(self) -> None:
        code, _, err = self.run_cli(["http://a.onion/x", "-i"])
        self.assertEqual(code, 0)
        self.assertIn("content-type: text/plain", err)
        self.assertIn("x-multi: b", err)

    def test_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            code, out, _ = self.run_cli(["http://a.onion/x", "-o", path])
            self.assertEqual(code, 0)
            self.assertEqual(out, b"")
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"hello body")
            download = FakeClient.instances[0].downloads[0]
            self.assertEqual(download["path"], path)
            self.assertFalse(download["resume"])

    def test_output_streams_with_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            code, _, _ = self.run_cli(["http://a.onion/x", "-o", path, "--resume"])
            self.assertEqual(code, 0)
            self.assertTrue(FakeClient.instances[0].downloads[0]["resume"])

    def test_resume_requires_output(self) -> None:
        code, _, err = self.run_cli(["http://a.onion/x", "--resume"])
        self.assertEqual(code, 2)
        self.assertIn("--resume requires --output", err)

    def test_resume_rejects_non_get(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            code, _, err = self.run_cli(["-X", "POST", "http://a.onion/x", "-o", path, "--resume"])
            self.assertEqual(code, 2)
            self.assertIn("only applies to GET", err)

    def test_flags_are_forwarded(self) -> None:
        code, _, _ = self.run_cli(
            [
                "http://example.com/",
                "--cache",
                "/tmp/consensus.json",
                "-L",
                "--allow-clearnet",
                "--timeout",
                "12",
                "--max-bytes",
                "99",
                "--max-redirects",
                "2",
                "--client-auth-key",
                "a2V5",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(FakeClient.instances[0].cache_file, "/tmp/consensus.json")
        call = self.last_call
        self.assertTrue(call["follow_redirects"])
        self.assertTrue(call["allow_clearnet"])
        self.assertEqual(call["timeout"], 12.0)
        self.assertEqual(call["max_bytes"], 99)
        self.assertEqual(call["max_redirects"], 2)
        self.assertEqual(call["client_auth_key"], "a2V5")

    def test_method_flag_is_upper_cased(self) -> None:
        for flag in ("post", "POST", "put", "patch", "delete", "head", "options"):
            FakeClient.instances = []
            code, _, _ = self.run_cli(["-X", flag, "http://a.onion/x"])
            self.assertEqual(code, 0)
            self.assertEqual(self.last_call["method"], flag.upper())

    # -- JSON --------------------------------------------------------------

    def test_json_body(self) -> None:
        code, _, _ = self.run_cli(["--json", '{"a": [1, 2]}', "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["json"], {"a": [1, 2]})
        self.assertNotIn("data", self.last_call)

    def test_json_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"kind": "heartbeat"}')
            code, _, _ = self.run_cli(["--json", f"@{path}", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["json"], {"kind": "heartbeat"})

    def test_invalid_json_exits_2(self) -> None:
        code, _, err = self.run_cli(["--json", "{not json", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)
        self.assertEqual(FakeClient.instances, [])

    # -- raw data ----------------------------------------------------------

    def test_raw_data(self) -> None:
        code, _, _ = self.run_cli(["-X", "POST", "-d", "raw bytes", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["data"], b"raw bytes")

    def test_data_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "payload.bin")
            with open(path, "wb") as handle:
                handle.write(b"\x00\x01\x02")
            code, _, _ = self.run_cli(["-d", f"@{path}", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["data"], b"\x00\x01\x02")

    def test_data_from_stdin(self) -> None:
        code, _, _ = self.run_cli(["-d", "-", "http://a.onion/x"], stdin=b"from stdin")
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["data"], b"from stdin")

    def test_missing_data_file_exits_2(self) -> None:
        code, _, err = self.run_cli(["-d", "@/nonexistent/payload", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    # -- form fields and uploads ------------------------------------------

    def test_form_fields(self) -> None:
        code, _, _ = self.run_cli(["-F", "a=1", "-F", "b=two", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["data"], {"a": "1", "b": "two"})

    def test_file_upload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "results.bin")
            with open(path, "wb") as handle:
                handle.write(b"\xde\xad")
            code, _, _ = self.run_cli(["--file", f"dump={path}", "http://a.onion/x"])
        self.assertEqual(code, 0)
        filename, payload, content_type = self.last_call["files"]["dump"]
        self.assertEqual(filename, "results.bin")
        self.assertEqual(payload, b"\xde\xad")
        self.assertEqual(content_type, "application/octet-stream")
        self.assertNotIn("data", self.last_call)

    def test_form_and_file_together(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.bin")
            with open(path, "wb") as handle:
                handle.write(b"x")
            code, _, _ = self.run_cli(
                ["-F", "job=7", "--file", f"dump={path}", "http://a.onion/x"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["data"], {"job": "7"})
        self.assertIn("dump", self.last_call["files"])

    def test_bad_form_exits_2(self) -> None:
        code, _, err = self.run_cli(["-F", "novalue", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("NAME=VALUE", err)

    def test_bad_file_exits_2(self) -> None:
        code, _, err = self.run_cli(["--file", "novalue", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("NAME=PATH", err)

    # -- headers -----------------------------------------------------------

    def test_headers_are_forwarded(self) -> None:
        code, _, _ = self.run_cli(
            ["-H", "Authorization: Bearer tok", "-H", "X-A: b", "http://a.onion/x"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            self.last_call["headers"], {"Authorization": "Bearer tok", "X-A": "b"}
        )

    def test_bad_header_exits_2(self) -> None:
        code, _, err = self.run_cli(["-H", "novalue", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("NAME: VALUE", err)

    # -- conflicts and failures -------------------------------------------

    def test_json_conflicts_with_data(self) -> None:
        code, _, err = self.run_cli(["--json", "{}", "-d", "x", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)

    def test_data_conflicts_with_form(self) -> None:
        code, _, err = self.run_cli(["-d", "x", "-F", "a=1", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)

    def test_json_conflicts_with_file(self) -> None:
        code, _, err = self.run_cli(["--json", "{}", "--file", "a=/etc/hostname", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)

    def test_tor_error_exits_1(self) -> None:
        FakeClient.fail_with = TorError("boom")
        code, out, err = self.run_cli(["http://a.onion/x"])
        self.assertEqual(code, 1)
        self.assertIn("torv3: boom", err)
        self.assertEqual(out, b"")

    def test_missing_url_exits_2(self) -> None:
        code, _, err = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("required", err)


class ResolveCliTests(CliHarness):
    def test_resolve_prints_answers(self) -> None:
        code, out, _ = self.run_cli(["--resolve", "example.com"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"1.2.3.4\n2001:db8::1\n")
        call = FakeClient.instances[0].resolutions[0]
        self.assertEqual(call["name"], "example.com")
        self.assertEqual(call["timeout"], 45.0)

    def test_resolve_is_repeatable(self) -> None:
        FakeClient.resolve_answers = {"a.onion": ["10.0.0.1"], "example.com": ["1.2.3.4"]}
        code, out, _ = self.run_cli(["--resolve", "a.onion", "--resolve", "example.com"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"10.0.0.1\n1.2.3.4\n")
        names = [call["name"] for call in FakeClient.instances[0].resolutions]
        self.assertEqual(names, ["a.onion", "example.com"])

    def test_resolve_failure_exits_1(self) -> None:
        FakeClient.resolve_errors = {"bad.example": TorError("no answer")}
        code, out, err = self.run_cli(["--resolve", "bad.example"])
        self.assertEqual(code, 1)
        self.assertIn("torv3: no answer", err)
        self.assertEqual(out, b"")

    def test_resolve_continues_after_a_failure(self) -> None:
        FakeClient.resolve_errors = {"bad.example": TorError("no answer")}
        FakeClient.resolve_answers = {"example.com": ["1.2.3.4"]}
        code, out, _ = self.run_cli(["--resolve", "bad.example", "--resolve", "example.com"])
        self.assertEqual(code, 1)
        self.assertEqual(out, b"1.2.3.4\n")

    def test_resolve_writes_the_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "dns.txt")
            code, out, _ = self.run_cli(["--resolve", "example.com", "-o", path])
            self.assertEqual(code, 0)
            self.assertEqual(out, b"")
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"1.2.3.4\n2001:db8::1\n")

    def test_resolve_rejects_a_url(self) -> None:
        code, _, err = self.run_cli(["--resolve", "example.com", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)

    def test_resolve_rejects_body_flags(self) -> None:
        code, _, err = self.run_cli(["--resolve", "example.com", "-d", "x"])
        self.assertEqual(code, 2)
        self.assertIn("only applies", err)


class TcpCliTests(CliHarness):
    def test_tcp_sends_and_receives(self) -> None:
        FakeClient.socket_chunks = [b"HTTP/1.1 200 OK\r\n\r\n", b"body"]
        code, out, err = self.run_cli(
            ["--tcp", "example.com:80", "-d", "GET / HTTP/1.0\r\n\r\n", "--allow-clearnet"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, b"HTTP/1.1 200 OK\r\n\r\nbody")
        connect = FakeClient.instances[0].connects[0]
        self.assertEqual((connect["host"], connect["port"]), ("example.com", 80))
        self.assertTrue(connect["allow_clearnet"])
        self.assertIn("TCP example.com:80 (23 bytes)", err)
        self.assertEqual(FakeClient.sockets[0].sent, [b"GET / HTTP/1.0\r\n\r\n"])
        self.assertTrue(FakeClient.sockets[0].closed)

    def test_tcp_writes_the_output_file(self) -> None:
        FakeClient.socket_chunks = [b"payload"]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "reply.bin")
            code, out, _ = self.run_cli(["--tcp", "a.onion:443", "-o", path])
            self.assertEqual(code, 0)
            self.assertEqual(out, b"")
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"payload")

    def test_tcp_data_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "req.bin")
            with open(path, "wb") as handle:
                handle.write(b"\x00\x01")
            code, _, _ = self.run_cli(["--tcp", "a.onion:9", "-d", f"@{path}"])
        self.assertEqual(code, 0)
        self.assertEqual(FakeClient.sockets[0].sent, [b"\x00\x01"])

    def test_tcp_data_from_stdin(self) -> None:
        code, _, _ = self.run_cli(["--tcp", "a.onion:9", "-d", "-"], stdin=b"stdin bytes")
        self.assertEqual(code, 0)
        self.assertEqual(FakeClient.sockets[0].sent, [b"stdin bytes"])

    def test_tcp_ipv6_bracket_target(self) -> None:
        code, _, err = self.run_cli(["--tcp", "[::1]:8080"])
        self.assertEqual(code, 0)
        connect = FakeClient.instances[0].connects[0]
        self.assertEqual((connect["host"], connect["port"]), ("::1", 8080))
        # The summary line re-brackets so the endpoint reads unambiguously.
        self.assertIn("TCP [::1]:8080", err)

    def test_tcp_invalid_targets_exit_2(self) -> None:
        for target in (
            "example.com",
            "example.com:",
            ":80",
            "example.com:abc",
            "example.com:0",
            "example.com:70000",
        ):
            code, _, err = self.run_cli(["--tcp", target])
            self.assertEqual(code, 2, target)
            self.assertIn("--tcp", err)

    def test_tcp_with_url_exits_2(self) -> None:
        code, _, err = self.run_cli(["--tcp", "a.onion:80", "http://a.onion/"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)

    def test_tcp_rejects_http_only_flags(self) -> None:
        for extra in (["--json", "{}"], ["-F", "a=1"], ["--file", "a=/etc/hostname"], ["-X", "POST"]):
            code, _, err = self.run_cli(["--tcp", "a.onion:80", *extra])
            self.assertEqual(code, 2, extra)
            self.assertIn("only applies", err)

    def test_tcp_connect_failure_exits_1(self) -> None:
        FakeClient.fail_with = TorError("refused")
        code, out, err = self.run_cli(["--tcp", "a.onion:80"])
        self.assertEqual(code, 1)
        self.assertIn("torv3: refused", err)
        self.assertEqual(out, b"")

    def test_tcp_timeout_returns_partial_data(self) -> None:
        FakeClient.socket_chunks = [b"partial"]
        code, out, _ = self.run_cli(["--tcp", "a.onion:80"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"partial")

    def test_tcp_stream_error_keeps_partial_data(self) -> None:
        FakeClient.socket_chunks = [b"first"]
        FakeClient.socket_error = TorStreamError("connection reset", 12)
        code, out, err = self.run_cli(["--tcp", "a.onion:80"])
        self.assertEqual(code, 1)
        self.assertEqual(out, b"first")
        self.assertIn("connection reset", err)

    def test_tcp_relay_timeout_is_a_clean_end_of_stream(self) -> None:
        # Exit relays commonly end a stream with REASON_TIMEOUT once the peer is
        # gone; that must not turn a complete transfer into a failure.
        FakeClient.socket_chunks = [b"complete reply"]
        FakeClient.socket_error = TorStreamError("timeout", 7)
        code, out, err = self.run_cli(["--tcp", "a.onion:80"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"complete reply")
        self.assertNotIn("torv3:", err)

    def test_tcp_receive_is_capped_by_max_bytes(self) -> None:
        FakeClient.socket_chunks = [b"0123456789", b"trailing"]
        code, out, _ = self.run_cli(["--tcp", "a.onion:80", "--max-bytes", "4"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"0123")
        self.assertEqual(FakeClient.sockets[0].chunks, [b"trailing"])


class CommandTests(CliHarness):
    """Version, verbosity, isolation and the SOCKS mode."""

    def test_version_flag(self) -> None:
        # argparse writes the version itself, so capture real stdout.
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("torv3 1.0.0", buffer.getvalue())

    def test_verbose_prints_phase_timings(self) -> None:
        FakeClient.timings = {"bootstrap": 0.5, "circuit": 2.25}
        code, _, err = self.run_cli(["-v", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertIn("bootstrap: 0.50s", err)
        self.assertIn("circuit: 2.25s", err)

    def test_verbose_is_off_by_default(self) -> None:
        FakeClient.timings = {"bootstrap": 0.5}
        code, _, err = self.run_cli(["http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertNotIn("bootstrap:", err)

    def test_isolation_key_is_forwarded(self) -> None:
        code, _, _ = self.run_cli(["--isolation", "job-1", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(self.last_call["isolation_key"], "job-1")

    def test_tcp_isolation_key_is_forwarded(self) -> None:
        code, _, _ = self.run_cli(["--tcp", "a.onion:80", "--isolation", "job-2"])
        self.assertEqual(code, 0)
        self.assertEqual(FakeClient.instances[0].connects[0]["isolation_key"], "job-2")

    def test_no_reuse_disables_the_pool(self) -> None:
        code, _, _ = self.run_cli(["--no-reuse", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertIs(FakeClient.instances[0].options.get("reuse_circuits"), False)

    def test_padding_flag_reaches_the_client(self) -> None:
        code, _, _ = self.run_cli(["--padding", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertIs(FakeClient.instances[0].options.get("padding"), True)

    def test_exit_attempts_flag_reaches_the_client(self) -> None:
        code, _, _ = self.run_cli(["--exit-attempts", "5", "http://a.onion/x"])
        self.assertEqual(code, 0)
        self.assertEqual(FakeClient.instances[0].options.get("exit_attempts"), 5)

    def test_verbose_reports_exit_retries(self) -> None:
        FakeClient.retry_notes = [
            {
                "host": "example.com",
                "port": 80,
                "attempt": 1,
                "exit": "slowexit",
                "reason": "timeout",
            }
        ]
        code, _, err = self.run_cli(["-v", "http://example.com/x", "--allow-clearnet"])
        self.assertEqual(code, 0)
        self.assertIn("exit slowexit failed (timeout)", err)
        self.assertIn("attempt 1", err)

    def test_socks_mode_announces_and_stops(self) -> None:
        FakeSocks.instances = []
        with mock.patch.object(cli, "Socks5Server", FakeSocks):
            code, _, err = self.run_cli(["--socks-port", "0", "--allow-clearnet"])
        self.assertEqual(code, 0)
        self.assertIn("SOCKS5 listening on 127.0.0.1:9050", err)
        instance = FakeSocks.instances[0]
        self.assertTrue(instance.stopped)
        self.assertTrue(instance.options["allow_clearnet"])
        self.assertTrue(FakeClient.instances[0].closed)

    def test_socks_port_rejects_a_url(self) -> None:
        code, _, err = self.run_cli(["--socks-port", "9050", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("--socks-port", err)

    def test_socks_port_rejects_body_flags(self) -> None:
        code, _, err = self.run_cli(["--socks-port", "9050", "-d", "x"])
        self.assertEqual(code, 2)
        self.assertIn("only applies to HTTP requests", err)

    def test_socks_port_range_is_validated(self) -> None:
        code, _, err = self.run_cli(["--socks-port", "70000"])
        self.assertEqual(code, 2)
        self.assertIn("--socks-port", err)


class WebTunnelDiscoveryCliTests(CliHarness):
    BRIDGE = (
        "webtunnel 192.0.2.11:443 "
        "4C17FB532E20B2A8AC199441ECD2B0177B39E4B1 "
        "url=https://bridge.example/secret"
    )

    def test_discovery_runs_only_without_explicit_bridges(self) -> None:
        bridge = cli.parse_bridge_line(self.BRIDGE)
        with mock.patch.object(
            cli, "discover_webtunnel_bridges", return_value=[bridge]
        ) as discover:
            code, _, _ = self.run_cli(["--discover-webtunnel", "http://a.onion/x"])
        self.assertEqual(code, 0)
        discover.assert_called_once_with("auto", timeout=15.0)
        self.assertEqual(FakeClient.instances[0].options["bridges"], [bridge])

    def test_explicit_bridge_skips_discovery(self) -> None:
        with mock.patch.object(cli, "discover_webtunnel_bridges") as discover:
            code, _, _ = self.run_cli(
                ["--discover-webtunnel", "--bridge", self.BRIDGE, "http://a.onion/x"]
            )
        self.assertEqual(code, 0)
        discover.assert_not_called()

    def test_discovery_source_and_timeout_are_forwarded(self) -> None:
        bridge = cli.parse_bridge_line(self.BRIDGE)
        with mock.patch.object(
            cli, "discover_webtunnel_bridges", return_value=[bridge]
        ) as discover:
            code, _, _ = self.run_cli(
                [
                    "--discover-webtunnel",
                    "--bridge-source",
                    "moat",
                    "--discovery-timeout",
                    "3",
                    "http://a.onion/x",
                ]
            )
        self.assertEqual(code, 0)
        discover.assert_called_once_with("moat", timeout=3.0)

    def test_discovered_webtunnel_is_a_snowflake_fallback(self) -> None:
        bridge = cli.parse_bridge_line(self.BRIDGE)
        with mock.patch.object(
            cli, "discover_webtunnel_bridges", return_value=[bridge]
        ):
            code, _, _ = self.run_cli(
                ["--discover-webtunnel", "--snowflake", "http://a.onion/x"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(
            [item.method for item in FakeClient.instances[0].options["bridges"]],
            ["snowflake", "webtunnel"],
        )

    def test_discovery_failure_is_clear_and_does_not_create_a_client(self) -> None:
        with mock.patch.object(
            cli,
            "discover_webtunnel_bridges",
            side_effect=TorBridgeDiscoveryError("Moat could not be reached"),
        ):
            code, _, err = self.run_cli(["--discover-webtunnel", "http://a.onion/x"])
        self.assertEqual(code, 2)
        self.assertIn("WebTunnel bridge discovery failed", err)
        self.assertIn("Moat could not be reached", err)
        self.assertEqual(FakeClient.instances, [])


class FakeSocks:
    instances: list["FakeSocks"] = []

    def __init__(self, client, **kwargs) -> None:  # noqa: ANN001, ANN003
        self.client = client
        self.options = kwargs
        self.stopped = False
        FakeSocks.instances.append(self)

    def start(self) -> None:
        self.options["on_listen"]("127.0.0.1", 9050)

    def serve_forever(self) -> None:
        raise KeyboardInterrupt

    def stop(self) -> None:
        self.stopped = True


if __name__ == "__main__":
    unittest.main()
