"""Incremental bodies, Content-Encoding, charsets, cookies and downloads."""

from __future__ import annotations

import gzip
import os
import tempfile
import unittest
import zlib

from torv3.client import TorClient
from torv3.decoding import (
    CookieJar,
    accepted_encodings,
    decode_content,
    decode_text,
    parse_charset,
)
from torv3.errors import TorError
from torv3.streaming import StreamedResponse


class Reader:
    """Minimal ``read(timeout)`` source, like ``HTTPConnection``."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.reads = 0

    def read(self, timeout: float = 1.0) -> bytes:  # noqa: ARG002
        self.reads += 1
        return self.chunks.pop(0) if self.chunks else b""


def chunked(payload: bytes, size: int = 5) -> bytes:
    out = bytearray()
    for start in range(0, len(payload), size):
        piece = payload[start : start + size]
        out += f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
    return bytes(out) + b"0\r\n\r\n"


def stream(
    chunks: list[bytes],
    headers: dict[str, list[str]] | None = None,
    *,
    leftover: bytes = b"",
    status: int = 200,
    method: str = "GET",
    decode: bool = True,
    max_bytes: int | None = None,
    on_close=None,  # noqa: ANN001
) -> StreamedResponse:
    return StreamedResponse(
        Reader(chunks),
        status,
        headers or {},
        leftover=leftover,
        method=method,
        timeout=1.0,
        max_bytes=max_bytes,
        decode=decode,
        on_close=on_close,
    )


class FramingTests(unittest.TestCase):
    def test_content_length_reads_exactly_the_body(self) -> None:
        response = stream([b"hello", b"ignored"], {"content-length": ["5"]})
        self.assertEqual(response.read(), b"hello")
        self.assertTrue(response.complete)

    def test_content_length_uses_leftover_bytes(self) -> None:
        response = stream([b"lo"], {"content-length": ["5"]}, leftover=b"hel")
        self.assertEqual(response.read(), b"hello")
        self.assertTrue(response.complete)

    def test_truncated_body_is_not_complete(self) -> None:
        response = stream([b"hi"], {"content-length": ["10"]})
        self.assertEqual(response.read(), b"hi")
        self.assertFalse(response.complete)

    def test_chunked_body(self) -> None:
        raw = chunked(b"hello world")
        response = stream(
            [raw[:6], raw[6:15], raw[15:]], {"transfer-encoding": ["chunked"]}
        )
        self.assertEqual(response.read(), b"hello world")
        self.assertTrue(response.complete)

    def test_chunked_with_trailers(self) -> None:
        raw = b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n"
        response = stream([raw], {"transfer-encoding": ["chunked"]})
        self.assertEqual(response.read(), b"hello")

    def test_malformed_chunked_raises(self) -> None:
        response = stream([b"zz\r\n"], {"transfer-encoding": ["chunked"]})
        with self.assertRaises(TorError):
            response.read()

    def test_read_to_close(self) -> None:
        response = stream([b"one", b"two"])
        self.assertEqual(response.read(), b"onetwo")
        self.assertTrue(response.complete)

    def test_head_has_no_body(self) -> None:
        response = stream([b"never"], method="HEAD")
        self.assertEqual(response.read(), b"")
        self.assertTrue(response.complete)

    def test_max_bytes_limit(self) -> None:
        response = stream([b"123456"], {"content-length": ["6"]}, max_bytes=3)
        with self.assertRaises(TorError):
            response.read()

    def test_close_reports_incomplete(self) -> None:
        seen: list[bool] = []
        response = stream([b"part"], {"content-length": ["10"]}, on_close=seen.append)
        response.close()
        self.assertEqual(seen, [False])

    def test_gzip_is_decoded_while_streaming(self) -> None:
        payload = gzip.compress(b"hello" * 200)
        raw = chunked(payload, size=7)
        response = stream(
            [raw], {"transfer-encoding": ["chunked"], "content-encoding": ["gzip"]}
        )
        self.assertEqual(response.read(), b"hello" * 200)

    def test_decoding_can_be_disabled(self) -> None:
        payload = gzip.compress(b"hello")
        response = stream(
            [payload], {"content-length": [str(len(payload))], "content-encoding": ["gzip"]},
            decode=False,
        )
        self.assertEqual(response.read(), payload)

    def test_write_to_reports_progress(self) -> None:
        body = b"x" * 10
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            seen: list[tuple[int, int | None]] = []
            response = stream([body], {"content-length": ["10"]})
            written = response.write_to(
                path, progress=lambda done, total: seen.append((done, total))
            )
            self.assertEqual(written, 10)
            self.assertTrue(seen)
            self.assertEqual(seen[-1], (10, 10))
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), body)


    def test_progress_completes_with_unknown_length(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            seen: list[tuple[int, int | None]] = []
            stream([b"abc"]).write_to(
                path, progress=lambda done, total: seen.append((done, total))
            )
            self.assertEqual(seen[-1], (3, None))

    def test_progress_total_is_none_for_a_compressed_body(self) -> None:
        # Content-Length counts compressed bytes; progress counts decoded ones.
        payload = gzip.compress(b"x" * 5000)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            seen: list[tuple[int, int | None]] = []
            response = stream(
                [payload],
                {"content-length": [str(len(payload))], "content-encoding": ["gzip"]},
            )
            written = response.write_to(
                path, progress=lambda done, total: seen.append((done, total))
            )
            self.assertEqual(written, 5000)
            self.assertTrue(seen)
            self.assertTrue(all(total is None for _, total in seen))
            self.assertEqual(seen[-1], (5000, None))

    def test_progress_reports_a_total_for_plain_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "body.bin")
            seen: list[tuple[int, int | None]] = []
            stream([b"abcd"], {"content-length": ["4"]}).write_to(
                path, progress=lambda done, total: seen.append((done, total))
            )
            self.assertEqual(seen[-1], (4, 4))


class DecodingTests(unittest.TestCase):
    def test_advertised_encodings(self) -> None:
        self.assertIn("gzip", accepted_encodings(brotli=False))
        self.assertIn("deflate", accepted_encodings(brotli=False))
        self.assertNotIn("br", accepted_encodings(brotli=False))
        self.assertIn("br", accepted_encodings(brotli=True))

    def test_gzip(self) -> None:
        self.assertEqual(decode_content(gzip.compress(b"data"), "gzip"), b"data")

    def test_zlib_deflate(self) -> None:
        self.assertEqual(decode_content(zlib.compress(b"data"), "deflate"), b"data")

    def test_raw_deflate(self) -> None:
        raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        payload = raw.compress(b"data") + raw.flush()
        self.assertEqual(decode_content(payload, "deflate"), b"data")

    def test_identity_and_missing(self) -> None:
        self.assertEqual(decode_content(b"data", None), b"data")
        self.assertEqual(decode_content(b"data", "identity"), b"data")

    def test_encoding_list(self) -> None:
        payload = gzip.compress(zlib.compress(b"data"))
        self.assertEqual(decode_content(payload, "deflate, gzip"), b"data")

    def test_unknown_encoding_raises(self) -> None:
        with self.assertRaises(ValueError):
            decode_content(b"data", "x-unknown")

    def test_charset_from_header_and_meta(self) -> None:
        self.assertEqual(parse_charset("text/html; charset=iso-8859-1"), "iso-8859-1")
        self.assertEqual(
            parse_charset(None, b'<meta charset="shift_jis">'), "shift_jis"
        )
        self.assertEqual(parse_charset("text/plain"), "utf-8")

    def test_decode_text(self) -> None:
        text, charset = decode_text("hé".encode("latin-1"), "text/plain; charset=latin-1")
        self.assertEqual((text, charset), ("hé", "latin-1"))

    def test_unknown_charset_falls_back(self) -> None:
        text, charset = decode_text(b"abc", "text/plain; charset=x-nope")
        self.assertEqual((text, charset), ("abc", "utf-8"))


class CookieTests(unittest.TestCase):
    def test_set_and_send(self) -> None:
        jar = CookieJar()
        jar.update("a.onion", ["sid=abc; Path=/; HttpOnly", "theme=dark"])
        self.assertEqual(jar.header_for("a.onion"), "sid=abc; theme=dark")
        self.assertEqual(jar.header_for("b.onion"), "")
        self.assertEqual(len(jar), 2)

    def test_replacement_and_expiry(self) -> None:
        jar = CookieJar()
        jar.update("a.onion", ["sid=old"])
        jar.update("a.onion", ["sid=new"])
        self.assertEqual(jar.get("a.onion", "sid"), "new")
        jar.update("a.onion", ["sid=; Max-Age=0"])
        self.assertIsNone(jar.get("a.onion", "sid"))
        self.assertEqual(len(jar), 0)

    def test_clear(self) -> None:
        jar = CookieJar()
        jar.update("a.onion", ["x=1"])
        jar.clear("a.onion")
        self.assertEqual(len(jar), 0)


class ClientHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TorClient(cache_file=None)

    def test_request_headers_add_gzip_and_cookies(self) -> None:
        headers = self.client._request_headers("a.onion", None)
        self.assertIn("gzip", headers["accept-encoding"])
        self.client.cookies.update("a.onion", ["sid=abc"])
        headers = self.client._request_headers("a.onion", None)
        self.assertEqual(headers["cookie"], "sid=abc")

    def test_explicit_headers_win(self) -> None:
        headers = self.client._request_headers(
            "a.onion", {"Accept-Encoding": "identity", "Cookie": "mine=1"}
        )
        self.assertEqual(headers["Accept-Encoding"], "identity")
        self.assertEqual(headers["Cookie"], "mine=1")
        self.assertNotIn("accept-encoding", headers)

    def test_finish_response_decodes_and_stores_cookies(self) -> None:
        body = gzip.compress("héllo".encode("utf-16"))
        response = self.client._finish_response(
            "a.onion",
            {
                "status": 200,
                "headers": {
                    "content-encoding": ["gzip"],
                    "content-type": ["text/plain; charset=utf-16"],
                    "set-cookie": ["sid=abc"],
                },
                "body": body,
            },
        )
        self.assertEqual(response["text"], "héllo")
        self.assertEqual(response["charset"], "utf-16")
        self.assertEqual(self.client.cookies.get("a.onion", "sid"), "abc")

    def test_cookies_can_be_disabled(self) -> None:
        client = TorClient(cache_file=None, use_cookies=False)
        client.cookies.update("a.onion", ["sid=abc"])
        self.assertNotIn("cookie", client._request_headers("a.onion", None))


class DownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TorClient(cache_file=None)
        self.calls: list[tuple[str, dict]] = []
        self.statuses: list[int] = [200]
        self.payload = b""
        self.client.open = self.fake_open  # type: ignore[assignment]

    def fake_open(self, url: str, **kwargs) -> StreamedResponse:  # noqa: ANN003
        self.calls.append((url, kwargs))
        status = self.statuses.pop(0) if self.statuses else 200
        headers = {"content-length": [str(len(self.payload))]}
        return stream([self.payload], headers, status=status, method=kwargs.get("method", "GET"))

    def test_download_writes_incrementally(self) -> None:
        self.payload = b"hello world"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            result = self.client.download("http://a.onion/f", path)
            self.assertEqual(result["bytes"], 11)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"hello world")

    def test_resume_sends_range_and_appends(self) -> None:
        self.statuses = [206]
        self.payload = b"world"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            with open(path, "wb") as handle:
                handle.write(b"hello ")
            result = self.client.download("http://a.onion/f", path, resume=True)
            self.assertEqual(result["status"], 206)
            self.assertEqual(self.calls[0][1]["headers"], {"range": "bytes=6-"})
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"hello world")

    def test_server_ignoring_range_restarts(self) -> None:
        self.statuses = [200]
        self.payload = b"fresh"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            with open(path, "wb") as handle:
                handle.write(b"old")
            self.client.download("http://a.onion/f", path, resume=True)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"fresh")

    def test_range_not_satisfiable_keeps_the_file(self) -> None:
        self.statuses = [416]
        self.payload = b""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            with open(path, "wb") as handle:
                handle.write(b"done")
            result = self.client.download("http://a.onion/f", path, resume=True)
            self.assertEqual((result["status"], result["bytes"]), (416, 4))
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"done")

    def test_follow_redirects_for_downloads(self) -> None:
        payloads = [b"", b"final"]
        statuses = [302, 200]

        def fake_open(url: str, **kwargs):  # noqa: ANN003, ANN202
            self.calls.append((url, kwargs))
            self.payload = payloads[len(self.calls) - 1]
            headers = {
                "content-length": [str(len(self.payload))],
                "location": ["http://a.onion/final"],
            }
            return stream(
                [self.payload], headers, status=statuses[len(self.calls) - 1]
            )

        self.client.open = fake_open  # type: ignore[assignment]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            result = self.client.download(
                "http://a.onion/start", path, follow_redirects=True
            )
            self.assertEqual(result["url"], "http://a.onion/final")
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"final")

    def test_iter_body(self) -> None:
        self.payload = b"abc"
        chunks = list(self.client.iter_body("http://a.onion/f"))
        self.assertEqual(b"".join(chunks), b"abc")


if __name__ == "__main__":
    unittest.main()
