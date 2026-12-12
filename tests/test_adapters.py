import unittest
import urllib.error

try:
    import requests
    from requests.exceptions import ConnectionError as RequestsConnectionError
    from requests.exceptions import Timeout as RequestsTimeout
except ImportError:  # pragma: no cover - optional dependency
    requests = None

from torv3.adapters import TorAdapter, build_tor_opener
from torv3.errors import TorConnectionError
from torv3.streaming import StreamedResponse


class FakeReader:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.reads = 0
        self.closed = False

    def read(self, timeout):
        self.reads += 1
        if self.chunks:
            return self.chunks.pop(0)
        return b""

    def close(self):
        self.closed = True


def opened(
    status=200,
    headers=None,
    chunks=(b"ok",),
    *,
    content_encoding="",
    on_close=None,
):
    headers = headers or {"content-type": ["text/plain; charset=utf-8"]}
    if content_encoding:
        headers = dict(headers)
        headers["content-encoding"] = [content_encoding]
    reader = FakeReader(chunks)
    stream = StreamedResponse(
        reader,
        status,
        headers,
        on_close=on_close,
    )
    return stream, reader


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def open(self, url, **kwargs):
        self.calls.append((url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


@unittest.skipUnless(requests is not None, "requests extra is not installed")
class RequestsAdapterTests(unittest.TestCase):
    def test_send_maps_method_body_headers_and_response(self) -> None:
        stream, _ = opened(chunks=(b"hello",))
        fake = FakeClient([stream])
        prepared = requests.Request(
            "POST",
            "http://example.com/path?q=1",
            data=b"body",
            headers={"X-Test": "yes"},
        ).prepare()
        adapter = TorAdapter(fake, timeout=12.0)
        response = adapter.send(prepared)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"hello")
        self.assertEqual(response.text, "hello")
        self.assertEqual(response.headers["content-type"], "text/plain; charset=utf-8")
        url, kwargs = fake.calls[0]
        self.assertEqual(url, "http://example.com/path?q=1")
        self.assertEqual(kwargs["method"], "POST")
        self.assertEqual(kwargs["body"], b"body")
        self.assertEqual(kwargs["headers"]["X-Test"], "yes")
        self.assertEqual(kwargs["timeout"], 12.0)
        self.assertTrue(kwargs["allow_clearnet"])

    def test_session_handles_redirects_and_cookies(self) -> None:
        first, _ = opened(
            302,
            {"location": ["http://example.com/final"], "set-cookie": ["sid=abc; Path=/"]},
            (b"",),
        )
        second, _ = opened(chunks=(b"done",))
        fake = FakeClient([first, second])
        session = requests.Session()
        session.mount("http://", TorAdapter(fake))
        response = session.get("http://example.com/start")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"done")
        self.assertEqual(response.url, "http://example.com/final")
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(fake.calls[1][1]["headers"].get("Cookie"), "sid=abc")
        self.assertEqual(session.cookies.get("sid"), "abc")

    def test_timeout_and_connection_errors_are_mapped(self) -> None:
        prepared = requests.Request("GET", "http://example.com/").prepare()
        with self.assertRaises(RequestsTimeout):
            TorAdapter(FakeClient([TimeoutError("slow")])).send(prepared)
        with self.assertRaises(RequestsConnectionError):
            TorAdapter(FakeClient([TorConnectionError("down")])).send(prepared)

    def test_streaming_response_is_lazy_and_iterates(self) -> None:
        closed = []
        stream, reader = opened(
            chunks=(b"chunked", b" body"), on_close=lambda complete: closed.append(complete)
        )
        prepared = requests.Request("GET", "http://example.com/").prepare()
        response = TorAdapter(FakeClient([stream])).send(prepared, stream=True)

        self.assertFalse(response._content_consumed)
        self.assertEqual(next(response.iter_content(4)), b"chun")
        self.assertGreaterEqual(reader.reads, 1)
        # The rest of the body is still in the reader, not in a full buffer.
        self.assertTrue(reader.chunks)
        response.close()
        self.assertEqual(closed, [False])

    def test_content_length_large_body_and_early_close(self) -> None:
        closed = []
        reader = FakeReader([b"12345", b"67890"])
        stream = StreamedResponse(
            reader,
            200,
            {"content-length": ["1000000"]},
            on_close=lambda complete: closed.append(complete),
        )
        prepared = requests.Request("GET", "http://example.com/").prepare()
        response = TorAdapter(FakeClient([stream])).send(prepared, stream=True)
        self.assertEqual(response.raw.read(5), b"12345")
        response.close()
        self.assertEqual(closed, [False])
        self.assertEqual(response.raw.read(5), b"")

    def test_chunked_response_is_decoded_lazily(self) -> None:
        stream = StreamedResponse(
            FakeReader([b"5\r\nhello\r\n0\r\n\r\n"]),
            200,
            {"transfer-encoding": ["chunked"], "content-type": ["text/plain"]},
        )
        prepared = requests.Request("GET", "http://example.com/").prepare()
        response = TorAdapter(FakeClient([stream])).send(prepared, stream=True)
        self.assertEqual(response.raw.read(5), b"hello")
        self.assertEqual(response.raw.read(1), b"")
        response.close()

    def test_decoded_content_encoding_header_is_removed(self) -> None:
        stream, _ = opened(
            headers={"content-type": ["text/plain"], "content-length": ["7"]},
            chunks=(b"decoded",),
            content_encoding="gzip",
        )
        prepared = requests.Request("GET", "http://example.com/").prepare()
        response = TorAdapter(FakeClient([stream])).send(prepared)
        self.assertNotIn("content-encoding", response.headers)
        self.assertNotIn("content-length", response.headers)


class UrllibAdapterTests(unittest.TestCase):
    def test_opener_routes_method_body_and_timeout(self) -> None:
        stream, _ = opened(chunks=(b"urllib",))
        fake = FakeClient([stream])
        opener = build_tor_opener(fake)
        with opener.open("http://example.com/x", data=b"payload", timeout=7) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"urllib")
        url, kwargs = fake.calls[0]
        self.assertEqual(url, "http://example.com/x")
        self.assertEqual(kwargs["method"], "POST")
        self.assertEqual(kwargs["body"], b"payload")
        self.assertEqual(kwargs["timeout"], 7.0)
        self.assertEqual(kwargs["headers"].get("Content-type"), "application/x-www-form-urlencoded")

    def test_opener_follows_a_redirect(self) -> None:
        first, _ = opened(302, {"location": ["/final"]}, (b"",))
        second, _ = opened(chunks=(b"redirected",))
        opener = build_tor_opener(FakeClient([first, second]))
        with opener.open("http://example.com/start") as response:
            self.assertEqual(response.geturl(), "http://example.com/final")
            self.assertEqual(response.read(), b"redirected")

    def test_opener_maps_errors_to_urlerror(self) -> None:
        opener = build_tor_opener(FakeClient([TorConnectionError("down")]))
        with self.assertRaises(urllib.error.URLError):
            opener.open("http://example.com/")
        opener = build_tor_opener(FakeClient([TimeoutError("slow")]))
        with self.assertRaises(urllib.error.URLError):
            opener.open("http://example.com/")

    def test_opener_maps_non_success_to_httperror(self) -> None:
        stream, _ = opened(404, chunks=(b"missing",))
        opener = build_tor_opener(FakeClient([stream]))
        with self.assertRaises(urllib.error.HTTPError) as caught:
            opener.open("http://example.com/")
        self.assertEqual(caught.exception.code, 404)
        self.assertEqual(caught.exception.read(), b"missing")

    def test_early_close_releases_the_stream(self) -> None:
        closed = []
        stream, _ = opened(
            chunks=(b"0123456789", b"more"),
            on_close=lambda complete: closed.append(complete),
        )
        opener = build_tor_opener(FakeClient([stream]))
        response = opener.open("http://example.com/")
        self.assertEqual(response.read(4), b"0123")
        response.close()
        self.assertEqual(closed, [False])


if __name__ == "__main__":
    unittest.main()
