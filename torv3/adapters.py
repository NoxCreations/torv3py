"""Host-library adapters: ``requests.Session`` and ``urllib``.

Both shims run every request through a :class:`~torv3.client.TorClient`
instance.  They do not touch sockets themselves, so circuit pooling,
isolation, onion services and exit retries work exactly as they do for
``TorClient.request``.

The ``requests`` half is optional: install it with ``pip install torv3[requests]``.
The ``urllib`` half only uses the standard library.
"""

from __future__ import annotations

import http.client
import socket
from collections.abc import Callable, Iterator
from email.message import Message
from types import SimpleNamespace
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib import response as urllib_response
from urllib.parse import urlsplit

from .errors import TorError

try:  # requests is an optional dependency
    import requests
    from requests.adapters import HTTPAdapter
    from requests.exceptions import InvalidURL as RequestsInvalidURL
    from requests.models import Response as RequestsResponse
    from requests.structures import CaseInsensitiveDict
    from requests.utils import get_encoding_from_headers
except ImportError:  # pragma: no cover - exercised only without the extra
    requests = None  # type: ignore[assignment]
    HTTPAdapter = None  # type: ignore[assignment,misc]
    RequestsResponse = None  # type: ignore[assignment,misc]

_HOP_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
}
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


def _timeout_seconds(value: Any, default: float) -> float:
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return max(0.001, float(value))
    if isinstance(value, tuple):
        values = [item for item in value if item is not None]
        return max(float(item) for item in values) if values else default
    total = getattr(value, "total", None)
    if total is not None:
        return max(0.001, float(total))
    for attribute in ("read_timeout", "connect_timeout"):
        item = getattr(value, attribute, None)
        if item is not None:
            return max(0.001, float(item))
    return default


def _body_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return body.encode()
    if hasattr(body, "read"):
        return _body_bytes(body.read())
    try:
        return b"".join(_body_bytes(part) for part in body)
    except TypeError:
        return str(body).encode()


def _headers_message(headers: dict[str, list[str]]) -> Message:
    message = Message()
    for name, values in headers.items():
        for value in values:
            message.add_header(name, value)
    return message


def _filtered_headers(items) -> dict[str, str]:
    return {
        str(name): str(value)
        for name, value in items
        if str(name).lower() not in _HOP_HEADERS
    }


def _visible_headers(
    headers: dict[str, list[str]], *, decoded: bool
) -> dict[str, list[str]]:
    """Header view after ``StreamedResponse`` has applied Content-Encoding."""
    visible: dict[str, list[str]] = {}
    for name, values in headers.items():
        lower = name.lower()
        if lower == "content-encoding":
            continue
        if decoded and lower == "content-length":
            # The advertised length is the compressed length, not the decoded
            # body length which the caller will actually read.
            continue
        visible[name] = values
    return visible


def _map_request_error(exc: BaseException, *, requests_module):
    """Translate a torv3 error onto the host library's exception family."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return requests_module.exceptions.Timeout(str(exc))
    if isinstance(exc, (TorError, OSError)):
        return requests_module.exceptions.ConnectionError(str(exc))
    return requests_module.exceptions.RequestException(str(exc))


class _StreamingRaw:
    """A lazy response body with the urllib3 surface requests relies on."""

    def __init__(
        self,
        stream,
        *,
        request=None,
        error_map: Callable[[BaseException], BaseException] | None = None,
    ) -> None:
        self._stream = stream
        self._request = request
        self._error_map = error_map
        self._iterator: Iterator[bytes] | None = None
        self._buffer = b""
        self._eof = False
        self._closed = False
        self._original_response = SimpleNamespace(
            msg=_headers_message(stream.headers),
            status=getattr(stream, "status", 0),
            reason=http.client.responses.get(getattr(stream, "status", 0), ""),
        )

    @property
    def closed(self) -> bool:
        return self._closed

    def _translate(self, exc: BaseException) -> BaseException:
        if self._error_map is not None:
            return self._error_map(exc)
        if self._request is not None and requests is not None:
            return _map_request_error(exc, requests_module=requests)
        return exc

    def _next(self) -> bytes:
        if self._eof:
            return b""
        if self._iterator is None:
            self._iterator = self._stream.iter_body()
        try:
            return next(self._iterator)
        except StopIteration:
            self._eof = True
            return b""
        except (TorError, OSError, TimeoutError, socket.timeout) as exc:
            raise self._translate(exc) from exc

    def read(self, amt: int | None = None, decode_content: bool | None = None):
        """Read at most *amt* bytes, or the rest of the body when omitted."""
        del decode_content  # TorClient.open already decoded the body
        if self._closed or (amt is not None and amt <= 0):
            return b""
        if amt is None or amt < 0:
            chunks = [self._buffer] if self._buffer else []
            self._buffer = b""
            while True:
                chunk = self._next()
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        while len(self._buffer) < amt and not self._eof:
            chunk = self._next()
            if not chunk:
                break
            self._buffer += chunk
        data, self._buffer = self._buffer[:amt], self._buffer[amt:]
        return data

    def readline(self, limit: int | None = None) -> bytes:
        """Minimal readline implementation for urllib response users."""
        while b"\n" not in self._buffer and not self._eof:
            chunk = self._next()
            if not chunk:
                break
            self._buffer += chunk
        if b"\n" in self._buffer:
            line, self._buffer = self._buffer.split(b"\n", 1)
            data = line + b"\n"
        else:
            data, self._buffer = self._buffer, b""
        if limit is not None and len(data) > limit:
            self._buffer = data[limit:] + self._buffer
            return data[:limit]
        return data

    def stream(self, amt: int = 2**16, decode_content: bool = False):
        while True:
            chunk = self.read(amt, decode_content=decode_content)
            if not chunk:
                return
            yield chunk

    def release_conn(self) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stream.close()


class _TorSender:
    def __init__(
        self,
        client,
        *,
        allow_clearnet: bool = True,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        self.client = client
        self.allow_clearnet = allow_clearnet
        self.timeout = timeout
        self.max_bytes = max_bytes

    def send(
        self,
        request,
        stream: bool = False,
        timeout=None,
        verify: bool = True,
        cert=None,
        proxies=None,
    ):
        """Send one prepared request through Tor.

        The body is read lazily from the underlying ``TorClient.open`` stream,
        including when ``stream=True``.  Headers are available immediately so
        requests can handle redirects and cookies before the body is consumed.
        """
        del stream, verify, cert, proxies
        if requests is None:
            raise RuntimeError(
                "torv3[requests] is required for TorAdapter "
                "(pip install 'torv3[requests]')"
            )
        try:
            parts = urlsplit(request.url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise RequestsInvalidURL(f"Unsupported URL: {request.url}")
            _ = parts.port  # validate the port before touching the network
        except ValueError as exc:
            raise RequestsInvalidURL(str(exc)) from exc

        headers = _filtered_headers(request.headers.items())
        body = _body_bytes(request.body)
        timeout_value = _timeout_seconds(timeout, self.timeout)
        try:
            opened = self.client.open(
                request.url,
                method=request.method,
                body=body,
                headers=headers,
                allow_clearnet=self.allow_clearnet,
                timeout=timeout_value,
                max_bytes=self.max_bytes,
                client_auth_key=None,
            )
        except BaseException as exc:
            if isinstance(exc, (TorError, OSError, TimeoutError, socket.timeout)):
                mapped = _map_request_error(exc, requests_module=requests)
                mapped.request = request
                raise mapped from exc
            raise

        status = int(getattr(opened, "status", 0) or 0)
        visible = _visible_headers(
            opened.headers,
            decoded=bool(getattr(opened, "content_encoding", "")),
        )
        response = RequestsResponse()
        response.status_code = status
        response.headers = CaseInsensitiveDict(
            {name: ", ".join(values) for name, values in visible.items()}
        )
        response.raw = _StreamingRaw(opened, request=request)
        response.url = request.url
        response.request = request
        response.reason = http.client.responses.get(status, "")
        response.encoding = get_encoding_from_headers(response.headers)
        response._content = False
        response._content_consumed = False
        return response


if HTTPAdapter is None:

    class TorAdapter(_TorSender):  # type: ignore[no-redef]
        """Placeholder that explains the missing optional dependency."""

        def __init__(self, *args, **kwargs) -> None:
            raise RuntimeError(
                "torv3[requests] is required for TorAdapter "
                "(pip install 'torv3[requests]')"
            )

else:

    class TorAdapter(_TorSender, HTTPAdapter):  # type: ignore[no-redef,misc]
        """A ``requests`` transport adapter backed by a ``TorClient``."""

        def __init__(self, client, **kwargs) -> None:
            _TorSender.__init__(self, client, **kwargs)
            HTTPAdapter.__init__(self)

        def close(self) -> None:
            HTTPAdapter.close(self)


class TorHandler(urllib_request.BaseHandler):
    """A urllib handler that sends requests through a ``TorClient``."""

    handler_order = 400

    def __init__(
        self,
        client,
        *,
        allow_clearnet: bool = True,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        super().__init__()
        self.client = client
        self.allow_clearnet = allow_clearnet
        self.timeout = timeout
        self.max_bytes = max_bytes

    def http_open(self, req):
        return self._open(req)

    def https_open(self, req):
        return self._open(req)

    def _open(self, req):
        headers = _filtered_headers(req.header_items())
        body = req.data or b""
        if isinstance(body, str):
            body = body.encode()
        timeout = _timeout_seconds(getattr(req, "timeout", None), self.timeout)
        try:
            opened = self.client.open(
                req.full_url,
                method=req.get_method(),
                body=body,
                headers=headers,
                allow_clearnet=self.allow_clearnet,
                timeout=timeout,
                max_bytes=self.max_bytes,
                client_auth_key=None,
            )
        except (TimeoutError, socket.timeout) as exc:
            raise urllib_error.URLError(f"timed out: {exc}") from exc
        except (TorError, OSError) as exc:
            raise urllib_error.URLError(str(exc)) from exc

        status = int(getattr(opened, "status", 0) or 0)
        visible = _visible_headers(
            opened.headers,
            decoded=bool(getattr(opened, "content_encoding", "")),
        )
        raw = _StreamingRaw(
            opened, error_map=lambda exc: urllib_error.URLError(str(exc))
        )
        response = urllib_response.addinfourl(
            raw,
            _headers_message(visible),
            req.full_url,
            status,
        )
        response.code = status
        response.msg = http.client.responses.get(status, "")
        response.reason = response.msg
        return response


def build_tor_opener(client, **kwargs):
    """Return a ``urllib`` opener that routes HTTP(S) through *client*."""
    return urllib_request.build_opener(TorHandler(client, **kwargs))


__all__ = ["TorAdapter", "TorHandler", "build_tor_opener"]
