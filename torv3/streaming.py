"""Incremental HTTP response bodies.

:class:`StreamedResponse` parses one response's framing (``Content-Length``,
``Transfer-Encoding: chunked``, or read-to-close) and yields body bytes as they
arrive, applying the response's ``Content-Encoding`` on the fly.  It works over
any object with ``read(timeout) -> bytes``, which is the same interface
:class:`torv3.client.HTTPConnection` offers, so the tests can drive it with an
in-memory reader.
"""

from __future__ import annotations

import os
import zlib
from collections.abc import Callable, Iterator
from typing import Any

from .decoding import _brotli_module
from .errors import TorError

ProgressCallback = Callable[[int, "int | None"], None]


class _StreamDecoder:
    """Incremental gzip/deflate decoder with a raw-deflate fallback."""

    def __init__(self, encoding: str) -> None:
        self.encoding = encoding.lower()
        self._decoder: Any = None
        self._raw = False
        self._brotli = False
        self._pending = b""
        if self.encoding in ("gzip", "x-gzip"):
            self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self.encoding == "deflate":
            self._decoder = zlib.decompressobj(zlib.MAX_WBITS)
        elif self.encoding in ("br", "brotli"):
            module = _brotli_module()
            if module is None:
                raise TorError(
                    "Server sent brotli but no brotli module is installed"
                )
            self._decoder = module.Decompressor()
            self._brotli = True
        elif self.encoding not in ("", "identity"):
            raise TorError(f"Unsupported Content-Encoding for streaming: {encoding!r}")

    def feed(self, chunk: bytes) -> bytes:
        if self._decoder is None:
            return chunk
        if self._brotli:
            try:
                return self._decoder.process(chunk)
            except Exception as exc:  # noqa: BLE001 - brotli raises its own type
                raise TorError(f"Malformed brotli response: {exc}") from exc
        if self.encoding == "deflate" and not self._raw:
            self._pending += chunk
            try:
                output = self._decoder.decompress(self._pending)
            except zlib.error:
                # Some servers send raw deflate despite the header.
                self._raw = True
                self._decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    output = self._decoder.decompress(self._pending)
                except zlib.error as exc:
                    raise TorError(f"Malformed deflate response: {exc}") from exc
            self._pending = b""
            return output
        try:
            return self._decoder.decompress(chunk)
        except zlib.error as exc:
            raise TorError(f"Malformed {self.encoding} response: {exc}") from exc

    def finish(self) -> bytes:
        if self._decoder is None:
            return b""
        if self._brotli:
            try:
                return self._decoder.finish()
            except Exception:  # noqa: BLE001 - truncated stream
                return b""
        try:
            return self._decoder.flush()
        except zlib.error:
            return b""


class StreamedResponse:
    """One HTTP response whose body is consumed incrementally."""

    def __init__(
        self,
        reader,
        status: int,
        headers: dict[str, list[str]],
        *,
        leftover: bytes = b"",
        method: str = "GET",
        timeout: float = 45.0,
        max_bytes: int | None = None,
        decode: bool = True,
        on_close: Callable[[bool], None] | None = None,
    ) -> None:
        self.reader = reader
        self.status = status
        self.headers = headers
        self.method = method.upper()
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.decode = decode
        self._buffer = leftover
        self._eof = False
        self._complete = False
        self._bytes_read = 0
        self._closed = False
        self._on_close = on_close

        length_values = headers.get("content-length") or []
        length = length_values[0] if length_values else None
        self.content_length = (
            int(length)
            if length is not None and str(length).strip().isdigit()
            else None
        )
        encoding = (headers.get("transfer-encoding") or [""])[0].lower()
        self.chunked = "chunked" in encoding
        self.content_encoding = (headers.get("content-encoding") or [""])[0]

    # -- framing ------------------------------------------------------------

    @property
    def complete(self) -> bool:
        """True once the body was read to its framing boundary."""
        return self._complete

    @property
    def bytes_read(self) -> int:
        """Raw body bytes consumed so far (after framing, before decoding)."""
        return self._bytes_read

    def _read_more(self) -> bytes:
        if self._eof:
            return b""
        try:
            chunk = self.reader.read(self.timeout)
        except TorError:
            self._eof = True
            return b""
        if not chunk:
            self._eof = True
            return b""
        self._bytes_read += len(chunk)
        if self.max_bytes is not None and self._bytes_read > self.max_bytes:
            raise TorError(f"Proxied response exceeds the {self.max_bytes}-byte limit")
        return chunk

    def _iter_raw(self) -> Iterator[bytes]:
        if self.method == "HEAD" or self.status in (204, 304):
            self._complete = True
            return
        if self.chunked:
            yield from self._iter_chunked()
            return
        if self.content_length is not None:
            remaining = self.content_length
            while remaining > 0:
                if self._buffer:
                    chunk = self._buffer[:remaining]
                    self._buffer = self._buffer[len(chunk):]
                else:
                    chunk = self._read_more()
                    if not chunk:
                        return
                remaining -= len(chunk)
                yield chunk
            self._complete = True
            return
        if self._buffer:
            chunk, self._buffer = self._buffer, b""
            yield chunk
        while True:
            chunk = self._read_more()
            if not chunk:
                break
            yield chunk
        self._complete = True

    def _fill(self) -> bool:
        chunk = self._read_more()
        if not chunk:
            return False
        self._buffer += chunk
        return True

    def _iter_chunked(self) -> Iterator[bytes]:
        while True:
            while b"\r\n" not in self._buffer:
                if not self._fill():
                    return
            line, self._buffer = self._buffer.split(b"\r\n", 1)
            field = line.split(b";", 1)[0].strip()
            if not field:
                continue
            try:
                size = int(field, 16)
            except ValueError as exc:
                raise TorError("Malformed chunked response") from exc
            if size == 0:
                self._discard_trailers()
                self._complete = True
                return
            need = size + 2
            while len(self._buffer) < need:
                if not self._fill():
                    return
            yield self._buffer[:size]
            self._buffer = self._buffer[need:]

    def _discard_trailers(self) -> None:
        while self._buffer not in (b"", b"\r\n"):
            if b"\r\n\r\n" in self._buffer:
                break
            if self._buffer.endswith(b"\r\n"):
                break
            if not self._fill():
                break
        self._buffer = b""

    # -- body ---------------------------------------------------------------

    def iter_body(self) -> Iterator[bytes]:
        """Yield decoded body chunks as they arrive."""
        decoder = _StreamDecoder(self.content_encoding) if self.decode else None
        for chunk in self._iter_raw():
            output = decoder.feed(chunk) if decoder is not None else chunk
            if output:
                yield output
        if decoder is not None:
            tail = decoder.finish()
            if tail:
                yield tail

    def read(self) -> bytes:
        """Read the whole body, decoding ``Content-Encoding``."""
        return b"".join(self.iter_body())

    def read_text(self) -> tuple[str, str]:
        """Read the body and decode it to text; returns ``(text, charset)``."""
        from .decoding import decode_text

        content_type_values = self.headers.get("content-type") or []
        content_type = content_type_values[0] if content_type_values else None
        return decode_text(self.read(), content_type)

    def write_to(
        self,
        path: str,
        *,
        append: bool = False,
        progress: ProgressCallback | None = None,
        chunk_size: int = 64 * 1024,
    ) -> int:
        """Write the body to *path* incrementally; returns bytes written."""
        written = os.path.getsize(path) if append and os.path.exists(path) else 0
        # With a Content-Encoding the Content-Length describes the compressed
        # body, while *written* counts decoded bytes: it is not a total.
        encoded = self.decode and self.content_encoding not in ("", "identity")
        total = (
            written + self.content_length
            if self.content_length is not None and not encoded
            else None
        )
        mode = "ab" if append else "wb"
        with open(path, mode) as handle:
            buffer = bytearray()
            for chunk in self.iter_body():
                buffer += chunk
                if len(buffer) >= chunk_size:
                    handle.write(buffer)
                    written += len(buffer)
                    buffer.clear()
                    if progress is not None:
                        progress(written, total)
            if buffer:
                handle.write(buffer)
                written += len(buffer)
                if progress is not None:
                    progress(written, total)
        if progress is not None:
            progress(written, total)
        return written

    def close(self) -> None:
        """Finish or abandon the body and release the underlying stream."""
        if self._closed:
            return
        self._closed = True
        if not self._complete:
            self._eof = True
        if self._on_close is not None:
            self._on_close(self._complete)

    def __enter__(self) -> "StreamedResponse":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
