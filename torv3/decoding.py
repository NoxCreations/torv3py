"""Content-Encoding decoding, charset handling and a small cookie jar.

Every byte crosses three relays, so compressing responses is worth the decode
cost: the HTTP client advertises ``gzip, deflate`` (plus ``br`` when a brotli
module is installed) and :func:`decode_content` reverses whichever encoding the
server picked.  :func:`decode_text` adds the charset layer on top, and
:class:`CookieJar` keeps the session state that multi-step flows need.
"""

from __future__ import annotations

import re
import threading
import zlib

_BROTLI_ERRORS = ("Invalid brotli stream",)


def _brotli_module():
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError:
        try:
            import brotlicffi as brotli  # type: ignore[import-not-found]
        except ImportError:
            return None
    return brotli


def brotli_available() -> bool:
    return _brotli_module() is not None


def accepted_encodings(brotli: bool | None = None) -> str:
    """The ``Accept-Encoding`` value the client advertises."""
    encodings = ["gzip", "deflate"]
    if brotli if brotli is not None else brotli_available():
        encodings.append("br")
    return ", ".join(encodings)


def _inflate(data: bytes, wbits: int) -> bytes | None:
    try:
        return zlib.decompressobj(wbits).decompress(data)
    except zlib.error:
        return None


def _decompress_one(body: bytes, encoding: str) -> bytes:
    if encoding in ("gzip", "x-gzip"):
        result = _inflate(body, 16 + zlib.MAX_WBITS)
        if result is None:
            result = _inflate(body, zlib.MAX_WBITS)
        if result is not None:
            return result
    elif encoding == "deflate":
        # RFC 9110 allows both zlib-wrapped and raw deflate streams.
        result = _inflate(body, zlib.MAX_WBITS)
        if result is None:
            result = _inflate(body, -zlib.MAX_WBITS)
        if result is not None:
            return result
    elif encoding in ("br", "brotli"):
        module = _brotli_module()
        if module is not None:
            try:
                return module.decompress(body)
            except Exception as exc:  # noqa: BLE001 - brotli raises its own type
                raise ValueError(f"Invalid brotli stream: {exc}") from exc
    if encoding in ("identity", ""):
        return body
    raise ValueError(f"Unsupported or malformed Content-Encoding: {encoding!r}")


def decode_content(body: bytes, content_encoding: str | None) -> bytes:
    """Reverse a ``Content-Encoding`` header (a comma-separated list)."""
    if not content_encoding:
        return body
    encodings = [part.strip().lower() for part in content_encoding.split(",") if part.strip()]
    for encoding in reversed(encodings):
        body = _decompress_one(body, encoding)
    return body


_CHARSET = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._:-]+)", re.IGNORECASE)
_META_CHARSET = re.compile(rb"<meta[^>]+charset\s*=\s*[\"']?([A-Za-z0-9._:-]+)", re.IGNORECASE)


def parse_charset(content_type: str | None = None, body: bytes = b"") -> str:
    """Charset from the ``Content-Type`` header, then an HTML meta tag, else UTF-8."""
    if content_type:
        match = _CHARSET.search(content_type)
        if match:
            return match.group(1)
    meta_match = _META_CHARSET.search(body[:8192])
    if meta_match:
        return meta_match.group(1).decode("ascii", "ignore")
    return "utf-8"


def decode_text(body: bytes, content_type: str | None = None) -> tuple[str, str]:
    """Decode *body* to text; returns ``(text, charset)``."""
    charset = parse_charset(content_type, body)
    try:
        return body.decode(charset, "replace"), charset
    except LookupError:
        return body.decode("utf-8", "replace"), "utf-8"


class CookieJar:
    """Session cookies keyed by request host, in ``requests``-style semantics.

    Deliberately small: no public-suffix or domain matching, no persistence.
    A cookie set for ``a.onion`` is only sent back to ``a.onion``, which is the
    isolation behaviour a Tor client wants anyway.
    """

    def __init__(self) -> None:
        self._cookies: dict[str, dict[str, str]] = {}
        self._lock = threading.RLock()

    def update(self, host: str, set_cookie_headers: list[str] | tuple[str, ...]) -> None:
        """Store the cookies from one response's ``Set-Cookie`` headers."""
        for raw in set_cookie_headers:
            parts = [part.strip() for part in str(raw).split(";")]
            if not parts or "=" not in parts[0]:
                continue
            name, value = parts[0].split("=", 1)
            name = name.strip()
            value = value.strip()
            if not name:
                continue
            expired = any(
                part.lower() in ("max-age=0", "max-age=-1")
                or part.lower().startswith("expires=thu, 01 jan 1970")
                for part in parts[1:]
            )
            with self._lock:
                jar = self._cookies.setdefault(host.lower(), {})
                if expired:
                    jar.pop(name, None)
                    if not jar:
                        self._cookies.pop(host.lower(), None)
                else:
                    jar[name] = value

    def header_for(self, host: str) -> str:
        """The ``Cookie`` header value for *host*, or ``""``."""
        with self._lock:
            jar = self._cookies.get(host.lower())
            if not jar:
                return ""
            return "; ".join(f"{name}={value}" for name, value in jar.items())

    def get(self, host: str, name: str) -> str | None:
        with self._lock:
            return (self._cookies.get(host.lower()) or {}).get(name)

    def clear(self, host: str | None = None) -> None:
        with self._lock:
            if host is None:
                self._cookies.clear()
            else:
                self._cookies.pop(host.lower(), None)

    def __len__(self) -> int:
        with self._lock:
            return sum(len(jar) for jar in self._cookies.values())
