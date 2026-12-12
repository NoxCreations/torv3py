"""HTTP methods with bodies on top of :class:`torv3.client.TorClient`.

``TorClient`` only ever writes a ``GET`` request line, which is all a page
fetch or a descriptor download needs.  Endpoints that take a body -- service
registration, heartbeat/check-in pings, result reporting, and file uploads --
need a ``Content-Length`` and a method that is not ``GET``.

``TorHTTPClient`` reuses the consensus, circuit, introduction and rendezvous
code from ``TorClient`` unchanged and only adds the body-carrying request path
plus every verb, so those calls run over a v3 onion service exactly like
``GET`` does.  ``TorPostClient`` remains as an alias for the new name.
"""

from __future__ import annotations

import json as _json
import os
import secrets
from typing import Any, Mapping
from urllib.parse import urlencode, urljoin

from .client import TorClient
from .errors import TorError

REDIRECT_STATUSES = (301, 302, 303, 307, 308)
# 301/302/303 turn the follow-up into a bodyless GET; 307/308 replay the body.
_METHOD_CHANGING_STATUSES = (301, 302, 303)


class TorHTTPClient(TorClient):
    """A :class:`~torv3.client.TorClient` with every HTTP verb and bodies."""

    def send(
        self,
        method: str,
        url: str,
        body: bytes | str = b"",
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
        max_redirects: int = 5,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
    ) -> dict:
        """Send one request with an arbitrary method and body.

        Returns the same ``{"status", "headers", "body", "url"}`` mapping as
        :meth:`TorClient.request`.
        """
        method = method.upper()
        if isinstance(body, str):
            body = body.encode()
        if not isinstance(body, (bytes, bytearray, memoryview)):
            raise TorError("Request body must be bytes or str")
        body = bytes(body)

        seen = {url}
        current = url
        current_headers = dict(headers or {})

        for hop in range(max_redirects + 1):
            response = self._request_once(
                current,
                allow_clearnet=allow_clearnet,
                timeout=timeout,
                max_bytes=max_bytes,
                client_auth_key=client_auth_key,
                isolation_key=isolation_key,
                method=method,
                body=body,
                headers=current_headers,
            )
            if not follow_redirects or response["status"] not in REDIRECT_STATUSES:
                return response

            location = (response["headers"].get("location") or [None])[0]
            if not location:
                return response
            if hop >= max_redirects:
                raise TorError(f"Too many redirects (limit {max_redirects})")

            nxt = urljoin(current, location)
            if nxt in seen:
                raise TorError(f"Redirect loop detected at {nxt}")
            seen.add(nxt)
            current = nxt

            if (
                response["status"] in _METHOD_CHANGING_STATUSES
                and method not in ("GET", "HEAD")
            ):
                method = "GET"
                body = b""
                current_headers = {
                    name: value
                    for name, value in current_headers.items()
                    if name.lower() not in ("content-type", "content-length")
                }

        return response

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        data: Any = None,
        files: Any = None,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
        max_redirects: int = 5,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
    ) -> dict:
        """POST to *url* with a JSON, form, raw or multipart body.

        ``json`` cannot be combined with ``data``/``files``; otherwise:

        * ``json`` -- serialized as JSON, sent as ``application/json``.
        * ``data`` -- ``bytes``/``str`` are sent as-is; a mapping or a sequence
          of pairs is form-encoded as ``application/x-www-form-urlencoded``.
        * ``files`` -- ``multipart/form-data`` upload; entries are ``bytes``,
          ``(filename, data)``, ``(filename, data, content_type)`` or open file
          objects.  Plain form fields may accompany them through ``data``.
        """
        return self.request_body(
            "POST",
            url,
            json=json,
            data=data,
            files=files,
            headers=headers,
            follow_redirects=follow_redirects,
            allow_clearnet=allow_clearnet,
            timeout=timeout,
            max_bytes=max_bytes,
            max_redirects=max_redirects,
            client_auth_key=client_auth_key,
            isolation_key=isolation_key,
        )

    def get(self, url: str, **kwargs: Any) -> dict:
        """GET through the body-capable transport (a body is allowed)."""
        return self.request_body("GET", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> dict:
        """PUT; takes the same body arguments as :meth:`post`."""
        return self.request_body("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> dict:
        """PATCH; takes the same body arguments as :meth:`post`."""
        return self.request_body("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> dict:
        """DELETE, optionally with a body; same arguments as :meth:`post`."""
        return self.request_body("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> dict:
        """HEAD: the response is read up to the headers and has no body."""
        return self.request_body("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> dict:
        """OPTIONS; takes the same body arguments as :meth:`post`."""
        return self.request_body("OPTIONS", url, **kwargs)

    def request_body(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        data: Any = None,
        files: Any = None,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
        max_redirects: int = 5,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
    ) -> dict:
        body, content_type = _encode_body(json=json, data=data, files=files)
        merged = dict(headers or {})
        if content_type and not _has_header(merged, "content-type"):
            merged["content-type"] = content_type
        return self.send(
            method,
            url,
            body,
            headers=merged,
            follow_redirects=follow_redirects,
            allow_clearnet=allow_clearnet,
            timeout=timeout,
            max_bytes=max_bytes,
            max_redirects=max_redirects,
            client_auth_key=client_auth_key,
            isolation_key=isolation_key,
        )


# Backwards-compatible name: the class started life as a POST-only client.
TorPostClient = TorHTTPClient


def _has_header(headers: Mapping[str, str], name: str) -> bool:
    return any(str(key).lower() == name for key in headers)


def _pairs(value: Any) -> list[tuple[str, Any]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [(str(name), item) for name, item in value.items()]
    try:
        return [(str(name), item) for name, item in value]
    except (TypeError, ValueError) as exc:
        raise TorError("Expected a mapping or a sequence of (name, value) pairs") from exc


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    return str(value).encode()


def _quote_param(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', "%22").replace("\r", "").replace("\n", "")


def _encode_body(*, json: Any, data: Any, files: Any) -> tuple[bytes, str | None]:
    if json is not None and (data is not None or files is not None):
        raise TorError("json= cannot be combined with data= or files=")

    if json is not None:
        return _json.dumps(json, separators=(",", ":")).encode(), "application/json"

    if files is not None:
        boundary, payload = _encode_multipart(data, files)
        return payload, f"multipart/form-data; boundary={boundary}"

    if data is None:
        return b"", None
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data), "application/octet-stream"
    if isinstance(data, str):
        return data.encode(), "text/plain; charset=utf-8"
    return urlencode(_pairs(data)).encode(), "application/x-www-form-urlencoded"


def _file_parts(name: str, value: Any) -> tuple[str, bytes, str]:
    if hasattr(value, "read"):
        payload = value.read()
        filename = os.path.basename(str(getattr(value, "name", name) or name))
        return filename, _to_bytes(payload), "application/octet-stream"
    if isinstance(value, (tuple, list)):
        if len(value) == 2:
            filename, payload = value
            return str(filename), _to_bytes(payload), "application/octet-stream"
        if len(value) == 3:
            filename, payload, content_type = value
            return str(filename), _to_bytes(payload), str(content_type)
        raise TorError(
            f"File field {name!r} must be bytes, (filename, data) or "
            "(filename, data, content_type)"
        )
    return name, _to_bytes(value), "application/octet-stream"


def _encode_multipart(fields: Any, files: Any) -> tuple[str, bytes]:
    boundary = "torv3-" + secrets.token_hex(16)
    chunks: list[bytes] = []

    for name, value in _pairs(fields):
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{_quote_param(name)}"\r\n\r\n'
            ).encode()
            + _to_bytes(value)
            + b"\r\n"
        )

    for name, value in _pairs(files):
        filename, payload, content_type = _file_parts(name, value)
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{_quote_param(name)}"; '
                f'filename="{_quote_param(filename)}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode()
            + payload
            + b"\r\n"
        )

    chunks.append(f"--{boundary}--\r\n".encode())
    return boundary, b"".join(chunks)


def post(url: str, **kwargs: Any) -> dict:
    """One-shot wrapper: POST one URL with a fresh :class:`TorHTTPClient`."""
    return TorHTTPClient.create().post(url, **kwargs)
