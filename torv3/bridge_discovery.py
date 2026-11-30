"""Optional BridgeDB/Moat discovery of current WebTunnel bridges.

Discovery is a bootstrap convenience, not part of the Tor protocol: it uses a
direct HTTPS request to ``bridges.torproject.org`` to obtain a current bridge
line when the caller did not supply one.  It is never automatic, and fetched
lines are returned in memory rather than written to the repository or cache.

The modern Moat endpoint is tried first.  If it is unavailable or returns no
WebTunnel bridges, the HTTPS BridgeDB page is used as a fallback.  Both sources
are validated through :func:`torv3.bridges.parse_bridge_line`.
"""

from __future__ import annotations

import html
import json
import urllib.error
import urllib.request
from html.parser import HTMLParser
from typing import Any, Callable, Iterable

from .bridges import BridgeLine, parse_bridge_line
from .errors import TorBridgeDiscoveryError, TorError

MOAT_DEFAULTS_URL = "https://bridges.torproject.org/moat/circumvention/defaults"
BRIDGEDB_WEBTUNNEL_URL = "https://bridges.torproject.org/bridges?transport=webtunnel"
BRIDGE_SOURCES = ("auto", "moat", "bridgedb")
MAX_RESPONSE_BYTES = 256 * 1024
DEFAULT_DISCOVERY_TIMEOUT = 15.0
USER_AGENT = "torv3-python/1.0 (bridge discovery)"

Opener = Callable[..., Any]


def _response_status(response: Any) -> int | None:
    status = getattr(response, "status", None)
    if status is None:
        getcode = getattr(response, "getcode", None)
        status = getcode() if getcode is not None else None
    try:
        return int(status) if status is not None else None
    except (TypeError, ValueError):
        return None


def _fetch(
    opener: Opener,
    request: urllib.request.Request,
    *,
    timeout: float,
    label: str,
) -> bytes:
    try:
        response = opener(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise TorBridgeDiscoveryError(
            f"{label} returned HTTP {exc.code}"
        ) from exc
    except urllib.error.URLError as exc:
        raise TorBridgeDiscoveryError(
            f"{label} could not be reached: {exc.reason}"
        ) from exc
    except (TimeoutError, OSError) as exc:
        raise TorBridgeDiscoveryError(
            f"{label} could not be reached: {exc}"
        ) from exc

    try:
        status = _response_status(response)
        if status != 200:
            raise TorBridgeDiscoveryError(
                f"{label} returned HTTP {status if status is not None else 'unknown'}"
            )
        data = response.read(MAX_RESPONSE_BYTES + 1)
    except TorBridgeDiscoveryError:
        raise
    except (TimeoutError, OSError) as exc:
        raise TorBridgeDiscoveryError(f"{label} read failed: {exc}") from exc
    finally:
        close = getattr(response, "close", None)
        if close is not None:
            close()

    if not isinstance(data, (bytes, bytearray)):
        raise TorBridgeDiscoveryError(f"{label} returned a non-bytes response")
    if len(data) > MAX_RESPONSE_BYTES:
        raise TorBridgeDiscoveryError(
            f"{label} response exceeded {MAX_RESPONSE_BYTES} bytes"
        )
    return bytes(data)


def _moat_bridge_lines(opener: Opener, timeout: float) -> list[str]:
    body = json.dumps({"transports": ["webtunnel"]}).encode("utf-8")
    request = urllib.request.Request(
        MOAT_DEFAULTS_URL,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    raw = _fetch(opener, request, timeout=timeout, label="Moat")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise TorBridgeDiscoveryError("Moat returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise TorBridgeDiscoveryError("Moat returned an unexpected JSON document")

    errors = payload.get("errors")
    if errors:
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            first = errors[0]
            code = first.get("code", "unknown")
            detail = first.get("detail") or "request rejected"
            raise TorBridgeDiscoveryError(
                f"Moat returned error {code}: {detail}"
            )
        raise TorBridgeDiscoveryError("Moat returned an error response")

    settings = payload.get("settings")
    if not isinstance(settings, list) or not settings:
        raise TorBridgeDiscoveryError("Moat returned no circumvention settings")

    lines: list[str] = []
    for setting in settings:
        if not isinstance(setting, dict):
            continue
        bridges = setting.get("bridges")
        if not isinstance(bridges, dict):
            continue
        if str(bridges.get("type", "")).lower() != "webtunnel":
            continue
        values = bridges.get("bridge_strings")
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            continue
        lines.extend(value for value in values if isinstance(value, str))
    if not lines:
        raise TorBridgeDiscoveryError("Moat returned no WebTunnel bridge lines")
    return lines


class _BridgePageText(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def text(self) -> str:
        return html.unescape("\n".join(self.parts))


def _bridgedb_bridge_lines(opener: Opener, timeout: float) -> list[str]:
    request = urllib.request.Request(
        BRIDGEDB_WEBTUNNEL_URL,
        headers={
            "Accept": "text/html",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    raw = _fetch(opener, request, timeout=timeout, label="BridgeDB")
    try:
        page = raw.decode("utf-8")
    except UnicodeDecodeError:
        page = raw.decode("utf-8", "replace")

    parser = _BridgePageText()
    try:
        parser.feed(page)
        parser.close()
    except Exception as exc:  # html.parser is permissive, but be explicit
        raise TorBridgeDiscoveryError(f"BridgeDB returned invalid HTML: {exc}") from exc

    lines: list[str] = []
    for line in parser.text().splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("bridge "):
            stripped = stripped[7:].strip()
        if stripped.lower().startswith("webtunnel "):
            lines.append(stripped)
    if not lines:
        raise TorBridgeDiscoveryError("BridgeDB returned no WebTunnel bridge lines")
    return lines


def _parse_bridge_lines(lines: Iterable[str], source: str) -> list[BridgeLine]:
    bridges: list[BridgeLine] = []
    seen: set[str] = set()
    invalid = 0
    for line in lines:
        if not isinstance(line, str):
            invalid += 1
            continue
        try:
            bridge = parse_bridge_line(line)
        except TorError:
            invalid += 1
            continue
        if bridge.method != "webtunnel":
            invalid += 1
            continue
        key = bridge.raw or bridge.endpoint
        if key in seen:
            continue
        seen.add(key)
        bridges.append(bridge)
    if not bridges:
        suffix = f" ({invalid} invalid)" if invalid else ""
        raise TorBridgeDiscoveryError(
            f"{source} returned no valid WebTunnel bridge lines{suffix}"
        )
    return bridges


def discover_webtunnel_bridges(
    source: str = "auto",
    *,
    timeout: float = DEFAULT_DISCOVERY_TIMEOUT,
    opener: Opener | None = None,
) -> list[BridgeLine]:
    """Return current WebTunnel bridges from Moat or BridgeDB.

    ``source`` is ``"auto"`` (Moat, then BridgeDB), ``"moat"``, or
    ``"bridgedb"``.  The function makes a direct HTTPS request, so it only
    works where ``bridges.torproject.org`` is reachable.  Every returned line is
    validated by the normal bridge parser.  Failed sources are reported by name
    and HTTP/protocol reason; bridge lines are never included in errors.
    """
    if source not in BRIDGE_SOURCES:
        raise TorBridgeDiscoveryError(
            f"unknown bridge source {source!r}; use one of {', '.join(BRIDGE_SOURCES)}"
        )
    if timeout <= 0:
        raise TorBridgeDiscoveryError("bridge discovery timeout must be positive")

    choose = opener or urllib.request.urlopen
    loaders = (
        ("Moat", "moat", _moat_bridge_lines),
        ("BridgeDB", "bridgedb", _bridgedb_bridge_lines),
    )
    errors: list[str] = []
    for label, name, loader in loaders:
        if source not in ("auto", name):
            continue
        try:
            return _parse_bridge_lines(loader(choose, timeout), label)
        except TorBridgeDiscoveryError as exc:
            if source != "auto":
                raise
            errors.append(str(exc))

    detail = "; ".join(errors) if errors else "no source selected"
    raise TorBridgeDiscoveryError(f"WebTunnel bridge discovery failed: {detail}")


__all__ = [
    "BRIDGEDB_WEBTUNNEL_URL",
    "BRIDGE_SOURCES",
    "DEFAULT_DISCOVERY_TIMEOUT",
    "MOAT_DEFAULTS_URL",
    "discover_webtunnel_bridges",
]
