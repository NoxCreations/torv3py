"""High-level Tor client: bootstrap, circuits, clearnet and onion requests."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import random
import re
import secrets
import struct
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from urllib.parse import urljoin, urlsplit

from .bridges import BridgeLine, bridge_stream, normalize_bridges
from .cells import Commands
from .circuit import Circuit
from .decoding import CookieJar as CookieJar
from .decoding import CookieJar, accepted_encodings, decode_content, decode_text
from .directory import (
    DirectoryFetcher,
    RelayInfo,
    http_get,
    parse_http_response,
    verify_server_descriptor,
)
from .errors import (
    TorDirectoryError,
    TorError,
    TorOnionError,
    TorStreamError,
)
from .link import LinkSession
from .onion import OnionV3, encode_lspecs
from .pool import Channel, CircuitPool
from .streaming import StreamedResponse
from .stream import (
    TorSocket,
    describe_reason,
    is_retryable,
    parse_resolve_response,
)
from .transport import CircuitStream, TLSStream


DEFAULT_HEADERS: dict[str, str] = {
    "user-agent": "torv3-python/1.0",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-encoding": "identity",
    "connection": "close",
}

# Methods that carry a body even when it is empty (Content-Length: 0).
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def build_http_request(
    method: str,
    path: str,
    authority: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    keep_alive: bool = False,
) -> bytes:
    """Serialize one HTTP/1.0 request, optionally with a body.

    ``TorClient`` only ever calls this with ``method="GET"``; subclasses that
    send bodies (see :mod:`torv3.post`) reuse it through the same circuit
    pipeline, so the circuit code stays identical for every method.
    """
    method = method.upper()
    if not _TOKEN.fullmatch(method):
        raise TorError(f"Invalid HTTP method: {method!r}")
    if "\r" in path or "\n" in path:
        raise TorError("Invalid control characters in URL path")

    merged: dict[str, str] = {"host": authority}
    merged.update(DEFAULT_HEADERS)
    if keep_alive:
        merged["connection"] = "keep-alive"
    for name, value in (headers or {}).items():
        name = str(name).strip().lower()
        if not _TOKEN.fullmatch(name):
            raise TorError(f"Invalid HTTP header name: {name!r}")
        value = str(value).strip()
        if "\r" in value or "\n" in value:
            raise TorError(f"Invalid control characters in HTTP header {name!r}")
        merged[name] = value

    if "content-length" not in merged and (body or method in BODY_METHODS):
        merged["content-length"] = str(len(body))

    lines = [f"{method} {path} {'HTTP/1.1' if keep_alive else 'HTTP/1.0'}"]
    lines.extend(f"{name}: {value}" for name, value in merged.items())
    head = "\r\n".join(lines) + "\r\n\r\n"
    try:
        return head.encode("latin-1") + body
    except UnicodeEncodeError as exc:
        raise TorError("HTTP request contains characters outside Latin-1") from exc


def _is_ipv6_literal(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def format_authority(host: str, port: int, default_port: int) -> str:
    """Host header value; IPv6 literals must be bracketed (RFC 3986)."""
    display = f"[{host}]" if _is_ipv6_literal(host) else host
    return display + ("" if port == default_port else f":{port}")


def format_url(scheme: str, host: str, port: int, default_port: int, path: str) -> str:
    """Reassembled request URL, bracketing an IPv6 host."""
    display = f"[{host}]" if _is_ipv6_literal(host) else host
    suffix = "" if port == default_port else f":{port}"
    return f"{scheme}://{display}{suffix}{path}"


class HTTPConnection:
    """One HTTP stream, reusable when the server keeps the connection open.

    The stream lives on a pooled circuit, so reusing it skips both the circuit
    build and the ``RELAY_BEGIN`` round trip.
    """

    def __init__(
        self,
        channel: Channel,
        stream_id: int,
        host: str,
        port: int,
        tls: bool,
        timeout: float,
    ) -> None:
        self.channel = channel
        self.circuit = channel.circuit
        self.stream_id = stream_id
        self.host = host
        self.port = port
        self.tls = tls
        self.timeout = timeout
        self.tls_stream: TLSStream | None = None
        self.closed = False
        self.reused = False
        self.cache_key = ""

    def write(self, data: bytes) -> None:
        if self.closed:
            raise TorStreamError("HTTP connection is closed")
        if self.tls:
            if self.tls_stream is None:
                self.tls_stream = TLSStream(
                    CircuitStream(self.circuit, self.stream_id),
                    self.host,
                    verify=not self.host.endswith(".onion"),
                    timeout=self.timeout,
                )
            self.tls_stream.write(data)
        else:
            self.circuit.send_data(self.stream_id, data)

    def read(self, timeout: float) -> bytes:
        if self.tls_stream is not None:
            return self.tls_stream.read(timeout)
        return self.circuit.read_stream_data(self.stream_id, timeout)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.tls_stream is not None:
            try:
                self.tls_stream.close()
            except TorError:
                pass
        try:
            self.circuit.close_stream(self.stream_id)
        except TorError:
            pass


class GuardSet:
    """Small persisted entry-guard sample (guard-spec.txt)."""

    def __init__(self, file: str | None) -> None:
        self.file = file
        self.fingerprints: list[str] = self._load()

    def _load(self) -> list[str]:
        if not self.file:
            return []
        try:
            with open(self.file, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return []
        if data.get("version") != 1 or not isinstance(data.get("guards"), list):
            return []
        return [value.upper() for value in data["guards"] if isinstance(value, str)][-8:]

    def _save(self) -> None:
        if not self.file:
            return
        try:
            directory = os.path.dirname(os.path.abspath(self.file))
            os.makedirs(directory, exist_ok=True)
            temp = self.file + ".tmp"
            with open(temp, "w", encoding="utf-8") as handle:
                json.dump({"version": 1, "guards": self.fingerprints}, handle)
            os.chmod(temp, 0o600)
            os.replace(temp, self.file)
        except OSError:
            pass

    def select(self, candidates: list[RelayInfo], exclude: list[str] | None = None) -> RelayInfo | None:
        exclude = exclude or []
        eligible = {
            relay.fingerprint: relay
            for relay in candidates
            if relay.fingerprint not in exclude and relay.is_selectable()
        }
        if not eligible:
            return None
        for fingerprint in self.fingerprints:
            if fingerprint in eligible:
                return eligible[fingerprint]
        chosen = secrets.choice(list(eligible.values()))
        self.remember(chosen.fingerprint)
        return chosen

    def remember(self, fingerprint: str) -> None:
        fingerprint = fingerprint.upper()
        if fingerprint in self.fingerprints:
            return
        self.fingerprints.append(fingerprint)
        self.fingerprints = self.fingerprints[-8:]
        self._save()

    def rotate(self, candidates: list[RelayInfo]) -> RelayInfo | None:
        eligible = {
            relay.fingerprint: relay for relay in candidates if relay.is_selectable()
        }
        if not eligible:
            return None
        fresh = [
            relay
            for fingerprint, relay in eligible.items()
            if fingerprint not in self.fingerprints
        ]
        if not fresh:
            current = self.fingerprints[0] if self.fingerprints else None
            fresh = [relay for fingerprint, relay in eligible.items() if fingerprint != current]
        if not fresh:
            return None
        chosen = secrets.choice(fresh)
        self.fingerprints = [chosen.fingerprint]
        self._save()
        return chosen

    def reject(self, fingerprint: str) -> None:
        fingerprint = fingerprint.upper()
        if fingerprint in self.fingerprints:
            self.fingerprints.remove(fingerprint)
            self._save()


def _default_cache_file() -> str:
    return os.path.expanduser(
        os.environ.get("TORV3_CACHE", "~/.cache/torv3/consensus.json")
    )


class TorClient:
    """A native Tor client with no tor process, SOCKS, or HTTP proxy."""

    def __init__(
        self,
        cache_file: str | None,
        guard_file: str | None = None,
        *,
        reuse_circuits: bool = True,
        circuit_idle_timeout: float = 120.0,
        circuit_max_age: float = 600.0,
        padding: bool = False,
        exit_attempts: int = 3,
        use_cookies: bool = True,
        cookies: CookieJar | None = None,
        bridges=None,
    ) -> None:
        self.bridges = normalize_bridges(bridges)
        self._bridge_relays: dict[str, tuple[RelayInfo, BridgeLine]] = {}
        self._bridge_lock = threading.RLock()
        self.bridge_notes: list[str] = []
        self.directory = DirectoryFetcher(cache_file, fetcher=self._fetch_directory)
        if guard_file is None and cache_file:
            guard_file = os.path.join(os.path.dirname(os.path.abspath(cache_file)), "guards.json")
        self.guards = GuardSet(guard_file)
        self.relays: dict[str, RelayInfo] = {}
        self.params: dict[str, str] = {}
        self.shared_random: bytes | None = None
        self.previous_shared_random: bytes | None = None
        self.period_length = 1440
        self.valid_after: int | None = None
        self.path_length = 3
        self.descriptor_revisions: dict[bytes, int] = {}
        self._hsdir_identities_loaded = False
        self.pool = (
            CircuitPool(idle_timeout=circuit_idle_timeout, max_age=circuit_max_age)
            if reuse_circuits
            else None
        )
        self.keep_alive = reuse_circuits
        self.padding = padding
        self.exit_attempts = max(1, int(exit_attempts))
        self.retry_notes: list[dict] = []
        self.timings: dict[str, float] = {}
        self.use_cookies = use_cookies
        self.cookies = cookies if cookies is not None else CookieJar()
        self._http_lock = threading.RLock()
        self._http_cache: dict[str, HTTPConnection] = {}

    @classmethod
    def create(
        cls,
        cache_file: str | None = None,
        guard_file: str | None = None,
        *,
        reuse_circuits: bool = True,
        padding: bool = False,
        exit_attempts: int = 3,
        use_cookies: bool = True,
        cookies: CookieJar | None = None,
        bridges=None,
    ) -> "TorClient":
        return cls(
            cache_file if cache_file is not None else _default_cache_file(),
            guard_file,
            reuse_circuits=reuse_circuits,
            padding=padding,
            exit_attempts=exit_attempts,
            use_cookies=use_cookies,
            cookies=cookies,
            bridges=bridges,
        )

    def close(self) -> None:
        """Close cached HTTP streams and every pooled circuit."""
        for connection in self._http_cache.values():
            connection.close()
        self._http_cache.clear()
        if self.pool is not None:
            self.pool.close()

    @contextmanager
    def _phase(self, name: str):
        started = time.monotonic()
        try:
            yield
        finally:
            self.timings[name] = self.timings.get(name, 0.0) + (
                time.monotonic() - started
            )

    def _bootstrap_phase(self) -> None:
        with self._phase("bootstrap"):
            self.bootstrap()

    def _isolation(
        self, isolation_key: str | None, scheme: str, host: str, port: int
    ) -> str:
        """Key for the circuit pool; ``""`` asks for a never-reused circuit."""
        if isolation_key is None:
            return f"{scheme}://{host}:{port}"
        if isolation_key == "":
            return f"fresh:{secrets.token_hex(8)}"
        return isolation_key

    def _channel(self, key: str, factory) -> Channel:
        if self.pool is None:
            return factory()
        return self.pool.acquire(key, factory)

    def _channel_failed(self, channel: Channel) -> None:
        if self.pool is None:
            channel.close()
        else:
            self.pool.discard(channel)

    def _release_channel(self, channel: Channel) -> None:
        if self.pool is None:
            channel.close()
        else:
            self.pool.release(channel)

    def pick_exit(
        self, host: str, port: int, exclude: tuple[str, ...] = ()
    ) -> RelayInfo:
        """Choose an Exit relay whose published policy admits *host*:*port*.

        Microdescriptors only carry a summary, so this is a best-effort guess:
        an exit that still refuses the target answers ``REASON_EXITPOLICY``,
        which the request paths retry on another exit.
        """
        excluded = set(exclude)
        candidates = [
            relay
            for relay in self.relays.values()
            if relay.has_flag("Exit")
            and relay.is_selectable()
            and relay.fingerprint not in excluded
        ]
        if not candidates:
            raise TorDirectoryError("No usable Exit relay left to try")

        missing = [
            relay
            for relay in candidates
            if relay.exit_summary is None and relay.microdesc_digest
        ]
        if missing:
            # The summaries arrive with the microdescriptors; cap one selection's
            # work so the first request does not download every exit's descriptor.
            if len(missing) > 512:
                missing = secrets.SystemRandom().sample(missing, 512)
            self.directory.fetch_microdescriptors(missing)

        ipv6 = _is_ipv6_literal(host)
        accepting: list[RelayInfo] = []
        unknown: list[RelayInfo] = []
        for relay in candidates:
            verdict = relay.accepts_port(port, ipv6=ipv6)
            if verdict:
                accepting.append(relay)
            elif verdict is None and not ipv6:
                unknown.append(relay)  # no summary: optimistic for IPv4
        if accepting:
            return secrets.choice(accepting)
        if unknown:
            return secrets.choice(unknown)
        if ipv6:
            raise TorError(
                f"No exit relay advertises IPv6 access to [{host}]:{port}"
            )
        return secrets.choice(candidates)

    def _build_exit_channel(
        self, host: str, port: int, exclude: tuple[str, ...] = ()
    ) -> Channel:
        exit_relay = self.pick_exit(host, port, exclude)
        with self._phase("circuit"):
            return Channel(self._build_circuit_to(exit_relay))

    def _build_any_exit_channel(self) -> Channel:
        exit_relay = self.pick_path(1, ("Exit", "Fast", "Running"))[0]
        with self._phase("circuit"):
            return Channel(self._build_circuit_to(exit_relay))

    @staticmethod
    def _exit_fingerprint(circuit: Circuit) -> str | None:
        hops = getattr(circuit, "hops", None) or []
        if not hops:
            return None
        return getattr(hops[-1], "fingerprint", None)

    @staticmethod
    def _retry_delay(attempt: int) -> float:
        """Bounded exponential backoff between exit retries (seconds)."""
        return min(0.2 * (2 ** (attempt - 1)), 1.0)

    def _record_retry(
        self,
        host: str,
        port: int,
        circuit: Circuit,
        exc: TorStreamError,
        attempt: int,
    ) -> None:
        relay = circuit.hops[-1] if circuit.hops else None
        self.retry_notes.append(
            {
                "host": host,
                "port": port,
                "attempt": attempt,
                "exit": getattr(relay, "nickname", "unknown"),
                "reason": describe_reason(exc.reason),
            }
        )

    def _open_http(
        self,
        host: str,
        port: int,
        tls: bool,
        timeout: float,
        key: str,
        factory,
    ) -> HTTPConnection:
        cache_key = f"{key}|{host}:{port}|{'tls' if tls else 'plain'}"
        with self._http_lock:
            cached = self._http_cache.pop(cache_key, None)
        if cached is not None:
            if not cached.closed and not cached.circuit.closed:
                cached.reused = True
                return cached
            cached.close()

        channel = self._channel(key, factory)
        target = channel.onion.hostname() if channel.onion is not None else host
        try:
            with self._phase("stream"):
                stream_id = channel.circuit.begin_stream(target, port, timeout=timeout)
        except BaseException:
            self._channel_failed(channel)
            raise
        connection = HTTPConnection(channel, stream_id, host, port, tls, timeout)
        connection.cache_key = cache_key
        return connection

    def _release_http(self, connection: HTTPConnection, *, reuse: bool) -> None:
        if reuse and self.keep_alive and not connection.circuit.closed:
            with self._http_lock:
                self._http_cache[connection.cache_key] = connection
            return
        connection.close()
        self._release_channel(connection.channel)

    def _discard_http(self, connection: HTTPConnection) -> None:
        connection.close()
        self._channel_failed(connection.channel)

    def _http_request(
        self,
        host: str,
        port: int,
        path: str,
        *,
        tls: bool,
        timeout: float,
        max_bytes: int,
        key: str,
        build_channel,
        method: str,
        body: bytes,
        headers: dict[str, str] | None,
    ) -> dict:
        """Run one request, retrying stale streams and refusing exits.

        A kept-alive stream that the peer already closed is retried once on a
        fresh stream; a stream refused for a retryable reason (timeout, refused,
        no route, ...) is retried on a different exit, up to ``exit_attempts``.
        """
        attempts = max(1, self.exit_attempts)
        exclude: list[str] = []
        stale_retried = False
        for attempt in range(attempts):
            connection = self._open_http(
                host, port, tls, timeout, key, lambda: build_channel(tuple(exclude))
            )
            reused = connection.reused
            try:
                with self._phase("http"):
                    response, reusable = self._http_exchange(
                        connection,
                        host,
                        port,
                        path,
                        timeout,
                        max_bytes,
                        method=method,
                        body=body,
                        headers=headers,
                    )
                default_port = 443 if tls else 80
                response["url"] = format_url(
                    "https" if tls else "http", host, port, default_port, path
                )
            except TorStreamError as exc:
                self._discard_http(connection)
                if reused and not stale_retried:
                    stale_retried = True
                    continue
                fingerprint = self._exit_fingerprint(connection.channel.circuit)
                if (
                    fingerprint is None
                    or not is_retryable(exc.reason)
                    or attempt + 1 >= attempts
                ):
                    raise
                self._record_retry(
                    host, port, connection.channel.circuit, exc, attempt + 1
                )
                exclude.append(fingerprint)
                time.sleep(self._retry_delay(attempt + 1))
                continue
            except BaseException:
                self._discard_http(connection)
                raise
            self._release_http(connection, reuse=reusable)
            return response
        raise TorError(f"Could not complete the request to {host}:{port}")

    def bootstrap(self, force: bool = False, ttl: int = 3600) -> "TorClient":
        if self.bridges:
            self._prepare_bridges()
        data = self.directory.relays(force=force, ttl=ttl)
        self.relays = data["relays"]
        self.params = data["params"]
        self.shared_random = data.get("shared_random")
        self.previous_shared_random = data.get("shared_random_previous")
        self.valid_after = data.get("valid_after") or None
        self.period_length = max(60, int(self.params.get("hsdir-interval", 1440)))
        if not self.relays:
            raise TorDirectoryError("Consensus produced no usable relays")
        return self

    # -- bridges ------------------------------------------------------------

    def _prepare_bridges(self) -> None:
        """Fetch and verify the descriptor of every configured bridge."""
        if not self.bridges:
            return
        errors: list[str] = []
        with self._bridge_lock:
            for bridge in self.bridges:
                if not bridge.fingerprint:
                    errors.append(
                        f"{bridge.endpoint}: bridge lines need a 40-hex fingerprint"
                    )
                    continue
                if bridge.fingerprint in self._bridge_relays:
                    continue
                try:
                    relay = self._fetch_bridge_descriptor(bridge)
                except TorError as exc:
                    errors.append(f"{bridge.endpoint}: {exc}")
                    continue
                self._bridge_relays[relay.fingerprint] = (relay, bridge)
                self.bridge_notes.append(
                    f"{relay.nickname} via {bridge.method} "
                    f"({relay.address}:{relay.or_port})"
                )
        if not self._bridge_relays:
            detail = "; ".join(errors[:3]) or "no bridge lines"
            raise TorDirectoryError(f"No bridge could be used: {detail}")

    def _bridge_for(self, relay: RelayInfo) -> BridgeLine | None:
        entry = self._bridge_relays.get(relay.fingerprint)
        return entry[1] if entry else None

    def _fetch_bridge_descriptor(self, bridge: BridgeLine) -> RelayInfo:
        """Fetch a bridge's own descriptor over a one-hop CREATE_FAST circuit.

        The descriptor is pinned to the bridge line's fingerprint, which also
        authenticates the link used for every later circuit.
        """
        body = self._bridge_http("/tor/server/authority", bridge=bridge)
        return verify_server_descriptor(body.decode("latin-1"), bridge.fingerprint)

    def _bridge_http(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        bridge: BridgeLine | None = None,
        timeout: float = 30.0,
        max_bytes: int = 20 * 1024 * 1024,
    ) -> bytes:
        """GET a directory document from a bridge over BEGIN_DIR.

        This runs before a consensus exists, so CREATE_FAST supplies the
        one-hop circuit and the link is not authenticated yet; the returned
        document must be verified by the caller (a bridge descriptor by its
        fingerprint, a consensus by its signatures).
        """
        if bridge is not None:
            candidates = [bridge]
        else:
            with self._bridge_lock:
                candidates = [item[1] for item in self._bridge_relays.values()]
        if not candidates:
            raise TorDirectoryError("No bridge is available for a directory request")

        errors: list[str] = []
        extra = "".join(
            f"{name}: {value}\r\n" for name, value in (headers or {}).items()
        )
        for candidate in candidates:
            stream = None
            link = None
            circuit = None
            try:
                stream = bridge_stream(candidate, timeout=timeout)
                link = LinkSession.from_stream(
                    stream, candidate.address, candidate.port, timeout=timeout
                )
                link.negotiate(None, timeout=timeout)
                fingerprint = candidate.fingerprint or "0" * 40
                placeholder = RelayInfo(
                    nickname="bridge",
                    fingerprint=fingerprint,
                    identity_digest=bytes.fromhex(fingerprint),
                    address=candidate.address,
                    or_port=candidate.port,
                    dir_port=0,
                    flags=[],
                )
                circuit = Circuit.create_fast(link, placeholder, timeout=timeout)
                stream_id = circuit.begin_stream("", 0, begin_dir=True, timeout=timeout)
                request = (
                    f"GET {path} HTTP/1.0\r\n"
                    f"Host: {candidate.endpoint}\r\n"
                    "User-Agent: torv3-python/1.0\r\n"
                    "Accept-Encoding: identity\r\n"
                    f"{extra}"
                    "Connection: close\r\n\r\n"
                ).encode()
                circuit.send_data(stream_id, request)

                raw = bytearray()
                header_end = -1
                body_length: int | None = None
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline and len(raw) < max_bytes:
                    try:
                        chunk = circuit.read_stream_data(
                            stream_id, max(0.25, deadline - time.monotonic())
                        )
                    except TorStreamError:
                        break
                    if not chunk:
                        continue
                    raw += chunk
                    if header_end < 0:
                        position = raw.find(b"\r\n\r\n")
                        if position >= 0:
                            header_end = position + 4
                            parsed_head = parse_http_response(bytes(raw[:header_end]))
                            length = (
                                parsed_head["headers"].get("content-length") or [None]
                            )[0]
                            if length is not None and str(length).isdigit():
                                body_length = int(length)
                    if (
                        body_length is not None
                        and header_end >= 0
                        and len(raw) - header_end >= body_length
                    ):
                        break
                circuit.close_stream(stream_id)
                if not raw:
                    raise TorDirectoryError("Bridge returned no directory response")
                response = parse_http_response(bytes(raw))
                if response["status"] != 200:
                    raise TorDirectoryError(
                        f"Bridge returned HTTP {response['status']} for {path}"
                    )
                if not response["body"]:
                    raise TorDirectoryError("Bridge returned an empty directory response")
                return response["body"]
            except TorError as exc:
                errors.append(f"{candidate.endpoint}: {exc}")
            finally:
                if circuit is not None:
                    circuit.close()
                elif link is not None:
                    link.close()
                elif stream is not None:
                    stream.close()
        raise TorDirectoryError(
            f"Could not fetch {path} from a bridge: {'; '.join(errors[:3])}"
        )

    def _fetch_directory(
        self,
        host: str,
        port: int,
        path: str,
        redirects: int = 3,
        headers: dict[str, str] | None = None,
    ) -> bytes:
        """Directory fetcher that prefers a bridge once one is usable."""
        if self._bridge_relays:
            try:
                return self._bridge_http(path, headers=headers)
            except TorError:
                pass
        return http_get(host, port, path, redirects=redirects, headers=headers)

    # -- path selection -----------------------------------------------------

    def pick_path(
        self,
        hops: int,
        flags: list[str] | tuple[str, ...] = (),
        exclude: list[str] | tuple[str, ...] = (),
    ) -> list[RelayInfo]:
        excluded = set(exclude)
        candidates = [
            relay
            for relay in self.relays.values()
            if relay.is_selectable()
            and relay.fingerprint not in excluded
            and all(relay.has_flag(flag) for flag in flags)
        ]
        if len(candidates) < hops:
            raise TorDirectoryError(
                f"Not enough usable relays with flags [{','.join(flags)}] "
                f"({len(candidates)} available, {hops} needed)"
            )
        return secrets.SystemRandom().sample(candidates, hops)

    def _select_guard(self, exclude: list[str] | None = None) -> RelayInfo:
        exclude = exclude or []
        candidates = [
            relay
            for relay in self.relays.values()
            if relay.has_flag("Guard") and relay.is_selectable() and relay.fingerprint not in exclude
        ]
        guard = self.guards.select(candidates, exclude)
        if guard is None:
            guard = self.pick_path(1, ("Guard", "Fast", "Running"), exclude)[0]
        return guard

    def _bridge_guard(self, exclude: list[str] | None = None) -> RelayInfo:
        excluded = set(exclude or [])
        with self._bridge_lock:
            candidates = [
                relay
                for fingerprint, (relay, _) in self._bridge_relays.items()
                if fingerprint not in excluded
            ]
        if not candidates:
            raise TorDirectoryError("No usable bridge left")
        return candidates[0]

    def _path_to(self, target: RelayInfo, exclude: list[str] | None = None) -> list[RelayInfo]:
        exclude = list(exclude or [])
        guard = (
            self._bridge_guard(exclude + [target.fingerprint])
            if self._bridge_relays
            else self._select_guard(exclude + [target.fingerprint])
        )
        middles = (
            []
            if self.path_length <= 2
            else self.pick_path(
                self.path_length - 2,
                ("Fast", "Running"),
                exclude + [guard.fingerprint, target.fingerprint],
            )
        )
        return [guard, *middles, target]

    # -- circuits -----------------------------------------------------------

    def build_circuit(self, hops: list[RelayInfo]) -> Circuit:
        if not hops:
            raise TorError("A circuit needs at least one hop")
        missing = [hop for hop in hops if hop.ntor_onion_key is None]
        if missing:
            self.directory.fetch_microdescriptors(missing)
        for hop in hops:
            if not hop.can_extend() or hop.ed25519_id is None:
                raise TorDirectoryError(
                    f"Missing ntor key or ed25519 identity for {hop.nickname} ({hop.fingerprint})"
                )

        first = hops[0]
        if first.ed25519_id is None:
            raise TorDirectoryError(f"No ed25519 identity for {first.nickname}")

        bridge = self._bridge_for(first)
        try:
            if bridge is not None:
                stream = bridge_stream(bridge, timeout=15.0)
                link = LinkSession.from_stream(
                    stream, bridge.address, bridge.port, timeout=15.0
                )
                link.negotiate(first.ed25519_id, timeout=30.0)
            else:
                link = LinkSession.connect(first.address, first.or_port, timeout=15.0)
                link.negotiate(first.ed25519_id, timeout=30.0)
        except TorError:
            if bridge is None:
                self.guards.reject(first.fingerprint)
            raise

        circuit = Circuit.create(link, first, timeout=20.0)
        try:
            for hop in hops[1:]:
                circuit.extend(hop, timeout=20.0)
        except TorError:
            circuit.close()
            raise
        if self.padding:
            circuit.enable_padding()
        return circuit

    def _build_circuit_to(self, target: RelayInfo, exclude: list[str] | None = None, attempts: int = 3) -> Circuit:
        last: TorError | None = None
        for _ in range(attempts):
            try:
                return self.build_circuit(self._path_to(target, exclude))
            except TorError as exc:
                last = exc
        raise TorError(
            f"Could not build a circuit to {target.nickname}: {last or 'unknown error'}"
        )

    # -- requests -----------------------------------------------------------

    def request(
        self,
        url: str,
        follow_redirects: bool = False,
        *,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        max_bytes: int = 8 * 1024 * 1024,
        max_redirects: int = 5,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
    ) -> dict:
        """Fetch *url* through Tor.

        Returns ``{"status", "headers", "body", "url"}``.  Redirects are
        returned as-is unless *follow_redirects* is true; the final URL is
        always reported.  Clearnet targets require ``allow_clearnet=True``.
        """
        seen = {url}
        current = url

        for hop in range(max_redirects + 1):
            response = self._request_once(
                current,
                allow_clearnet=allow_clearnet,
                timeout=timeout,
                max_bytes=max_bytes,
                client_auth_key=client_auth_key,
                isolation_key=isolation_key,
            )
            if not follow_redirects or response["status"] not in (301, 302, 303, 307, 308):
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

        return response

    def _request_once(
        self,
        url: str,
        *,
        allow_clearnet: bool,
        timeout: float,
        max_bytes: int,
        client_auth_key: str | bytes | None,
        isolation_key: str | None = None,
        method: str = "GET",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> dict:
        parts = urlsplit(url)
        if not parts.hostname:
            raise TorError(f"Invalid URL: {url}")
        scheme = parts.scheme.lower()
        host = parts.hostname.lower()
        if scheme not in ("http", "https"):
            raise TorError(f"Unsupported URL scheme: {scheme}://{host}")
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in host) or "/" in host:
            raise TorError("Invalid characters in URL host")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
            raise TorError("Invalid control characters in URL path")

        if host.endswith(".onion"):
            return self._request_onion(
                host,
                port,
                path,
                timeout=timeout,
                tls=scheme == "https",
                client_auth_key=client_auth_key,
                isolation_key=isolation_key,
                max_bytes=max_bytes,
                method=method,
                body=body,
                headers=headers,
            )

        if not allow_clearnet:
            raise TorError(f"Clearnet access is disabled: {host}")
        return self._request_clearnet(
            host,
            port,
            path,
            timeout=timeout,
            tls=scheme == "https",
            isolation_key=isolation_key,
            max_bytes=max_bytes,
            method=method,
            body=body,
            headers=headers,
        )

    def _request_clearnet(
        self,
        host: str,
        port: int,
        path: str,
        *,
        timeout: float,
        tls: bool,
        max_bytes: int,
        isolation_key: str | None = None,
        method: str = "GET",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> dict:
        if not self.relays:
            self._bootstrap_phase()
        key = self._isolation(isolation_key, "clearnet", host, port)
        return self._http_request(
            host,
            port,
            path,
            tls=tls,
            timeout=timeout,
            max_bytes=max_bytes,
            key=key,
            build_channel=lambda exclude: self._build_exit_channel(
                host, port, exclude
            ),
            method=method,
            body=body,
            headers=headers,
        )

    def _request_onion(
        self,
        host: str,
        port: int,
        path: str,
        *,
        timeout: float,
        tls: bool,
        client_auth_key: str | bytes | None,
        max_bytes: int,
        isolation_key: str | None = None,
        method: str = "GET",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> dict:
        key = self._isolation(isolation_key, "onion", host, port)

        def build() -> Channel:
            onion = self._onion_for(host, client_auth_key)
            with self._phase("rendezvous"):
                circuit, intro_circuit = self._onion_rendezvous(onion, timeout)
            if intro_circuit is not None:
                intro_circuit.close()
            return Channel(circuit, onion)

        return self._http_request(
            host,
            port,
            path,
            tls=tls,
            timeout=timeout,
            max_bytes=max_bytes,
            key=key,
            build_channel=lambda exclude: build(),
            method=method,
            body=body,
            headers=headers,
        )

    def _onion_for(self, host: str, client_auth_key: str | bytes | None) -> OnionV3:
        if not self.relays:
            self.bootstrap()
        onion = OnionV3(host, self.valid_after, self.period_length)
        if client_auth_key is not None:
            onion.set_client_auth_key(client_auth_key)
        return onion

    def _onion_rendezvous(
        self, onion: OnionV3, timeout: float
    ) -> tuple[Circuit, Circuit | None]:
        """Fetch the descriptor, introduce, and establish a rendezvous.

        Returns the rendezvous circuit with the end-to-end layer installed, plus
        the introduction circuit (already used, safe to close).  HTTP and raw
        TCP both call this before opening their stream.
        """
        descriptor, parsed = self._fetch_onion_descriptor(onion, timeout)

        revision = int(parsed["revision"])
        accepted = self.descriptor_revisions.get(onion.blinded)
        if accepted is not None and revision < accepted:
            raise TorOnionError(
                f"Descriptor revision {revision} for {onion.hostname()} is older than "
                f"accepted revision {accepted}"
            )
        self.descriptor_revisions[onion.blinded] = revision

        intro_points = parsed["introduction_points"]
        if not intro_points:
            raise TorOnionError(
                f"Descriptor for {onion.hostname()} lists no usable introduction points"
            )

        rendezvous = self.pick_path(1, ("Fast", "Running"))[0]
        rendezvous_circuit = self._build_circuit_to(rendezvous)
        intro_circuit: Circuit | None = None

        try:
            cookie = secrets.token_bytes(20)
            rendezvous_circuit.send_relay(
                Commands.RELAY_ESTABLISH_RENDEZVOUS,
                0,
                cookie,
                rendezvous_circuit.hop_count() - 1,
            )
            rendezvous_circuit.wait_for_relay(
                Commands.RELAY_RENDEZVOUS_ESTABLISHED, timeout
            )

            specs = link_specifiers_for(rendezvous)
            ordered = list(intro_points)
            secrets.SystemRandom().shuffle(ordered)
            introduce: dict | None = None
            last_status: int | None = None

            for point in ordered[:3]:
                intro_relay = self.relay_from_link_specifiers(point["link_specifiers"])
                if intro_relay is None:
                    continue
                if intro_circuit is not None:
                    intro_circuit.close()
                intro_circuit = self._build_circuit_to(
                    intro_relay, [rendezvous.fingerprint]
                )
                candidate = onion.build_introduce1(
                    point,
                    rendezvous.ntor_onion_key,
                    specs,
                    cookie,
                )
                intro_circuit.send_relay(
                    Commands.RELAY_INTRODUCE1,
                    0,
                    candidate["body"],
                    intro_circuit.hop_count() - 1,
                    early=True,
                )
                ack = intro_circuit.wait_for_relay(Commands.RELAY_INTRODUCE_ACK, timeout)
                last_status = struct.unpack(">H", ack[2][:2])[0] if len(ack[2]) >= 2 else -1
                if last_status == 0:
                    introduce = candidate
                    break

            if introduce is None:
                raise TorOnionError(
                    f"Every introduction point rejected the request (last status {last_status})"
                )

            rendezvous2 = rendezvous_circuit.wait_for_relay(
                Commands.RELAY_RENDEZVOUS2, max(timeout, 60.0)
            )
            keys = onion.process_rend2(introduce, rendezvous2[2])
            rendezvous_circuit.add_rendezvous_layer(
                keys["df"], keys["db"], keys["kf"], keys["kb"]
            )
        except BaseException:
            if intro_circuit is not None:
                intro_circuit.close()
            rendezvous_circuit.close()
            raise

        return rendezvous_circuit, intro_circuit

    # -- raw streams --------------------------------------------------------

    def connect(
        self,
        host: str,
        port: int,
        *,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
    ) -> TorSocket:
        """Open a raw TCP stream to *host*:*port* through a Tor circuit.

        For ``.onion`` hosts the descriptor, introduction and rendezvous steps
        run first; clearnet hosts go through an ``Exit`` relay and need
        ``allow_clearnet=True``.  The returned :class:`~torv3.stream.TorSocket`
        owns its circuit and closes it with the socket.
        """
        host = (host or "").strip().lower()
        if not host or "/" in host or any(
            ord(char) <= 0x20 or ord(char) == 0x7F for char in host
        ):
            raise TorError(f"Invalid host: {host!r}")
        if not isinstance(port, int) or not 0 < port < 65536:
            raise TorError(f"Invalid port: {port!r}")

        if host.endswith(".onion"):
            key = self._isolation(isolation_key, "tcp-onion", host, port)

            def build() -> Channel:
                onion = self._onion_for(host, client_auth_key)
                with self._phase("rendezvous"):
                    circuit, intro_circuit = self._onion_rendezvous(onion, timeout)
                if intro_circuit is not None:
                    intro_circuit.close()
                return Channel(circuit, onion)

            channel = self._channel(key, build)
            target = channel.onion.hostname()
            try:
                with self._phase("stream"):
                    stream_id = channel.circuit.begin_stream(
                        target, port, timeout=timeout
                    )
            except BaseException:
                self._channel_failed(channel)
                raise
            return TorSocket(
                channel.circuit,
                stream_id,
                host,
                port,
                timeout=timeout,
                on_close=lambda: self._release_channel(channel),
            )

        if not allow_clearnet:
            raise TorError(f"Clearnet access is disabled: {host}")
        if not self.relays:
            self._bootstrap_phase()
        key = self._isolation(isolation_key, "tcp", host, port)
        attempts = max(1, self.exit_attempts)
        exclude: list[str] = []
        for attempt in range(attempts):
            channel = self._channel(
                key, lambda: self._build_exit_channel(host, port, tuple(exclude))
            )
            try:
                with self._phase("stream"):
                    stream_id = channel.circuit.begin_stream(
                        host, port, timeout=timeout
                    )
            except TorStreamError as exc:
                self._channel_failed(channel)
                fingerprint = self._exit_fingerprint(channel.circuit)
                if (
                    fingerprint is None
                    or not is_retryable(exc.reason)
                    or attempt + 1 >= attempts
                ):
                    raise
                self._record_retry(host, port, channel.circuit, exc, attempt + 1)
                exclude.append(fingerprint)
                time.sleep(self._retry_delay(attempt + 1))
                continue
            except BaseException:
                self._channel_failed(channel)
                raise
            return TorSocket(
                channel.circuit,
                stream_id,
                host,
                port,
                timeout=timeout,
                on_close=lambda: self._release_channel(channel),
            )
        raise TorError(f"Could not open a stream to {host}:{port}")

    def resolve(
        self, hostname: str, *, timeout: float = 45.0, isolation_key: str | None = None
    ) -> list[str]:
        """Resolve *hostname* through an exit relay (``RELAY_RESOLVE``).

        Tor relays forward TCP streams and hostname lookups only; datagram/UDP
        streams are reserved for prop339 and are not implemented, so this is
        the supported way to do name resolution without a local resolver.  An
        ``in-addr.arpa`` name gives a reverse lookup.
        """
        hostname = (hostname or "").strip()
        if not hostname or any(
            ord(char) <= 0x20 or ord(char) == 0x7F for char in hostname
        ):
            raise TorError(f"Invalid hostname: {hostname!r}")
        try:
            encoded = hostname.encode("idna")
        except UnicodeError:
            encoded = hostname.encode("ascii", "ignore")

        if not self.relays:
            self._bootstrap_phase()
        key = self._isolation(isolation_key, "resolve", hostname, 0)
        channel = self._channel(key, self._build_any_exit_channel)
        circuit = channel.circuit
        try:
            with self._phase("resolve"):
                stream_id = circuit.allocate_stream_id()
                circuit.send_relay(
                    Commands.RELAY_RESOLVE,
                    stream_id,
                    encoded + b"\x00",
                    circuit.hop_count() - 1,
                )
                relay = circuit.wait_for_relay(Commands.RELAY_RESOLVED, timeout)
            if relay[1] != stream_id:
                raise TorError(
                    f"RELAY_RESOLVED arrived on stream {relay[1]}, expected {stream_id}"
                )
            answers = parse_resolve_response(relay[2])
        except BaseException:
            self._channel_failed(channel)
            raise
        self._release_channel(channel)
        return answers

    def _fetch_onion_descriptor(
        self, onion: OnionV3, timeout: float
    ) -> tuple[bytes, dict]:
        """Fetch a descriptor, accepting the first HSDir answer that decrypts.

        Each replica's HSDirs are queried concurrently: a descriptor only
        counts as an answer once its signature, MACs and introduction points
        validate, so one slow or hostile HSDir cannot supply a bad descriptor
        while the others are available.  Older revisions than one already
        accepted are ignored rather than aborting the wider search.
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed

        errors: list[str] = []
        replicas = max(1, int(self.params.get("hsdir_n_replicas", 2)))
        spread = max(1, int(self.params.get("hsdir_spread_fetch", 3)))
        attempts = 0
        max_attempts = 6
        min_revision = self.descriptor_revisions.get(onion.blinded, 0)

        for replica in range(1, replicas + 1):
            hsdirs = self.responsible_hsdirs(onion, replica)
            if not hsdirs:
                errors.append(f"no responsible HSDir for replica {replica}")
                continue

            batch = hsdirs[: min(spread + 1, max_attempts - attempts)]
            if not batch:
                break
            # One directory round trip for every circuit these HSDirs need.
            self.directory.fetch_microdescriptors(
                [relay for relay in batch if relay.ntor_onion_key is None]
            )
            attempts += len(batch)

            pool = ThreadPoolExecutor(max_workers=len(batch))
            try:
                pending = {
                    pool.submit(self._descriptor_from_hsdir, onion, hsdir, timeout): hsdir
                    for hsdir in batch
                }
                for future in as_completed(pending):
                    hsdir = pending[future]
                    try:
                        blob, parsed = future.result()
                    except TorError as exc:
                        errors.append(f"{hsdir.nickname} replica {replica}: {exc}")
                        continue
                    if int(parsed["revision"]) < min_revision:
                        errors.append(
                            f"{hsdir.nickname} replica {replica}: revision "
                            f"{parsed['revision']} is older than {min_revision}"
                        )
                        continue
                    # Return on the first valid answer instead of waiting for
                    # HSDirs that are still working on theirs.
                    pool.shutdown(wait=False, cancel_futures=True)
                    return blob, parsed
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            if attempts >= max_attempts:
                break

        raise TorOnionError(
            f"Could not download the descriptor for {onion.hostname()}: {'; '.join(errors)}"
        )

    def _descriptor_from_hsdir(
        self, onion: OnionV3, hsdir: RelayInfo, timeout: float
    ) -> tuple[bytes, dict]:
        """One HSDir attempt: build a circuit, fetch, and validate."""
        circuit = None
        try:
            circuit = self._build_circuit_to(hsdir)
            descriptor = onion.fetch_descriptor(circuit, timeout)
            return descriptor, onion.decrypt_descriptor(descriptor)
        finally:
            if circuit is not None:
                circuit.close()

    # -- HSDir selection ----------------------------------------------------

    @staticmethod
    def _disaster_shared_random(period_num: int, period_length: int) -> bytes:
        return hashlib.sha3_256(
            b"shared-random-disaster"
            + struct.pack(">Q", period_length)
            + struct.pack(">Q", period_num)
        ).digest()

    @staticmethod
    def _hsdir_index(ed25519_id: bytes, shared_random: bytes, period_num: int, period_length: int) -> bytes:
        return hashlib.sha3_256(
            b"node-idx"
            + ed25519_id
            + shared_random
            + struct.pack(">Q", period_num)
            + struct.pack(">Q", period_length)
        ).digest()

    @staticmethod
    def _select_shared_random(
        valid_after: int, period_length: int, current: bytes, previous: bytes | None
    ) -> bytes:
        if previous is None or period_length <= 0:
            return current
        minutes = valid_after // 60
        run_start = (minutes // period_length) * period_length
        return previous if (minutes - run_start) < period_length // 2 else current

    def responsible_hsdirs(self, onion: OnionV3, replica: int) -> list[RelayInfo]:
        if self.shared_random is None:
            shared_random = self._disaster_shared_random(
                onion.period_num, onion.period_length
            )
        else:
            shared_random = self._select_shared_random(
                self.valid_after or int(time.time()),
                self.period_length,
                self.shared_random,
                self.previous_shared_random,
            )

        hsdir_relays = [
            relay
            for relay in self.relays.values()
            if relay.has_flag("HSDir") and relay.or_port > 0
        ]
        if not self._hsdir_identities_loaded and any(
            relay.ed25519_id is None for relay in hsdir_relays
        ):
            self.directory.fetch_microdescriptors(hsdir_relays)
            self._hsdir_identities_loaded = True

        nodes = []
        for relay in hsdir_relays:
            if relay.ed25519_id is None:
                continue
            index = self._hsdir_index(
                relay.ed25519_id,
                shared_random,
                onion.period_num,
                onion.period_length,
            )
            nodes.append((index, relay))

        if not nodes:
            return []
        nodes.sort(key=lambda item: item[0])

        key = onion.hs_index(replica)
        start = 0
        for position, (index, _) in enumerate(nodes):
            if index >= key:
                start = position
                break

        spread = max(1, int(self.params.get("hsdir_spread_fetch", 3)))
        return [
            nodes[(start + offset) % len(nodes)][1]
            for offset in range(min(spread, len(nodes)))
        ]

    # -- link-specifier mapping --------------------------------------------

    def relay_from_link_specifiers(self, specs: list[dict]) -> RelayInfo | None:
        for spec in specs:
            if spec["type"] == 0x02 and len(spec["data"]) == 20:
                relay = self.relays.get(spec["data"].hex().upper())
                if relay is not None:
                    return relay
        for spec in specs:
            if spec["type"] == 0x03 and len(spec["data"]) == 32:
                for relay in self.relays.values():
                    if relay.ed25519_id == spec["data"]:
                        return relay
        return None

    # -- HTTP ---------------------------------------------------------------

    def _request_headers(
        self, host: str, headers: dict[str, str] | None
    ) -> dict[str, str]:
        """Add the client's ``Accept-Encoding`` and session cookies to a request."""
        merged = dict(headers or {})
        lowered = {name.lower() for name in merged}
        if "accept-encoding" not in lowered:
            merged["accept-encoding"] = accepted_encodings()
        if self.use_cookies and "cookie" not in lowered:
            cookie = self.cookies.header_for(host)
            if cookie:
                merged["cookie"] = cookie
        return merged

    def _finish_response(self, host: str, response: dict) -> dict:
        """Decode content/text and record ``Set-Cookie`` for one response."""
        headers = response.get("headers") or {}
        if self.use_cookies:
            self.cookies.update(host, headers.get("set-cookie") or [])
        encoding = (headers.get("content-encoding") or [""])[0]
        body = response.get("body") or b""
        if encoding:
            body = decode_content(body, encoding)
        content_type = (headers.get("content-type") or [None])[0]
        text, charset = decode_text(body, content_type)
        response["body"] = body
        response["text"] = text
        response["charset"] = charset
        return response

    def _read_http_head(
        self, connection: HTTPConnection, timeout: float, limit: int = 64 * 1024
    ) -> tuple[int, dict[str, list[str]], bytes]:
        """Read status and headers, returning any body bytes already buffered."""
        deadline = time.monotonic() + timeout
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TorError("Timed out waiting for the HTTP response headers")
            try:
                chunk = connection.read(max(0.5, remaining))
            except TorStreamError:
                break
            if not chunk:
                break
            raw += chunk
            if len(raw) > limit:
                raise TorError("HTTP response headers are too large")
        header_end = raw.find(b"\r\n\r\n")
        if header_end < 0:
            raise TorError("Connection closed before the HTTP response headers")
        parsed = parse_http_response(bytes(raw[: header_end + 4]))
        return parsed["status"], parsed["headers"], bytes(raw[header_end + 4 :])

    def _url_target(
        self, url: str, allow_clearnet: bool
    ) -> tuple[str, int, str, bool]:
        """Split a URL into ``(host, port, path, tls)``, enforcing the policy."""
        parts = urlsplit(url)
        if not parts.hostname:
            raise TorError(f"Invalid URL: {url}")
        scheme = parts.scheme.lower()
        host = parts.hostname.lower()
        if scheme not in ("http", "https"):
            raise TorError(f"Unsupported URL scheme: {scheme}://{host}")
        if not host.endswith(".onion") and not allow_clearnet:
            raise TorError(f"Clearnet access is disabled: {host}")
        if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in host) or "/" in host:
            raise TorError("Invalid characters in URL host")
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
            raise TorError("Invalid control characters in URL path")
        return host, port, path, scheme == "https"

    def open(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        allow_clearnet: bool = False,
        timeout: float = 45.0,
        max_bytes: int | None = None,
        client_auth_key: str | bytes | None = None,
        isolation_key: str | None = None,
        decode: bool = True,
    ) -> StreamedResponse:
        """Open *url* and return a response whose body streams incrementally.

        The body is framed per ``Content-Length``/chunked rules and decoded as
        it arrives.  A response read to its framing boundary returns its stream
        to the keep-alive cache; closing early discards the stream.
        """
        host, port, path, tls = self._url_target(url, allow_clearnet)
        if host.endswith(".onion"):
            key = self._isolation(isolation_key, "onion", host, port)

            def build() -> Channel:
                onion = self._onion_for(host, client_auth_key)
                with self._phase("rendezvous"):
                    circuit, intro_circuit = self._onion_rendezvous(onion, timeout)
                if intro_circuit is not None:
                    intro_circuit.close()
                return Channel(circuit, onion)

            def build_channel(exclude: tuple[str, ...]) -> Channel:
                return build()

        else:
            if not self.relays:
                self._bootstrap_phase()
            key = self._isolation(isolation_key, "clearnet", host, port)

            def build_channel(exclude: tuple[str, ...]) -> Channel:
                return self._build_exit_channel(host, port, exclude)

        connection = self._open_http(
            host, port, tls, timeout, key, lambda: build_channel(())
        )
        authority = format_authority(host, port, 443 if tls else 80)
        try:
            request = build_http_request(
                method,
                path,
                authority,
                body=body,
                headers=self._request_headers(host, headers),
                keep_alive=self.keep_alive,
            )
            connection.write(request)
            status, response_headers, leftover = self._read_http_head(connection, timeout)
        except BaseException:
            self._discard_http(connection)
            raise
        if self.use_cookies:
            self.cookies.update(host, response_headers.get("set-cookie") or [])

        def release(complete: bool) -> None:
            self._release_http(connection, reuse=complete and self.keep_alive)

        return StreamedResponse(
            connection,
            status,
            response_headers,
            leftover=leftover,
            method=method,
            timeout=timeout,
            max_bytes=max_bytes,
            decode=decode,
            on_close=release,
        )

    def iter_body(self, url: str, **kwargs) -> Iterator[bytes]:
        """Yield the response body of *url* chunk by chunk."""
        response = self.open(url, **kwargs)
        try:
            yield from response.iter_body()
        finally:
            response.close()

    def download(
        self,
        url: str,
        path: str,
        *,
        resume: bool = False,
        follow_redirects: bool = False,
        max_redirects: int = 5,
        progress: Callable[[int, int | None], None] | None = None,
        chunk_size: int = 64 * 1024,
        **open_kwargs,
    ) -> dict:
        """Download *url* to *path* without buffering the whole body.

        With ``resume=True`` the existing file size becomes a ``Range`` request:
        a ``206`` appends, while a server that ignores the range (``200``)
        restarts the file.  ``progress(written, total)`` is called as data lands.
        """
        headers = dict(open_kwargs.pop("headers", None) or {})
        offset = os.path.getsize(path) if resume and os.path.exists(path) else 0
        if offset:
            headers["range"] = f"bytes={offset}-"

        seen = {url}
        current = url
        hops = 0
        while True:
            response = self.open(current, headers=headers or None, **open_kwargs)
            location = (response.headers.get("location") or [None])[0]
            if (
                not follow_redirects
                or response.status not in (301, 302, 303, 307, 308)
                or not location
                or hops >= max_redirects
            ):
                break
            response.close()
            nxt = urljoin(current, location)
            if nxt in seen:
                raise TorError(f"Redirect loop detected at {nxt}")
            seen.add(nxt)
            current = nxt
            hops += 1

        append = False
        if offset:
            if response.status == 416:
                response.close()
                return {"path": path, "bytes": offset, "status": 416, "url": current}
            if response.status == 206:
                append = True
            else:
                offset = 0

        def report(written: int, total: int | None) -> None:
            if progress is not None:
                progress(written, total)

        try:
            written = response.write_to(
                path, append=append, progress=report, chunk_size=chunk_size
            )
            status = response.status
        finally:
            response.close()
        return {"path": path, "bytes": written, "status": status, "url": current}

    def fetch_many(
        self,
        urls: Iterable[str],
        *,
        workers: int = 4,
        **request_kwargs,
    ) -> list[dict]:
        """Fetch *urls* concurrently, one result per URL.

        Each item is ``{"url", "response", "error"}``: a failing URL records
        its message in ``error`` instead of aborting the batch.  Requests use
        the pool's isolation keys, so different targets get different circuits;
        requests sharing a key are serialized on that circuit's read path.
        """
        items = list(urls)
        if not items:
            return []
        if not self.relays:
            self._bootstrap_phase()

        def run(url: str) -> dict:
            try:
                response = self.request(url, **request_kwargs)
                return {"url": url, "response": response, "error": None}
            except Exception as exc:  # noqa: BLE001 - reported per URL
                return {"url": url, "response": None, "error": str(exc)}

        with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
            return list(pool.map(run, items))

    async def fetch_many_async(
        self, urls: Iterable[str], *, workers: int = 4, **request_kwargs
    ) -> list[dict]:
        """Awaitable :meth:`fetch_many`, running the workers off the event loop."""
        import asyncio

        return await asyncio.to_thread(
            self.fetch_many, urls, workers=workers, **request_kwargs
        )

    def _http_exchange(
        self,
        connection: HTTPConnection,
        host: str,
        port: int,
        path: str,
        timeout: float,
        max_bytes: int,
        *,
        method: str = "GET",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[dict, bool]:
        """Send one request and read its response.

        Returns the parsed response and whether the stream can carry another
        request: keep-alive framing finished and the server did not ask to
        close.
        """
        default_port = 443 if connection.tls else 80
        authority = format_authority(host, port, default_port)
        request = build_http_request(
            method,
            path,
            authority,
            body=body,
            headers=self._request_headers(host, headers),
            keep_alive=self.keep_alive,
        )
        connection.write(request)

        deadline = time.monotonic() + timeout
        raw = bytearray()
        headers_parsed = False
        content_length: int | None = None
        chunked = False
        server_closes = False
        reusable = False

        while time.monotonic() < deadline:
            remaining = max(0.5, deadline - time.monotonic())
            try:
                chunk = connection.read(remaining)
            except TorStreamError:
                break
            if not chunk:
                continue

            raw += chunk
            if len(raw) > max_bytes:
                raise TorError(f"Proxied response exceeds the {max_bytes}-byte limit")

            if not headers_parsed and b"\r\n\r\n" in raw:
                headers_parsed = True
                response = parse_http_response(bytes(raw))
                connection_header = (response["headers"].get("connection") or [""])[0]
                server_closes = "close" in connection_header.lower()
                # HEAD carries no body, and 204/304 never do: stop at the headers
                # instead of waiting for bytes that will never arrive.
                if method.upper() == "HEAD" or response["status"] in (204, 304):
                    reusable = not server_closes
                    break
                length_header = (response["headers"].get("content-length") or [None])[0]
                content_length = (
                    int(length_header)
                    if length_header is not None and str(length_header).strip().isdigit()
                    else None
                )
                encoding = (response["headers"].get("transfer-encoding") or [""])[0]
                chunked = "chunked" in encoding.lower()

            if headers_parsed and content_length is not None:
                if len(parse_http_response(bytes(raw))["body"]) >= content_length:
                    reusable = not server_closes
                    break
            elif headers_parsed and chunked and raw.endswith(b"0\r\n\r\n"):
                reusable = not server_closes
                break

        response = self._finish_response(host, parse_http_response(bytes(raw)))
        return response, reusable and self.keep_alive


def link_specifiers_for(relay: RelayInfo) -> list[dict]:
    specs: list[dict] = []
    try:
        import ipaddress

        address = ipaddress.ip_address(relay.address)
        # 0x00 is TLS-over-TCP with an IPv4 address, 0x04 the IPv6 equivalent;
        # this mirrors the specifier types Circuit.extend already emits.
        spec_type = 0x00 if address.version == 4 else 0x04
        specs.append(
            {"type": spec_type, "data": address.packed + struct.pack(">H", relay.or_port)}
        )
    except ValueError:
        pass
    specs.append({"type": 0x02, "data": relay.identity_digest})
    if relay.ed25519_id is not None:
        specs.append({"type": 0x03, "data": relay.ed25519_id})
    return specs


def fetch(
    url: str,
    follow_redirects: bool = False,
    *,
    allow_clearnet: bool = False,
    cache_file: str | None = None,
    timeout: float = 45.0,
    max_bytes: int = 8 * 1024 * 1024,
    max_redirects: int = 5,
    client_auth_key: str | bytes | None = None,
) -> dict:
    """Convenience wrapper: build a client and fetch one URL."""
    client = TorClient.create(cache_file)
    return client.request(
        url,
        follow_redirects,
        allow_clearnet=allow_clearnet,
        timeout=timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        client_auth_key=client_auth_key,
    )
