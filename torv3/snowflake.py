"""Embedded Snowflake pluggable transport.

Snowflake reaches a Tor bridge over a WebRTC data channel brokered by the
Snowflake broker, with no external binary involved: ``aiortc`` provides the
WebRTC/DTLS/SCTP stack and everything else is standard library.  The data
channel is presented as a byte stream, so the ordinary Tor link protocol runs
over it unchanged.

The broker exchange follows the Snowflake client protocol: a version line and
a JSON poll request containing the SDP offer, answered by a proxy's SDP answer
(``503`` means no proxies were available).  Domain fronting is not attempted;
the broker URL given in the bridge line must be reachable directly.

``aiortc`` is an optional dependency (``pip install torv3[snowflake]``).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .errors import TorConnectionError

SNOWFLAKE_VERSION = "1.0"
MAX_DATACHANNEL_CHUNK = 16384


def _sdp_candidate_count(sdp: str) -> int:
    return sum(
        1 for line in sdp.splitlines() if line.strip().startswith("a=candidate:")
    )


def _ice_state_detail(peer) -> str:
    """Describe the ICE state without assuming an aiortc-specific SDP shape."""
    local = getattr(peer, "localDescription", None)
    sdp = getattr(local, "sdp", "") if local is not None else ""
    return (
        f"ICE gathering={getattr(peer, 'iceGatheringState', 'unknown')}, "
        f"ICE connection={getattr(peer, 'iceConnectionState', 'unknown')}, "
        f"connection={getattr(peer, 'connectionState', 'unknown')}, "
        f"local candidates={_sdp_candidate_count(sdp or '')}"
    )


def _ice_failure_hint(peer) -> str:
    local = getattr(peer, "localDescription", None)
    sdp = getattr(local, "sdp", "") if local is not None else ""
    if not _sdp_candidate_count(sdp or ""):
        return (
            "no local ICE candidates were gathered; UDP may be blocked "
            "or no STUN server was reachable"
        )
    return (
        "the data channel did not open; UDP may be blocked or no reachable "
        "STUN/TURN candidate was found"
    )


def _session_description(kind: str, sdp: str) -> str:
    """WebRTC session descriptions travel JSON-encoded inside the poll body."""
    return json.dumps({"type": kind, "sdp": sdp}, separators=(",", ":"))


def encode_client_poll(offer: str, fingerprint: str | None = None) -> bytes:
    """Encode a broker poll request: version line, then a JSON body."""
    request: dict[str, str] = {
        "offer": _session_description("offer", offer),
        "nat": "unknown",
    }
    if fingerprint:
        request["fingerprint"] = fingerprint.upper()
    return (SNOWFLAKE_VERSION + "\n" + json.dumps(request, separators=(",", ":"))).encode()


def parse_broker_answer(status: int, body: bytes) -> str:
    """Return the proxy's SDP answer, or raise a descriptive error."""
    text = body.decode("utf-8", "replace").strip()
    if status == 503:
        raise TorConnectionError("Snowflake broker has no proxies available right now")
    if status == 504:
        raise TorConnectionError("Snowflake broker timed out waiting for a proxy answer")
    if status != 200:
        detail = f": {text[:200]}" if text else ""
        raise TorConnectionError(f"Snowflake broker returned HTTP {status}{detail}")

    if text.startswith("{"):
        try:
            message = json.loads(text)
        except ValueError as exc:
            raise TorConnectionError("Snowflake broker returned malformed JSON") from exc
        if message.get("error"):
            raise TorConnectionError(f"Snowflake broker error: {message['error']}")
        answer = message.get("answer")
        if not answer:
            raise TorConnectionError("Snowflake broker returned no SDP answer")
        if str(answer).lstrip().startswith("{"):
            try:
                answer = json.loads(answer).get("sdp")
            except (ValueError, AttributeError):
                answer = None
        if not answer:
            raise TorConnectionError("Snowflake broker returned no SDP answer")
        answer = str(answer).lstrip()
        if not answer.startswith("v="):
            raise TorConnectionError("Snowflake broker returned no SDP answer")
        return answer

    if not text.startswith("v="):
        raise TorConnectionError("Snowflake broker returned no SDP answer")
    return text


class SnowflakeStream:
    """A blocking byte stream over a Snowflake WebRTC data channel.

    ``read_available`` returns ``None`` on timeout and ``b""`` at end of
    stream, matching :class:`torv3.transport.SocketStream` so the TLS link
    layer can treat a Snowflake bridge like a normal TCP bridge.
    """

    def __init__(
        self,
        broker_url: str,
        fingerprint: str | None = None,
        ice_servers: tuple[str, ...] | list[str] = (),
        timeout: float = 30.0,
        broker_timeout: float = 15.0,
    ) -> None:
        self.broker_url = broker_url
        self.fingerprint = fingerprint
        self.ice_servers = tuple(ice_servers)
        self.timeout = timeout
        self.broker_timeout = broker_timeout

        self._buffer = bytearray()
        self._cond = threading.Condition()
        self._closed = False
        self._error: BaseException | None = None
        self._ready = threading.Event()
        self._pc: Any = None
        self._channel: Any = None
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._run, name="torv3-snowflake", daemon=True
        )
        self._thread.start()

        if not self._ready.wait(timeout + broker_timeout + 10.0):
            self.close()
            raise TorConnectionError("Timed out establishing a Snowflake connection")
        if self._error is not None:
            self.close()
            raise TorConnectionError(f"Snowflake connection failed: {self._error}")

    # -- thread ------------------------------------------------------------

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._connect())
            self._ready.set()
            self._loop.run_forever()
        except BaseException as exc:  # noqa: BLE001 - surfaced to the caller
            self._error = exc
            self._ready.set()
        finally:
            try:
                self._loop.run_until_complete(self._close_peer())
            except BaseException:  # noqa: BLE001 - best effort during teardown
                pass
            try:
                self._loop.run_until_complete(self._cancel_pending_tasks())
            except BaseException:  # noqa: BLE001 - best effort during teardown
                pass
            with self._cond:
                self._closed = True
                self._cond.notify_all()
            self._loop.close()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        if self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=5.0)

    # -- WebRTC ------------------------------------------------------------

    async def _connect(self) -> None:
        try:
            from aiortc import (
                RTCConfiguration,
                RTCIceServer,
                RTCPeerConnection,
                RTCSessionDescription,
            )
        except ImportError as exc:
            raise TorConnectionError(
                "Snowflake needs the optional aiortc package "
                "(pip install 'torv3[snowflake]')"
            ) from exc

        servers = [
            RTCIceServer(urls=url) for url in self.ice_servers if url.startswith("stun:")
        ]
        peer = RTCPeerConnection(RTCConfiguration(iceServers=servers))
        self._pc = peer
        channel = peer.createDataChannel("snowflake")
        self._channel = channel
        channel.on("message")(self._on_message)
        channel.on("close")(self._on_channel_close)

        await peer.setLocalDescription(await peer.createOffer())
        await self._await_ice_gathering(peer)
        if peer.localDescription is None:
            raise TorConnectionError("Snowflake WebRTC offer was not created")

        offer = peer.localDescription.sdp
        if _sdp_candidate_count(offer) == 0:
            raise TorConnectionError(
                "Snowflake ICE gathered no local candidates; UDP may be blocked "
                f"or no STUN server was reachable ({_ice_state_detail(peer)})"
            )
        answer = await asyncio.to_thread(self._poll_broker, offer)
        await peer.setRemoteDescription(
            RTCSessionDescription(sdp=answer, type="answer")
        )

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self._closed:
                raise TorConnectionError("Snowflake stream was closed")
            if channel.readyState == "open":
                return
            if (
                peer.connectionState in ("failed", "closed")
                or peer.iceConnectionState == "failed"
            ):
                raise TorConnectionError(
                    "Snowflake WebRTC connection failed "
                    f"({_ice_state_detail(peer)}); {_ice_failure_hint(peer)}"
                )
            await asyncio.sleep(0.1)
        raise TorConnectionError(
            "Snowflake WebRTC connection timed out "
            f"({_ice_state_detail(peer)}); {_ice_failure_hint(peer)}"
        )

    @staticmethod
    async def _await_ice_gathering(peer, limit: float = 5.0) -> None:
        """Include the gathered ICE candidates in the offer sent to the broker."""
        deadline = time.monotonic() + limit
        while peer.iceGatheringState != "complete" and time.monotonic() < deadline:
            await asyncio.sleep(0.05)

    async def _close_peer(self) -> None:
        peer = self._pc
        if peer is not None:
            await peer.close()

    @staticmethod
    async def _cancel_pending_tasks() -> None:
        """Stop aiortc's ICE monitor tasks before the event loop is closed."""
        current = asyncio.current_task()
        pending = [
            task
            for task in asyncio.all_tasks()
            if task is not current and not task.done()
        ]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    def _on_message(self, message) -> None:
        data = message if isinstance(message, bytes) else str(message).encode()
        with self._cond:
            self._buffer += data
            self._cond.notify_all()

    def _on_channel_close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    # -- broker ------------------------------------------------------------

    def _client_url(self) -> str:
        return self.broker_url.rstrip("/") + "/client"

    def _poll_broker(self, offer: str) -> str:
        body = encode_client_poll(offer, self.fingerprint)
        error: TorConnectionError | None = None
        for attempt in range(3):
            request = urllib.request.Request(
                self._client_url(),
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "torv3-python/1.0",
                },
            )
            try:
                with urllib.request.urlopen(request, timeout=self.broker_timeout) as response:
                    return parse_broker_answer(response.status, response.read())
            except urllib.error.HTTPError as exc:
                error = TorConnectionError(
                    f"Snowflake broker returned HTTP {exc.code}"
                )
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                error = TorConnectionError(f"Cannot reach the Snowflake broker: {exc}")
            if attempt < 2:
                time.sleep(1.0 + attempt)
        assert error is not None
        raise error

    # -- stream ------------------------------------------------------------

    def read_available(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + max(0.01, timeout)
        with self._cond:
            while not self._buffer and not self._closed and self._error is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)
            if self._buffer:
                data = bytes(self._buffer)
                self._buffer.clear()
                return data
            if self._error is not None:
                raise TorConnectionError(f"Snowflake connection failed: {self._error}")
            return b""

    def read(self, timeout: float) -> bytes:
        return self.read_available(timeout) or b""

    def write(self, data: bytes) -> None:
        if self._closed:
            raise TorConnectionError("Snowflake stream is closed")
        channel = self._channel
        if channel is None or channel.readyState != "open":
            raise TorConnectionError("Snowflake data channel is not open")
        for start in range(0, len(data), MAX_DATACHANNEL_CHUNK):
            chunk = data[start : start + MAX_DATACHANNEL_CHUNK]
            self._loop.call_soon_threadsafe(self._send, chunk)

    def _send(self, chunk: bytes) -> None:
        channel = self._channel
        if channel is None or self._closed:
            return
        try:
            channel.send(chunk)
        except Exception as exc:  # noqa: BLE001 - channel state is asynchronous
            with self._cond:
                self._error = exc
                self._cond.notify_all()
