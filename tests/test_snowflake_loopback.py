"""Local Snowflake loopback: a real aiortc data channel without the network.

The test starts a tiny HTTP broker and an aiortc peer in a background event
loop, then runs the production ``SnowflakeStream`` in its own event-loop
thread.  It needs no external broker, Tor relay, STUN server, or internet
access, but it does need loopback UDP.  The test skips if aiortc is absent or
UDP is unavailable.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
import unittest
from types import SimpleNamespace

from torv3.snowflake import (
    SnowflakeStream,
    _ice_failure_hint,
    _ice_state_detail,
    _sdp_candidate_count,
)

try:  # aiortc is an optional dependency
    import aiortc  # noqa: F401
    from aiortc import RTCPeerConnection, RTCSessionDescription

    AIORTC_AVAILABLE = True
except ImportError:
    AIORTC_AVAILABLE = False


def _udp_loopback_available() -> bool:
    first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        first.settimeout(1)
        second.settimeout(1)
        first.sendto(b"ping", second.getsockname())
        return second.recvfrom(16)[0] == b"ping"
    except OSError:
        return False
    finally:
        first.close()
        second.close()


class LoopbackBroker:
    """HTTP broker plus an echo proxy peer, all in one asyncio loop."""

    def __init__(self) -> None:
        if not AIORTC_AVAILABLE:
            raise unittest.SkipTest("aiortc is not installed")
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.started = False
        self.error: BaseException | None = None
        self.port: int | None = None
        self.server = None
        self.peers = []
        self.thread = threading.Thread(
            target=self._run, name="snowflake-loopback-broker", daemon=True
        )
        self.thread.start()
        if not self.ready.wait(10):
            self.close()
            raise AssertionError("loopback broker did not start")
        if self.error is not None:
            self.close()
            raise self.error

    @property
    def url(self) -> str:
        assert self.port is not None
        return f"http://127.0.0.1:{self.port}"

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._serve())
            self.started = True
            self.ready.set()
            self.loop.run_forever()
        except BaseException as exc:  # surfaced to the test thread
            self.error = exc
            self.ready.set()

    async def _serve(self) -> None:
        self.server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0
        )
        self.port = self.server.sockets[0].getsockname()[1]

    @staticmethod
    async def _read_request(reader) -> bytes:
        head = await reader.readuntil(b"\r\n\r\n")
        length = 0
        for line in head.decode("latin-1").split("\r\n")[1:]:
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1])
        return await reader.readexactly(length) if length else b""

    async def _handle(self, reader, writer) -> None:
        try:
            body = await self._read_request(reader)
            version, payload = body.split(b"\n", 1)
            if version != b"1.0":
                raise ValueError("unexpected Snowflake broker version")
            message = json.loads(payload)
            offer = json.loads(message["offer"])

            peer = RTCPeerConnection()
            self.peers.append(peer)

            @peer.on("datachannel")
            def on_datachannel(channel) -> None:
                @channel.on("message")
                def on_message(data) -> None:
                    if isinstance(data, str):
                        data = data.encode()
                    channel.send(b"echo:" + data)

            await peer.setRemoteDescription(
                RTCSessionDescription(sdp=offer["sdp"], type="offer")
            )
            answer = await peer.createAnswer()
            await peer.setLocalDescription(answer)

            deadline = time.monotonic() + 5.0
            while (
                peer.iceGatheringState != "complete"
                and time.monotonic() < deadline
            ):
                await asyncio.sleep(0.05)

            if peer.localDescription is None:
                raise AssertionError("loopback proxy produced no answer")

            response = json.dumps(
                {
                    "answer": json.dumps(
                        {
                            "type": "answer",
                            "sdp": peer.localDescription.sdp,
                        }
                    )
                }
            ).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: "
                + str(len(response)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + response
            )
            await writer.drain()
        except BaseException as exc:  # recorded for the test to diagnose
            self.error = exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - best-effort socket cleanup
                pass

    def close(self) -> None:
        if self.loop.is_closed():
            return

        async def cleanup() -> None:
            for peer in self.peers:
                await peer.close()
            if self.server is not None:
                self.server.close()

        try:
            future = asyncio.run_coroutine_threadsafe(cleanup(), self.loop)
            future.result(5)
        except Exception:  # noqa: BLE001 - cleanup must not hide test results
            pass
        try:
            self.loop.call_soon_threadsafe(self.loop.stop)
        except RuntimeError:
            pass
        if self.thread.is_alive():
            self.thread.join(5)
        if not self.loop.is_closed():
            self.loop.close()


@unittest.skipUnless(AIORTC_AVAILABLE, "aiortc is not installed")
class SnowflakeLoopbackTests(unittest.TestCase):
    def test_data_channel_carries_the_byte_stream(self) -> None:
        if not _udp_loopback_available():
            self.skipTest("loopback UDP is unavailable")
        broker = LoopbackBroker()
        stream = None
        try:
            stream = SnowflakeStream(
                broker_url=broker.url,
                fingerprint=None,
                ice_servers=(),
                timeout=15,
                broker_timeout=5,
            )
            stream.write(b"hello")
            received = b""
            deadline = time.monotonic() + 10
            while len(received) < len(b"echo:hello") and time.monotonic() < deadline:
                chunk = stream.read_available(1.0)
                if chunk is None:
                    continue
                if chunk == b"":
                    break
                received += chunk
            self.assertEqual(received, b"echo:hello")
        finally:
            if stream is not None:
                stream.close()
            broker.close()

    def test_sdp_candidate_count_and_ice_diagnostics(self) -> None:
        sdp = (
            "v=0\r\n"
            "a=candidate:1 1 udp 1 127.0.0.1 5000 typ host\r\n"
            "a=candidate:2 1 udp 2 127.0.0.1 5001 typ host\r\n"
        )
        self.assertEqual(_sdp_candidate_count(sdp), 2)
        peer = SimpleNamespace(
            iceGatheringState="complete",
            iceConnectionState="checking",
            connectionState="connecting",
            localDescription=SimpleNamespace(sdp=sdp),
        )
        detail = _ice_state_detail(peer)
        self.assertIn("local candidates=2", detail)
        hint = _ice_failure_hint(peer)
        self.assertIn("UDP may be blocked", hint)

    def test_no_candidates_reports_udp_specifically(self) -> None:
        peer = SimpleNamespace(
            iceGatheringState="complete",
            iceConnectionState="new",
            connectionState="new",
            localDescription=SimpleNamespace(sdp="v=0\r\n"),
        )
        self.assertEqual(_sdp_candidate_count("v=0\r\n"), 0)
        self.assertIn("no local ICE candidates", _ice_failure_hint(peer))
        self.assertIn("local candidates=0", _ice_state_detail(peer))


if __name__ == "__main__":
    unittest.main()
