"""Live end-to-end onion-service check (network required).

Starts a loopback echo target, hosts a fresh v3 onion service through the
public Tor network, then connects back to its own onion address through the
real descriptor -> introduction -> rendezvous path and verifies the bytes.

Run manually:

    python tests/live_onion_service.py

This is intentionally outside the offline unittest discovery.  It can take
several minutes and creates a temporary service identity.
"""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
import traceback

sys.path.insert(0, ".")

from torv3 import TorClient  # noqa: E402
from torv3.service import TorOnionService  # noqa: E402


def start_echo() -> tuple[socket.socket, int, threading.Event]:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def loop() -> None:
        listener.settimeout(0.5)
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                while True:
                    data = connection.recv(4096)
                    if not data:
                        break
                    connection.sendall(data)
            except OSError:
                pass
            finally:
                connection.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener, port, stop


def main() -> int:
    listener, echo_port, stop = start_echo()
    client = TorClient.create()
    service = None
    try:
        print("bootstrap...", flush=True)
        client.bootstrap()
        print(f"relays={len(client.relays)}", flush=True)

        with tempfile.TemporaryDirectory(prefix="torv3-hs-live-") as directory:
            service = TorOnionService(
                client,
                "127.0.0.1",
                echo_port,
                service_dir=directory,
                intro_points=3,
                lifetime=60,
            )
            print(f"hostname={service.hostname}", flush=True)
            print("starting service (introduction + publication)...", flush=True)
            started = time.time()
            service.start()
            print(
                f"started in {time.time() - started:.1f}s; "
                f"intro_points={len(service.intro_points)} "
                f"descriptor={len(service.descriptor or b'')} bytes",
                flush=True,
            )

            # HSDir publication is asynchronous from the perspective of a
            # second descriptor fetch; retry the full client path for a while.
            last: Exception | None = None
            for attempt in range(1, 7):
                try:
                    print(f"connect attempt {attempt}...", flush=True)
                    peer = client.connect(service.hostname, 80, timeout=120)
                    try:
                        payload = f"live-hs-{attempt}\n".encode()
                        peer.sendall(payload)
                        received = peer.recv(len(payload))
                        if received != payload:
                            raise RuntimeError(
                                f"echo mismatch: sent {payload!r}, got {received!r}"
                            )
                        print(f"echo ok: {received!r}", flush=True)
                    finally:
                        peer.close()
                    print("LIVE ONION SERVICE E2E OK", flush=True)
                    return 0
                except Exception as exc:
                    last = exc
                    print(f"attempt {attempt} failed: {exc}", flush=True)
                    time.sleep(15)
            if last is not None:
                raise last
        return 1
    except BaseException:
        traceback.print_exc()
        if service is not None:
            print(f"service.last_error={service.last_error!r}", flush=True)
        return 1
    finally:
        if service is not None:
            service.stop()
        client.close()
        stop.set()
        listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
