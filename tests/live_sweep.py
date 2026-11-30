"""Opt-in full live sweep.  Requires Tor network access.

Run manually or from the scheduled Live smoke workflow:

    TORV3_LIVE_SWEEP=1 python tests/live_sweep.py

It exercises clearnet/onion HTTP, circuit reuse, resolve(), raw TCP, SOCKS5,
and the CLI HTTP/TCP/resolve paths.  It is intentionally not part of the
offline unit-test suite.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, ".")

from torv3 import Socks5Server, TorClient  # noqa: E402
from torv3.errors import TorError  # noqa: E402

CLEARNET = "http://example.com/"
ONION = "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/"


def _recv_http(sock: socket.socket) -> bytes:
    chunks = []
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
        if b"\r\n\r\n" in b"".join(chunks):
            break
    return b"".join(chunks)


def _socks_get(host: str, port: int, target: str, target_port: int = 80) -> bytes:
    # A fresh circuit for an isolated SOCKS connection can take tens of
    # seconds; keep this above Socks5Server's own connect timeout.
    sock = socket.create_connection((host, port), timeout=150)
    try:
        sock.sendall(b"\x05\x01\x00")
        assert sock.recv(2) == b"\x05\x00"
        name = target.encode()
        # *port* is the SOCKS listener; the CONNECT destination is target_port.
        sock.sendall(
            b"\x05\x01\x00\x03"
            + bytes([len(name)])
            + name
            + target_port.to_bytes(2, "big")
        )
        reply = sock.recv(4)
        if len(reply) < 2 or reply[1] != 0:
            raise TorError(f"SOCKS CONNECT failed: {reply!r}")
        # Consume the bound address before sending the request.
        atyp = reply[3] if len(reply) > 3 else 0
        if atyp == 1:
            sock.recv(4 + 2)
        elif atyp == 4:
            sock.recv(16 + 2)
        else:
            length = sock.recv(1)[0]
            sock.recv(length + 2)
        sock.sendall(
            b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        )
        return _recv_http(sock)
    finally:
        sock.close()


def _cli(*args: str) -> str:
    result = subprocess.run(
        [sys.executable, "-m", "torv3", *args],
        check=True,
        capture_output=True,
        timeout=180,
        text=True,
    )
    return result.stdout + result.stderr


def main() -> int:
    if os.environ.get("TORV3_LIVE_SWEEP") != "1":
        print("set TORV3_LIVE_SWEEP=1 to run the full live sweep")
        return 0

    client = TorClient.create()
    try:
        first = client.request(CLEARNET, follow_redirects=True, allow_clearnet=True, timeout=60)
        assert first["status"] == 200, first
        second = client.request(CLEARNET, follow_redirects=True, allow_clearnet=True, timeout=60)
        assert second["status"] == 200, second
        print("clearnet:", first["status"], "reuse:", client.pool.stats())

        answers = client.resolve("example.com", timeout=30)
        assert answers, "resolve returned no addresses"
        print("resolve:", answers)

        sock = client.connect("example.com", 80, allow_clearnet=True, timeout=30)
        try:
            sock.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            assert _recv_http(sock).startswith(b"HTTP/")
        finally:
            sock.close()
        print("tcp: ok")

        try:
            addresses = client.resolve("ipv6.google.com", timeout=30)
            ipv6 = next((address for address in addresses if ":" in address), None)
            if ipv6 is None:
                print("ipv6: skipped (no AAAA answer)")
            else:
                sock = client.connect(ipv6, 80, allow_clearnet=True, timeout=30)
                try:
                    sock.sendall(b"GET / HTTP/1.0\r\nHost: ipv6.google.com\r\nConnection: close\r\n\r\n")
                    assert _recv_http(sock).startswith(b"HTTP/")
                finally:
                    sock.close()
                print("ipv6: ok")
        except TorError as exc:
            print("ipv6: skipped", exc)

        onion = client.request(ONION, follow_redirects=True, timeout=90)
        assert onion["status"] == 200 and onion["body"], onion
        print("onion:", onion["status"], len(onion["body"]))

        socks = Socks5Server(
            client, host="127.0.0.1", port=0, allow_clearnet=True, timeout=120
        )
        host, port = socks.start()
        try:
            assert _socks_get(host, port, "example.com", 80).startswith(b"HTTP/")
        finally:
            socks.stop()
        print("socks: ok")
    finally:
        client.close()

    cli_http = _cli(CLEARNET, "--allow-clearnet", "-L")
    assert "HTTP 200" in cli_http
    cli_post = _cli(
        "-X", "POST", "-d", "sweep=1", CLEARNET, "--allow-clearnet", "-L"
    )
    assert "HTTP" in cli_post
    cli_tcp = _cli(
        "--tcp",
        "example.com:80",
        "--allow-clearnet",
        "-d",
        "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n",
    )
    assert "HTTP" in cli_tcp
    cli_resolve = _cli("--resolve", "example.com")
    assert cli_resolve.strip()
    print("cli: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
