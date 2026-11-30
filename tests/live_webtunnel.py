"""Opt-in live WebTunnel smoke test.

A WebTunnel line carries a secret path in its ``url=`` parameter, so this test
does not ship one.  Without configuration it asks Moat (then BridgeDB) for a
current WebTunnel bridge, which is where Tor Browser gets its lines too.  To
pin a specific bridge instead, provide a line yourself::

    TORV3_WEBTUNNEL_BRIDGE='webtunnel 192.0.2.10:443 <fp> url=https://.../secret' \
        python tests/live_webtunnel.py

When neither a supplied line nor discovery is available the test reports
``SKIP`` and exits successfully.  Discovered lines are never printed.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, ".")

from torv3 import TorClient, discover_webtunnel_bridges, parse_bridge_line  # noqa: E402
from torv3.errors import TorBridgeDiscoveryError, TorError  # noqa: E402


def _skip(message: str) -> int:
    print(f"SKIP: {message}")
    return 0


def _bridges() -> tuple[list, str] | int:
    """Return the bridge list and how it was obtained, or a skip exit code."""
    line = os.environ.get("TORV3_WEBTUNNEL_BRIDGE", "").strip()
    if line:
        bridge = parse_bridge_line(line)
        if bridge.method != "webtunnel":
            print(f"FAIL: expected a webtunnel bridge, got {bridge.method}")
            return 1
        return [bridge], "TORV3_WEBTUNNEL_BRIDGE"

    source = os.environ.get("TORV3_BRIDGE_DISCOVERY_SOURCE", "auto").strip() or "auto"
    try:
        bridges = discover_webtunnel_bridges(source, timeout=20)
    except TorBridgeDiscoveryError as exc:
        return _skip(f"no WebTunnel bridge line and discovery failed: {exc}")
    if not bridges:
        return _skip("bridge discovery returned no WebTunnel bridges")
    return bridges, f"discovery via {source}"


def main() -> int:
    chosen = _bridges()
    if isinstance(chosen, int):
        return chosen
    bridges, origin = chosen
    print(f"using {len(bridges)} WebTunnel bridge(s) from {origin}")

    last_failure: str | None = None
    for number, bridge in enumerate(bridges, 1):
        # The bridge line itself is never printed; only its index and error text.
        client = TorClient.create(bridges=[bridge])
        try:
            response = client.request(
                "https://example.com/",
                allow_clearnet=True,
                timeout=90,
            )
        except (TorError, TimeoutError, OSError) as exc:
            last_failure = f"{type(exc).__name__}: {exc}"
            print(f"bridge {number}/{len(bridges)} unusable: {last_failure}")
            continue
        finally:
            client.close()

        status = response["status"]
        body = response["body"]
        print(f"webtunnel: {status} {response['url']} ({len(body)} bytes)")
        if status != 200 or b"Example Domain" not in body:
            last_failure = f"unexpected HTTP response {status}"
            continue
        print("PASS: WebTunnel bridge carried the request")
        return 0

    print(f"FAIL: no WebTunnel bridge carried the request ({last_failure})")
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
